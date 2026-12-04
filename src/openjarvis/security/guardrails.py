"""GuardrailsEngine — security-aware inference engine wrapper."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from dataclasses import replace
from typing import Any, Dict, List, Optional, Sequence

from openjarvis.core.events import EventBus, EventType
from openjarvis.core.types import Message
from openjarvis.engine._stubs import InferenceEngine, StreamChunk
from openjarvis.security._stubs import BaseScanner
from openjarvis.security.boundary import SecurityBlockError, enforce_cloud_egress
from openjarvis.security.scanner import PIIScanner, SecretScanner
from openjarvis.security.types import RedactionMode, ScanResult

_DEFAULT_STREAM_HOLDBACK_CHARS = 128
_DEFAULT_STREAM_EXTRA_CHARS = 128
_STREAM_SAFE_BOUNDARY_RE = re.compile(r"[\s\"',:;(){}\[\]<>]")


def _merge_scans(scanners: Sequence[BaseScanner], text: str) -> ScanResult:
    merged = ScanResult()
    for scanner in scanners:
        res = scanner.scan(text)
        merged.findings.extend(res.findings)
    return merged


def _redact_with_scanners(
    scanners: Sequence[BaseScanner],
    text: str,
    result: Optional[ScanResult] = None,
) -> str:
    redacted = text
    for scanner in scanners:
        if hasattr(scanner, "redact") and callable(scanner.redact):
            redacted = scanner.redact(redacted)
    if result is not None:
        for finding in result.findings:
            matched = getattr(finding, "matched_text", "")
            if matched and matched in redacted:
                pname = getattr(finding, "pattern_name", "secret")
                redacted = redacted.replace(matched, f"[REDACTED:{pname}]")
    return redacted


class StreamingRedactor:
    """Bounded rolling-window pre-yield scanner/redactor for N7 streaming.

    Keeps a rolling tail window (default 128 chars, bounded extra 128 chars to
    avoid splitting mid-token) so secrets/PII spanning chunk boundaries are
    assembled and scrubbed or blocked before leaving the stream.
    """

    def __init__(
        self,
        scanners: Sequence[BaseScanner],
        *,
        mode: RedactionMode = RedactionMode.REDACT,
        bus: Optional[EventBus] = None,
        window_chars: int = _DEFAULT_STREAM_HOLDBACK_CHARS,
        max_extra_chars: int = _DEFAULT_STREAM_EXTRA_CHARS,
        alert_mode_label: str = "stream_pre_yield",
        audit_logger: Optional[Any] = None,
    ) -> None:
        self._scanners = list(scanners)
        self._mode = mode
        self._bus = bus
        self._window = max(64, int(window_chars))
        self._max_extra = max(64, int(max_extra_chars))
        self._alert_mode_label = alert_mode_label
        self._audit_logger = audit_logger
        self._pending: List[str] = []
        self._findings: List[Any] = []
        self._emitted_alert = False

    @property
    def findings(self) -> List[Any]:
        return list(self._findings)

    def _emit_event(
        self,
        findings: Sequence[Any],
        *,
        blocked: bool,
    ) -> None:
        finding_dicts = [
            {
                "pattern": f.pattern_name,
                "threat": f.threat_level.value,
                "description": f.description,
            }
            for f in findings
        ]
        if self._audit_logger is not None:
            try:
                from openjarvis.security.types import AuditEvent, AuditEventType

                etype = (
                    AuditEventType.TOOL_CALL_DENIED
                    if blocked
                    else AuditEventType.TOOL_CALL_SUCCEEDED
                )
                self._audit_logger.log_audit(
                    AuditEvent(
                        event_type=etype,
                        tool_name="streaming_output",
                        action_type="stream_redaction",
                        outcome="blocked" if blocked else "redacted",
                        reason=(
                            "N7 streaming output blocked/redacted: "
                            f"{len(finding_dicts)} finding(s)"
                        ),
                        error_code="StreamingSecretBlocked" if blocked else "",
                        params_summary={"findings": finding_dicts},
                    )
                )
            except Exception:
                pass
        if self._bus is not None:
            if blocked:
                self._bus.publish(
                    EventType.SECURITY_BLOCK,
                    {
                        "direction": "output",
                        "findings": finding_dicts,
                        "mode": "block",
                    },
                )
            elif not self._emitted_alert:
                self._emitted_alert = True
                self._bus.publish(
                    EventType.SECURITY_ALERT,
                    {
                        "direction": "output",
                        "findings": finding_dicts,
                        "mode": self._alert_mode_label,
                    },
                )

    def _handle_buffer_findings(self, text: str, result: ScanResult) -> str:
        self._findings.extend(result.findings)
        if self._mode == RedactionMode.BLOCK:
            self._emit_event(result.findings, blocked=True)
            raise SecurityBlockError(
                f"Security scan blocked output: "
                f"{len(result.findings)} finding(s) detected"
            )
        # N7: pre-yield redaction applies in both REDACT and WARN streaming modes
        # so raw secrets/PII are never yielded to downstream consumers.
        self._emit_event(self._findings, blocked=False)
        return _redact_with_scanners(self._scanners, text, result)

    def _safe_split_index(self, joined: str) -> int:
        base_cut = len(joined) - self._window
        if base_cut <= 0:
            return 0
        floor = max(0, base_cut - self._max_extra)
        for idx in range(base_cut, floor, -1):
            if _STREAM_SAFE_BOUNDARY_RE.match(joined[idx - 1]):
                return idx
        return base_cut

    def _release_clean_prefix(self, safe_chars: int) -> List[str]:
        if safe_chars <= 0:
            return []
        emitted: List[str] = []
        remaining_cut = safe_chars
        while self._pending and remaining_cut > 0:
            head = self._pending[0]
            if len(head) <= remaining_cut:
                emitted.append(self._pending.pop(0))
                remaining_cut -= len(head)
            else:
                emitted.append(head[:remaining_cut])
                self._pending[0] = head[remaining_cut:]
                remaining_cut = 0
        return emitted

    def feed(self, token: str) -> List[str]:
        """Accept a streamed text fragment and yield only safely scrubbed text."""
        if not token:
            return []
        self._pending.append(token)
        joined = "".join(self._pending)
        scan_res = _merge_scans(self._scanners, joined)

        if not scan_res.clean:
            if self._mode == RedactionMode.BLOCK:
                self._pending.clear()
                self._handle_buffer_findings(joined, scan_res)
            # Wait if any matched text ends near the live buffer edge so trailing
            # secret suffix characters arriving next get scrubbed together.
            max_end = 0
            for f in scan_res.findings:
                matched = getattr(f, "matched_text", "")
                if matched:
                    pos = joined.rfind(matched)
                    if pos >= 0:
                        max_end = max(max_end, pos + len(matched))
            near_edge = max_end > len(joined) - 64
            if near_edge and len(joined) <= self._window + self._max_extra:
                return []
            scrubbed = self._handle_buffer_findings(joined, scan_res)
            if len(scrubbed) <= self._window:
                self._pending = [scrubbed]
                return []
            cut = self._safe_split_index(scrubbed)
            if cut <= 0:
                self._pending = [scrubbed]
                return []
            self._pending = [scrubbed[cut:]]
            return [scrubbed[:cut]]

        if len(joined) <= self._window:
            return []
        cut = self._safe_split_index(joined)
        return self._release_clean_prefix(cut)

    def flush(self) -> List[str]:
        """Flush buffered text at stream end after scanning and scrubbing."""
        if not self._pending:
            return []
        pending = list(self._pending)
        self._pending.clear()
        joined = "".join(pending)
        scan_res = _merge_scans(self._scanners, joined)
        if scan_res.clean:
            return pending
        scrubbed = self._handle_buffer_findings(joined, scan_res)
        return [scrubbed] if scrubbed else []


class GuardrailsEngine(InferenceEngine):
    """Wraps an existing ``InferenceEngine`` with security scanning.

    Not registered in ``EngineRegistry`` — instantiated dynamically to wrap
    any engine at runtime.

    Parameters
    ----------
    engine:
        The wrapped inference engine.
    scanners:
        List of scanners to run.  Defaults to ``SecretScanner`` + ``PIIScanner``.
    mode:
        Action taken on findings: WARN, REDACT, or BLOCK.
    scan_input:
        Whether to scan input messages.
    scan_output:
        Whether to scan output content.
    bus:
        Optional event bus for publishing security events.
    """

    def __init__(
        self,
        engine: InferenceEngine,
        *,
        scanners: Optional[List[BaseScanner]] = None,
        mode: RedactionMode = RedactionMode.WARN,
        scan_input: bool = True,
        scan_output: bool = True,
        audit_logger: Optional[Any] = None,
        bus: Optional[EventBus] = None,
    ) -> None:
        self._engine = engine
        self._scanners: List[BaseScanner] = (
            scanners
            if scanners is not None
            else [
                SecretScanner(),
                PIIScanner(),
            ]
        )
        self._mode = mode
        self._scan_input = scan_input
        self._scan_output = scan_output
        self._audit_logger = audit_logger
        self._bus = bus

    def set_audit_logger(self, audit_logger: Optional[Any]) -> None:
        """Bind an F11 AuditLogger for boundary enforcement auditing."""
        self._audit_logger = audit_logger

    # -- properties ----------------------------------------------------------

    @property
    def engine_id(self) -> str:  # type: ignore[override]
        """Delegate to the wrapped engine."""
        return self._engine.engine_id

    # -- scanning helpers ----------------------------------------------------

    def _scan_text(self, text: str) -> ScanResult:
        """Run all scanners on *text* and merge findings."""
        return _merge_scans(self._scanners, text)

    def _redact_text(self, text: str) -> str:
        """Run all scanners' redact() on *text*."""
        return _redact_with_scanners(self._scanners, text)

    def _handle_findings(
        self,
        text: str,
        result: ScanResult,
        direction: str,
    ) -> str:
        """Apply the configured mode to findings.

        Parameters
        ----------
        text:
            The original text.
        result:
            Scan result containing findings.
        direction:
            ``"input"`` or ``"output"`` — used in event data.

        Returns
        -------
        str
            Possibly modified text (unchanged for WARN, redacted for REDACT).

        Raises
        ------
        SecurityBlockError
            If mode is BLOCK.
        """
        finding_dicts = [
            {
                "pattern": f.pattern_name,
                "threat": f.threat_level.value,
                "description": f.description,
            }
            for f in result.findings
        ]

        if self._mode == RedactionMode.WARN:
            if self._bus:
                self._bus.publish(
                    EventType.SECURITY_ALERT,
                    {
                        "direction": direction,
                        "findings": finding_dicts,
                        "mode": "warn",
                    },
                )
            return text

        if self._mode == RedactionMode.REDACT:
            if self._bus:
                self._bus.publish(
                    EventType.SECURITY_ALERT,
                    {
                        "direction": direction,
                        "findings": finding_dicts,
                        "mode": "redact",
                    },
                )
            return self._redact_text(text)

        # BLOCK mode
        if self._bus:
            self._bus.publish(
                EventType.SECURITY_BLOCK,
                {
                    "direction": direction,
                    "findings": finding_dicts,
                    "mode": "block",
                },
            )
        raise SecurityBlockError(
            f"Security scan blocked {direction}: "
            f"{len(result.findings)} finding(s) detected"
        )

    def _prepare_messages(
        self,
        messages: Sequence[Message],
        *,
        model: str = "",
    ) -> Sequence[Message]:
        """Enforce N6 cloud boundary and apply input policy."""
        enforce_cloud_egress(
            messages,
            model=model,
            engine=self._engine,
            destination="guardrails",
            audit_logger=self._audit_logger,
            bus=self._bus,
        )
        # Scan input messages
        if self._scan_input:
            processed = list(messages)
            for i, msg in enumerate(processed):
                if msg.content:
                    result = self._scan_text(msg.content)
                    if not result.clean:
                        processed[i] = Message(
                            role=msg.role,
                            content=self._handle_findings(
                                msg.content,
                                result,
                                "input",
                            ),
                            name=msg.name,
                            tool_calls=msg.tool_calls,
                            tool_call_id=msg.tool_call_id,
                            metadata=msg.metadata,
                            images=msg.images,
                        )
            return processed

        return messages

    # -- InferenceEngine interface -------------------------------------------

    def generate(
        self,
        messages: Sequence[Message],
        *,
        model: str,
        temperature: float = 0.7,
        max_tokens: int = 1024,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Scan input, call wrapped engine, scan output."""
        messages = self._prepare_messages(messages, model=model)

        # Call wrapped engine
        response = self._engine.generate(
            messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            **kwargs,
        )

        # Scan output
        if self._scan_output:
            content = response.get("content", "")
            if content:
                result = self._scan_text(content)
                if not result.clean:
                    response["content"] = self._handle_findings(
                        content, result, "output"
                    )

        return response

    async def stream(
        self,
        messages: Sequence[Message],
        *,
        model: str,
        temperature: float = 0.7,
        max_tokens: int = 1024,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Scan input and apply rolling pre-yield redaction on output tokens."""
        messages = self._prepare_messages(messages, model=model)
        redactor = (
            StreamingRedactor(
                self._scanners,
                mode=self._mode,
                bus=self._bus,
                alert_mode_label="stream_pre_yield",
                audit_logger=self._audit_logger,
            )
            if self._scan_output
            else None
        )
        async for token in self._engine.stream(
            messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            **kwargs,
        ):
            if redactor is None:
                yield token
                continue
            for safe_tok in redactor.feed(token):
                yield safe_tok

        if redactor is not None:
            for safe_tok in redactor.flush():
                yield safe_tok

    def _scrub_chunk_metadata(
        self,
        chunk: StreamChunk,
        redactor: StreamingRedactor,
    ) -> StreamChunk:
        """Scan and scrub secrets inside tool_calls/content_blocks/tool_results."""
        changed = False
        new_tool_calls = chunk.tool_calls
        new_content_blocks = chunk.content_blocks
        new_tool_results = chunk.tool_results

        def _scrub_value(val: Any) -> Any:
            nonlocal changed
            if isinstance(val, str):
                res = _merge_scans(self._scanners, val)
                if not res.clean:
                    changed = True
                    return redactor._handle_buffer_findings(val, res)
                return val
            if isinstance(val, dict):
                return {k: _scrub_value(v) for k, v in val.items()}
            if isinstance(val, list):
                return [_scrub_value(v) for v in val]
            return val

        if chunk.tool_calls is not None:
            new_tool_calls = _scrub_value(chunk.tool_calls)
        if chunk.content_blocks is not None:
            new_content_blocks = _scrub_value(chunk.content_blocks)
        if chunk.tool_results is not None:
            new_tool_results = _scrub_value(chunk.tool_results)

        if not changed:
            return chunk
        return replace(
            chunk,
            tool_calls=new_tool_calls,
            content_blocks=new_content_blocks,
            tool_results=new_tool_results,
        )

    async def stream_full(
        self,
        messages: Sequence[Message],
        *,
        model: str,
        temperature: float = 0.7,
        max_tokens: int = 1024,
        **kwargs: Any,
    ) -> AsyncIterator["StreamChunk"]:
        """Scan input and apply rolling pre-yield redaction on output chunks."""
        messages = self._prepare_messages(messages, model=model)
        if not self._scan_output:
            async for chunk in self._engine.stream_full(
                messages,
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                **kwargs,
            ):
                yield chunk
            return

        redactor = StreamingRedactor(
            self._scanners,
            mode=self._mode,
            bus=self._bus,
            alert_mode_label="stream_full_pre_yield",
            audit_logger=self._audit_logger,
        )
        pending_chunks: List[StreamChunk] = []
        async for raw_chunk in self._engine.stream_full(
            messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            **kwargs,
        ):
            chunk = self._scrub_chunk_metadata(raw_chunk, redactor)
            has_non_text = any(
                val is not None
                for val in (
                    chunk.tool_calls,
                    chunk.content_blocks,
                    chunk.tool_results,
                    chunk.finish_reason,
                    chunk.usage,
                )
            )
            if chunk.content:
                released = redactor.feed(chunk.content)
                if released and not pending_chunks and not has_non_text:
                    for piece in released:
                        yield StreamChunk(content=piece)
                else:
                    for piece in released:
                        yield StreamChunk(content=piece)
                    if released and pending_chunks:
                        for pc in pending_chunks:
                            yield pc
                        pending_chunks.clear()
                    if has_non_text:
                        pending_chunks.append(replace(chunk, content=""))
            elif has_non_text:
                if not redactor._pending:
                    yield chunk
                else:
                    pending_chunks.append(chunk)

        flushed = redactor.flush()
        if len(flushed) == 1 and pending_chunks:
            yield StreamChunk(content=flushed[0])
            for pc in pending_chunks:
                if any(
                    v is not None
                    for v in (
                        pc.tool_calls,
                        pc.content_blocks,
                        pc.tool_results,
                        pc.finish_reason,
                        pc.usage,
                    )
                ):
                    yield pc
        else:
            for piece in flushed:
                yield StreamChunk(content=piece)
            for pc in pending_chunks:
                yield pc

    def list_models(self) -> List[str]:
        """Delegate to wrapped engine."""
        return self._engine.list_models()

    def health(self) -> bool:
        """Delegate to wrapped engine."""
        return self._engine.health()

    def close(self) -> None:
        """Release resources held by the wrapped engine."""
        self._engine.close()


__all__ = ["GuardrailsEngine", "SecurityBlockError", "StreamingRedactor"]
