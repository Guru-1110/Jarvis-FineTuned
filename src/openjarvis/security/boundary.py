"""BoundaryGuard — scans content at device exit points.

Wraps SecretScanner and PIIScanner to redact, warn, or block
secrets and PII before data leaves the device via cloud engines
or external tool calls.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import replace
from enum import Enum
from typing import TYPE_CHECKING, Any, Iterator, List, Mapping, Optional, Sequence

from openjarvis.core.types import ToolCall

if TYPE_CHECKING:
    from openjarvis.core.events import EventBus
    from openjarvis.security._stubs import BaseScanner

logger = logging.getLogger(__name__)

_ACTIVE_CLOUD_AUDIT: ContextVar[Any] = ContextVar("_active_cloud_audit", default=None)
_RUNTIME_AUDIT_REFS: list[Any] = []


class DataClassification(str, Enum):
    """Runtime egress classification labels for N6 Local-only boundary."""

    LOCAL_ONLY = "local_only"
    CLOUD_SAFE = "cloud_safe"


@contextmanager
def cloud_audit_scope(audit_logger: Any) -> Iterator[None]:
    """Bind an F11 AuditLogger for direct cloud calls within the current context."""
    token = _ACTIVE_CLOUD_AUDIT.set(audit_logger)
    try:
        yield
    finally:
        _ACTIVE_CLOUD_AUDIT.reset(token)


def register_runtime_audit_logger(audit_logger: Any) -> None:
    """Register a live runtime AuditLogger for fallback cloud egress auditing."""
    if audit_logger is not None:
        _RUNTIME_AUDIT_REFS[:] = [audit_logger]


def _resolve_audit_logger(audit_logger: Any) -> Any:
    if audit_logger is not None:
        return audit_logger
    ctx = _ACTIVE_CLOUD_AUDIT.get()
    if ctx is not None:
        return ctx
    if _RUNTIME_AUDIT_REFS:
        candidate = _RUNTIME_AUDIT_REFS[-1]
        if getattr(candidate, "_conn", None) is not None and not getattr(
            candidate, "_closed", False
        ):
            return candidate
    return None


def _is_mock_obj(obj: Any) -> bool:
    return hasattr(obj, "_mock_return_value") or type(obj).__name__ in {
        "MagicMock",
        "Mock",
        "AsyncMock",
        "NonCallableMock",
    }


def _unwrap_engine_chain(engine: Any) -> list[Any]:
    chain: list[Any] = []
    seen: set[int] = set()
    cur = engine
    for _ in range(16):
        if cur is None or id(cur) in seen:
            break
        seen.add(id(cur))
        chain.append(cur)
        if _is_mock_obj(cur):
            break
        cur_dict = getattr(cur, "__dict__", None)
        if not isinstance(cur_dict, dict):
            break
        nxt = cur_dict.get("_engine")
        if nxt is None:
            nxt = cur_dict.get("_inner")
        if nxt is None:
            nxt = cur_dict.get("engine")
        cur = nxt
    return chain


def _target_is_cloud(
    engine: Any,
    model: str,
    *,
    is_cloud_target: Optional[bool] = None,
) -> bool:
    """Return True if *(engine, model)* resolves to a cloud inference destination."""
    if is_cloud_target is not None:
        return bool(is_cloud_target)

    from openjarvis.security.data_boundary_audit import LOCAL_ENGINE_KEYS
    from openjarvis.server.cloud_router import is_cloud_model

    model_str = str(model or "").strip()
    chain = _unwrap_engine_chain(engine)
    explicit_local = False
    for node in chain:
        if (
            not _is_mock_obj(node)
            and hasattr(node, "_engine_for")
            and callable(node._engine_for)
        ):
            try:
                routed = node._engine_for(model_str)
                if routed is not None and routed is not node:
                    return _target_is_cloud(routed, model_str)
            except Exception:
                pass
        eid = getattr(node, "engine_id", None)
        if not isinstance(eid, str):
            eid = None
        if eid == "cloud" or type(node).__name__ == "CloudEngine":
            return True
        is_cloud_attr = getattr(node, "is_cloud", None)
        if is_cloud_attr is True:
            return True
        if is_cloud_attr is False and eid is not None and eid in LOCAL_ENGINE_KEYS:
            explicit_local = True
        if (
            is_cloud_attr is False
            and not explicit_local
            and not is_cloud_model(model_str)
        ):
            explicit_local = True

    if model_str and is_cloud_model(model_str):
        if explicit_local:
            return False
        if engine is not None:
            try:
                from openjarvis.server.routes import _uses_direct_cloud_router

                return bool(_uses_direct_cloud_router(engine, model_str))
            except Exception:
                return True
        return True
    return False


def _message_classification(msg: Any) -> DataClassification:
    """Fail-closed N6 classifier: non-``cloud_safe`` maps to ``local_only``."""
    raw: Any = None
    meta = getattr(msg, "metadata", None)
    if isinstance(meta, Mapping):
        raw = (
            meta.get("data_class")
            or meta.get("data_classification")
            or meta.get("classification")
        )
    elif isinstance(msg, Mapping):
        inner = msg.get("metadata")
        if isinstance(inner, Mapping):
            raw = (
                inner.get("data_class")
                or inner.get("data_classification")
                or inner.get("classification")
            )
        if raw is None:
            raw = (
                msg.get("data_class")
                or msg.get("data_classification")
                or msg.get("classification")
            )
    if raw is None:
        raw = getattr(msg, "data_class", None) or getattr(
            msg, "data_classification", None
        )

    if isinstance(raw, DataClassification):
        return raw
    if (
        isinstance(raw, str)
        and raw.strip().lower() == DataClassification.CLOUD_SAFE.value
    ):
        return DataClassification.CLOUD_SAFE
    return DataClassification.LOCAL_ONLY


def _emit_cloud_block_audit(
    *,
    reason: str,
    model: str,
    destination: str,
    classification: str,
    message_index: int,
    audit_logger: Any,
    bus: Any,
    actor: str,
) -> None:
    resolved_audit = _resolve_audit_logger(audit_logger)
    ev = None
    persisted = False
    try:
        from openjarvis.security.types import AuditEvent, AuditEventType

        ev = AuditEvent(
            event_type=AuditEventType.TOOL_CALL_DENIED,
            tool_name="cloud_egress",
            action_type="cloud_inference",
            target=str(destination or model or "cloud"),
            risk_tier="high",
            source_run=actor,
            outcome="blocked",
            reason=reason,
            error_code="DataBoundaryViolation",
            params_summary={
                "never_list": "N6",
                "model": str(model),
                "destination": str(destination or "cloud"),
                "classification": classification,
                "message_index": message_index,
            },
            actor=actor,
        )
    except Exception as exc:
        logger.debug("AuditEvent creation failed on N6 block: %s", exc)

    if ev is not None and resolved_audit is not None:
        try:
            resolved_audit.log_audit(ev)
            persisted = True
        except Exception as exc:
            logger.debug("Audit write failed on N6 block: %s", exc)

    if bus is not None:
        try:
            if ev is not None and hasattr(bus, "publish_audit_event"):
                bus.publish_audit_event({**ev.to_dict(), "_audit_persisted": persisted})
            from openjarvis.core.events import Event, EventType

            bus.publish(
                Event(
                    event_type=EventType.SECURITY_ALERT,
                    data={
                        "source": "data_boundary_n6",
                        "never_list": "N6",
                        "destination": str(destination or "cloud"),
                        "model": str(model),
                        "classification": classification,
                        "reason": reason,
                    },
                )
            )
        except Exception as exc:
            logger.debug("Bus publish failed on N6 block: %s", exc)


def enforce_cloud_egress(
    messages: Sequence[Any],
    *,
    model: str = "",
    engine: Any = None,
    destination: str = "",
    is_cloud_target: Optional[bool] = None,
    audit_logger: Any = None,
    bus: Any = None,
    actor: str = "",
) -> None:
    """Single runtime N6 choke point preventing non-cloud-safe data from reaching cloud.

    Unconditional and fail-closed: unclassified payloads default to ``local_only``
    and are blocked whenever the destination is cloud inference. Local models remain
    unrestricted for all classifications.
    """
    if not _target_is_cloud(engine, model, is_cloud_target=is_cloud_target):
        return

    for idx, msg in enumerate(messages):
        cls = _message_classification(msg)
        if cls != DataClassification.CLOUD_SAFE:
            raw_meta = getattr(msg, "metadata", None)
            if isinstance(msg, Mapping) and raw_meta is None:
                raw_meta = msg.get("metadata")
            was_explicit_local = isinstance(raw_meta, Mapping) and str(
                raw_meta.get("data_class")
                or raw_meta.get("data_classification")
                or raw_meta.get("classification")
                or ""
            ).strip().lower() in {"local_only", "local-only", "local"}
            cls_label = "local_only" if was_explicit_local else "unclassified"
            reason = (
                "N6 data boundary blocked: cannot send "
                f"{cls_label} payload to cloud destination "
                f"(model={model or 'cloud'})."
            )
            _emit_cloud_block_audit(
                reason=reason,
                model=model,
                destination=destination or model or "cloud",
                classification=cls_label,
                message_index=idx,
                audit_logger=audit_logger,
                bus=bus,
                actor=actor,
            )
            raise SecurityBlockError(reason)


class SecurityBlockError(Exception):
    """Raised when mode='block' and secrets/PII are detected."""


class BoundaryGuard:
    """Scans outbound content for secrets and PII at device boundaries.

    Parameters
    ----------
    mode:
        Action on findings: ``"redact"`` replaces matches,
        ``"warn"`` logs but passes through, ``"block"`` raises.
    enabled:
        Master switch. When ``False``, all content passes through.
    bus:
        Optional event bus for publishing SECURITY_ALERT events.
    scanners:
        Custom scanners. Defaults to SecretScanner + PIIScanner.
    """

    def __init__(
        self,
        mode: str = "redact",
        *,
        enabled: bool = True,
        bus: Optional["EventBus"] = None,
        scanners: Optional[List["BaseScanner"]] = None,
    ) -> None:
        self._mode = mode
        self._enabled = enabled
        self._bus = bus
        if scanners is not None:
            self._scanners = scanners
        else:
            self._scanners = self._default_scanners()

    @staticmethod
    def _default_scanners() -> List["BaseScanner"]:
        try:
            from openjarvis.security.scanner import PIIScanner, SecretScanner

            return [SecretScanner(), PIIScanner()]
        except (ImportError, Exception) as exc:
            logger.warning(
                "Rust-backed scanners unavailable (%s); "
                "BoundaryGuard running without scanners. "
                "Build the Rust extension: uv run maturin develop",
                exc,
            )
            return []

    def scan_outbound(self, content: str, destination: str) -> str:
        """Scan text before it leaves the device.

        Returns redacted text in ``"redact"`` mode, original text in
        ``"warn"`` mode, or raises ``SecurityBlockError`` in ``"block"``
        mode when findings are detected.
        """
        if not self._enabled or not content:
            return content

        has_findings = False
        redacted = content
        for scanner in self._scanners:
            result = scanner.scan(content)
            if result.findings:
                has_findings = True
                if self._mode == "redact":
                    redacted = scanner.redact(redacted)

        if has_findings:
            self._emit_alert(destination, content)
            if self._mode == "block":
                raise SecurityBlockError(
                    f"Secrets/PII detected in outbound content to {destination}"
                )
            if self._mode == "warn":
                logger.warning(
                    "Secrets/PII detected in outbound content to %s", destination
                )
                return content
            return redacted

        return content

    def check_outbound(self, tool_call: ToolCall) -> ToolCall:
        """Scan tool call arguments before execution.

        Returns a new ToolCall with redacted arguments if needed.
        """
        if not self._enabled or not tool_call.arguments:
            return tool_call

        redacted_args = self.scan_outbound(
            tool_call.arguments, destination=f"tool:{tool_call.name}"
        )
        if redacted_args != tool_call.arguments:
            return replace(tool_call, arguments=redacted_args)
        return tool_call

    def _emit_alert(self, destination: str, content: str) -> None:
        if self._bus is None:
            return
        try:
            from openjarvis.core.events import EventType

            self._bus.publish(
                EventType.SECURITY_ALERT,
                {
                    "source": "boundary_guard",
                    "destination": destination,
                    "mode": self._mode,
                    "content_preview": content[:80],
                },
            )
        except Exception:
            logger.debug("Failed to emit security alert event", exc_info=True)


__all__ = [
    "BoundaryGuard",
    "DataClassification",
    "SecurityBlockError",
    "cloud_audit_scope",
    "enforce_cloud_egress",
    "register_runtime_audit_logger",
]
