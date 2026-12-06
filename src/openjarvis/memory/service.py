"""Persistent memory service: async fact extraction integrated into core.

``MemoryService`` runs fact extraction on a dedicated background thread so it
never blocks ``jarvis serve`` request handling or the ``jarvis chat`` REPL.
Callers hand off an exchange via :meth:`submit`, which enqueues the work and
returns immediately — the slow model call and disk write happen out of band.
The worker swallows every per-job error (including ``BrokenPipeError`` when a
client disconnects mid-extraction), so a flaky extraction model can never take
down the host process.

The service is started and stopped as part of the OpenJarvis lifecycle (see
``cli/serve.py`` and ``cli/chat_cmd.py``) and is configured through the
``[memory]`` section of ``config.toml``.
"""

from __future__ import annotations

import inspect
import logging
import queue
import threading
import time
from typing import Any, List, Optional

from openjarvis.core.events import Event, EventBus, EventType
from openjarvis.memory.extractor import FactExtractor
from openjarvis.memory.store import (
    SOURCE_TYPE_EXTERNAL,
    SOURCE_TYPE_SESSION_EXTRACT,
    TRUST_AUTO,
    TRUST_TRUSTED,
    TRUST_UNTRUSTED,
    Fact,
    FactStore,
    create_fact_store,
)

logger = logging.getLogger(__name__)

# Only these severities suppress a whole exchange; see _blocks_exchange().
_BLOCKING_THREAT_LEVELS = frozenset({"high", "critical"})

# Sentinel pushed onto the queue to wake the worker for shutdown.
_STOP = object()


class MemoryService:
    """Background long-term-memory extraction and persistence service."""

    def __init__(
        self,
        store: FactStore,
        extractor: FactExtractor,
        *,
        event_bus: EventBus | None = None,
        scanner: Any = None,
        max_queue: int = 256,
        audit_logger: Any = None,
        pending_store: Any = None,
        default_ttl_seconds: Optional[float] = None,
    ) -> None:
        self._store = store
        self._extractor = extractor
        self._event_bus = event_bus
        self._scanner = scanner
        self._audit_logger = audit_logger
        self._pending_store = pending_store
        self._default_ttl_seconds = (
            float(default_ttl_seconds)
            if default_ttl_seconds is not None and float(default_ttl_seconds) > 0
            else None
        )
        self._subscribed = False
        self._queue: "queue.Queue[Any]" = queue.Queue(maxsize=max(1, max_queue))
        self._thread: Optional[threading.Thread] = None
        self._running = threading.Event()

    def set_audit_logger(self, audit_logger: Any) -> None:
        """Bind an F11 AuditLogger for memory provenance/taint auditing."""
        self._audit_logger = audit_logger

    def set_pending_store(self, pending_store: Any) -> None:
        """Bind a PendingMemoryStore for external/tainted review workflows."""
        self._pending_store = pending_store

    @property
    def pending_store(self) -> Any:
        return self._pending_store

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Start the background worker thread (idempotent)."""
        if self._running.is_set():
            return
        self._running.set()
        self._subscribe_events()
        self._thread = threading.Thread(
            target=self._loop,
            name="memory-service",
            daemon=True,
        )
        self._thread.start()
        logger.debug("Memory service started")

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the worker to drain and stop, then join it (idempotent)."""
        if not self._running.is_set():
            return
        self._running.clear()
        try:
            self._queue.put_nowait(_STOP)
        except queue.Full:
            pass  # worker will notice the cleared flag on its next loop
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)
        self._thread = None
        self._unsubscribe_events()
        logger.debug("Memory service stopped")

    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    # -- submission ---------------------------------------------------------

    def submit(
        self,
        user_text: str,
        assistant_text: str = "",
        *,
        source: str = "",
        tainted: Optional[bool] = None,
    ) -> bool:
        """Queue an exchange for extraction. Non-blocking; never raises.

        Returns True if the job was enqueued, False if the service is not
        running or the queue is full (in which case the exchange is dropped
        rather than blocking the caller — extraction is best-effort).
        """
        if not self._running.is_set():
            return False
        if not user_text or not user_text.strip():
            return False
        from openjarvis.security.taint import (
            get_active_run_taint,
            is_external_memory_source,
        )

        is_tainted = bool(tainted) or is_external_memory_source(source)
        if not is_tainted:
            active = get_active_run_taint()
            if active is not None:
                t, _, c = active.status_tuple()
                is_tainted = t or c
        try:
            self._queue.put_nowait((user_text, assistant_text, source, is_tainted))
            return True
        except queue.Full:
            logger.debug("Memory service queue full; dropping exchange")
            return False

    def _subscribe_events(self) -> None:
        """Subscribe to lifecycle events that feed automatic memory."""
        if self._event_bus is None or self._subscribed:
            return
        self._event_bus.subscribe(
            EventType.CHAT_EXCHANGE_COMPLETED,
            self._on_completed_exchange,
        )
        self._subscribed = True

    def _unsubscribe_events(self) -> None:
        """Unsubscribe from lifecycle events (idempotent)."""
        if self._event_bus is None or not self._subscribed:
            return
        self._event_bus.unsubscribe(
            EventType.CHAT_EXCHANGE_COMPLETED,
            self._on_completed_exchange,
        )
        self._subscribed = False

    def _on_completed_exchange(self, event: Event) -> None:
        """Queue a completed chat exchange published on the event bus."""
        data = event.data or {}
        self.submit(
            str(data.get("user_text", "") or ""),
            str(data.get("assistant_text", "") or ""),
            source=str(data.get("source", "") or ""),
            tainted=bool(data.get("tainted", False)),
        )

    # -- worker -------------------------------------------------------------

    def _loop(self) -> None:
        while True:
            try:
                job = self._queue.get(timeout=0.5)
            except queue.Empty:
                if not self._running.is_set():
                    break
                continue
            if job is _STOP:
                self._queue.task_done()
                break
            try:
                self._process(job)
            except Exception:  # noqa: BLE001 — a bad job must not kill the worker
                logger.debug("Memory extraction job failed", exc_info=True)
            finally:
                self._queue.task_done()
            if not self._running.is_set() and self._queue.empty():
                break

    def _scan(self, text: str) -> Optional[Any]:
        """Run the injection scanner, or return ``None`` when it is absent or
        errors. Scanning fails *open*: an outage must not silently switch off
        memory capture."""
        if self._scanner is None:
            return None
        try:
            return self._scanner.scan(text)
        except BaseException as exc:  # noqa: BLE001 — scanning is best-effort
            # PyO3 deliberately exposes a Rust panic as ``PanicException``, a
            # direct BaseException subclass. Keep the memory worker alive if a
            # native scanner ever panics, while preserving Python's control-
            # flow exceptions instead of swallowing shutdown/interrupts.
            rust_panic = (
                exc.__class__.__module__ == "pyo3_runtime"
                and exc.__class__.__name__ == "PanicException"
            )
            if not isinstance(exc, Exception) and not rust_panic:
                raise
            logger.debug("Injection scan failed; proceeding (fail-open)", exc_info=True)
            return None

    @staticmethod
    def _flagged(result: Any) -> bool:
        """True if *result* carries any finding at all."""
        return result is not None and not getattr(result, "is_clean", True)

    @classmethod
    def _blocks_exchange(cls, result: Any) -> bool:
        """True only for a *severe* finding.

        Dropping an exchange is destructive and unrecoverable, so it is
        reserved for HIGH/CRITICAL hits. Lower-severity patterns (a pasted
        shell one-liner, a role-delimiter fence quoted in a code discussion)
        are ordinary developer traffic; those exchanges are still extracted,
        and anything suspicious is caught per-fact by the quarantine tier.
        """
        if not cls._flagged(result):
            return False
        level = getattr(result, "threat_level", "")
        name = str(getattr(level, "value", level) or "").strip().lower()
        return name in _BLOCKING_THREAT_LEVELS

    def _emit_n4_quarantine_audit(self, *, source: str, count: int) -> None:
        from openjarvis.security.boundary import _resolve_audit_logger

        audit = _resolve_audit_logger(self._audit_logger)
        ev = None
        persisted = False
        try:
            from openjarvis.security.types import AuditEvent, AuditEventType

            ev = AuditEvent(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                tool_name="memory_service",
                action_type="memory_write_quarantined",
                target=source or "external",
                risk_tier="medium",
                outcome="quarantined",
                reason=(
                    "N4: external/tainted memory facts quarantined pending user review"
                ),
                error_code="UntrustedMemoryQuarantined",
                params_summary={
                    "never_list": "N4",
                    "source": source or "tainted_run",
                    "fact_count": count,
                },
            )
            if audit is not None:
                audit.log_audit(ev)
                persisted = True
        except Exception as exc:
            logger.debug("Audit write failed on N4 quarantine: %s", exc)
        if (
            ev is not None
            and self._event_bus is not None
            and hasattr(self._event_bus, "publish_audit_event")
        ):
            try:
                self._event_bus.publish_audit_event(
                    {**ev.to_dict(), "_audit_persisted": persisted}
                )
            except Exception:
                pass

    def _store_fact_with_provenance(
        self,
        text: str,
        *,
        source: str,
        trust: str,
        source_type: str,
        confidence: float,
        expires_at: Optional[float],
        confirmed_by: str = "",
    ) -> bool:
        sig = inspect.signature(self._store.add_with_trust)
        if "source_type" in sig.parameters:
            return bool(
                self._store.add_with_trust(
                    text,
                    source=source,
                    trust=trust,
                    source_type=source_type,
                    confidence=confidence,
                    expires_at=expires_at,
                    confirmed_by=confirmed_by,
                )
            )
        return bool(self._store.add_with_trust(text, source=source, trust=trust))

    def _stage_pending_suggestion(
        self,
        text: str,
        *,
        source: str,
        source_type: str,
        confidence: float,
        expires_at: Optional[float],
    ) -> None:
        if self._pending_store is None:
            return
        try:
            self._pending_store.stage(
                text,
                source=source,
                source_type=source_type,
                confidence=confidence,
                expires_at=expires_at,
                audit_logger=self._audit_logger,
                bus=self._event_bus,
            )
        except Exception as exc:
            logger.debug("Staging pending memory failed: %s", exc)

    def _process(self, job: Any) -> None:
        if len(job) == 4:
            user_text, assistant_text, source, is_tainted = job
        else:
            user_text, assistant_text = job
            source, is_tainted = "", False
        # Scan BEFORE extraction so an overt injection attempt never reaches the
        # extraction model or the store at all.
        if self._blocks_exchange(self._scan(f"{user_text}\n{assistant_text}")):
            # info, not debug: a silently-dropped exchange must be distinguishable
            # from "nothing to extract" in the logs.
            logger.info("Memory extraction skipped: injection detected in exchange")
            return
        if hasattr(self._extractor, "extract_with_provenance"):
            extracted = self._extractor.extract_with_provenance(
                user_text, assistant_text
            )
            items = [
                (str(item.text), float(getattr(item, "confidence", 0.85)))
                for item in extracted
                if getattr(item, "text", "")
            ]
        else:
            raw_facts = self._extractor.extract(user_text, assistant_text)
            items = [(str(f), 0.8) for f in raw_facts if str(f or "").strip()]
        if not items:
            return
        expires_at = (
            time.time() + self._default_ttl_seconds
            if self._default_ttl_seconds is not None
            else None
        )
        if is_tainted:
            # N4: external/tainted content never writes auto-recallable long-term
            # memory without explicit Phase 2 user review; quarantine + stage + audit.
            src = source or "external"
            stored = 0
            for text, conf in items:
                if self._store_fact_with_provenance(
                    text,
                    source=src,
                    trust=TRUST_UNTRUSTED,
                    source_type=SOURCE_TYPE_EXTERNAL,
                    confidence=conf,
                    expires_at=expires_at,
                ):
                    stored += 1
                self._stage_pending_suggestion(
                    text,
                    source=src,
                    source_type=SOURCE_TYPE_EXTERNAL,
                    confidence=conf,
                    expires_at=expires_at,
                )
            self._emit_n4_quarantine_audit(source=source, count=len(items))
            logger.info(
                "Memory N4: quarantined %d extracted fact(s) from %s",
                stored,
                source or "tainted_run",
            )
            return
        # Provenance is per fact, not per exchange: a fact whose own text trips
        # the scanner is quarantined (stored for audit, filtered out of every
        # model-facing path), while clean facts stay recallable — otherwise
        # tagging everything "untrusted" would make automatic memory write-only.
        clean: List[tuple[str, float]] = []
        quarantined: List[tuple[str, float]] = []
        for fact_text, conf in items:
            bucket = quarantined if self._flagged(self._scan(fact_text)) else clean
            bucket.append((fact_text, conf))
        src = source or "auto"
        stored = 0
        for text, conf in clean:
            if self._store_fact_with_provenance(
                text,
                source=src,
                trust=TRUST_AUTO,
                source_type=SOURCE_TYPE_SESSION_EXTRACT,
                confidence=conf,
                expires_at=expires_at,
            ):
                stored += 1
        if quarantined:
            for text, conf in quarantined:
                if self._store_fact_with_provenance(
                    text,
                    source=src,
                    trust=TRUST_UNTRUSTED,
                    source_type=SOURCE_TYPE_SESSION_EXTRACT,
                    confidence=conf,
                    expires_at=expires_at,
                ):
                    stored += 1
                self._stage_pending_suggestion(
                    text,
                    source=src,
                    source_type=SOURCE_TYPE_SESSION_EXTRACT,
                    confidence=conf,
                    expires_at=expires_at,
                )
            logger.info(
                "Memory: quarantined %d extracted fact(s) as untrusted",
                len(quarantined),
            )
        if stored:
            logger.debug("Memory service stored %d new fact(s)", stored)

    # -- store & review passthroughs ----------------------------------------

    def list_facts(self) -> List[Fact]:
        return self._store.list()

    def clear_facts(self) -> int:
        return self._store.clear()

    def fact_count(self) -> int:
        return self._store.count()

    def prune_expired(self, *, now: Optional[float] = None) -> int:
        """Prune expired facts and expired pending suggestions."""
        removed = 0
        if hasattr(self._store, "prune_expired"):
            removed += int(self._store.prune_expired(now=now))
        if self._pending_store is not None and hasattr(
            self._pending_store, "prune_expired"
        ):
            removed += int(self._pending_store.prune_expired(now=now))
        return removed

    def review_suggestion(
        self,
        suggestion_id: str,
        decision: str,
        *,
        new_text: Optional[str] = None,
        confirmed_by: str = "user",
        reason: str = "",
        expires_at: float | int | str | None = None,
    ) -> Any:
        """Apply accept/edit/reject on a PendingMemoryStore suggestion and promote."""
        if self._pending_store is None:
            raise RuntimeError("No pending memory store configured")
        act = (decision or "").strip().lower()
        actor = str(confirmed_by or "user").strip() or "user"
        if act == "accept":
            item = self._pending_store.accept(
                suggestion_id,
                confirmed_by=actor,
                audit_logger=self._audit_logger,
                bus=self._event_bus,
            )
        elif act == "edit":
            item = self._pending_store.edit(
                suggestion_id,
                new_text or "",
                confirmed_by=actor,
                expires_at=(expires_at if expires_at is not None else ...),
                audit_logger=self._audit_logger,
                bus=self._event_bus,
            )
        elif act == "reject":
            item = self._pending_store.reject(
                suggestion_id,
                confirmed_by=actor,
                reason=reason,
                audit_logger=self._audit_logger,
                bus=self._event_bus,
            )
            # Also drop any matching quarantined copy from FactStore if present.
            if hasattr(self._store, "reject_fact"):
                for idx, fact in enumerate(self._store.list()):
                    if fact.text == item.text and not fact.trusted_for_recall:
                        self._store.reject_fact(idx, fact.text)
                        break
            return item
        else:
            raise ValueError(f"Unsupported review decision: {decision!r}")

        # Promote matching untrusted fact or store newly reviewed trusted fact.
        promoted = False
        for idx, fact in enumerate(self._store.list()):
            if fact.text == item.text or (
                act == "edit"
                and fact.source == item.source
                and not fact.trusted_for_recall
            ):
                if self._store.promote_reviewed(
                    idx,
                    fact.text,
                    confirmed_by=actor,
                    new_text=item.text if act == "edit" else None,
                ):
                    promoted = True
                    break
        if not promoted:
            self._store_fact_with_provenance(
                item.text,
                source=item.source or "review",
                trust=TRUST_TRUSTED,
                source_type=item.source_type,
                confidence=item.confidence,
                expires_at=item.expires_at,
                confirmed_by=actor,
            )
            for idx, fact in enumerate(self._store.list()):
                if fact.text == item.text and not fact.trusted_for_recall:
                    self._store.set_trust(idx, TRUST_TRUSTED)
                    break
        return item


def build_memory_service(
    config: Any,
    engine: Any,
    default_model: str = "",
    *,
    event_bus: EventBus | None = None,
) -> Optional[MemoryService]:
    """Build a :class:`MemoryService` from config, or ``None`` if disabled.

    Reads the ``[memory]`` section (``config.memory`` / ``config.tools.storage``)
    for ``enabled``, ``backend``, ``extraction_model``, ``max_facts`` and
    ``facts_path``.  Returns ``None`` when memory is disabled or no engine /
    extraction model is available, so callers can simply do::

        svc = build_memory_service(config, engine, model)
        if svc is not None:
            svc.start()
    """
    mem = getattr(config, "memory", None)
    if mem is None or not getattr(mem, "enabled", False):
        return None
    if engine is None:
        return None

    model = getattr(mem, "extraction_model", "") or default_model
    if not model:
        logger.debug("Memory service disabled: no extraction model available")
        return None

    store = create_fact_store(
        getattr(mem, "backend", "local"),
        path=getattr(mem, "facts_path", None),
        max_facts=getattr(mem, "max_facts", 1000),
    )
    pending_store = None
    pending_db = getattr(mem, "pending_db_path", "")
    if pending_db:
        from openjarvis.memory.pending import PendingMemoryStore

        pending_store = PendingMemoryStore(db_path=pending_db, bus=event_bus)
    extractor = FactExtractor(engine, model)
    return MemoryService(
        store,
        extractor,
        event_bus=event_bus,
        scanner=_build_scanner(),
        pending_store=pending_store,
        default_ttl_seconds=getattr(mem, "default_fact_ttl_seconds", 0.0),
    )


def _build_scanner() -> Any:
    """Construct an injection scanner, or ``None`` if unavailable. Never raises —
    memory must work even if the security module can't load."""
    try:
        from openjarvis.security.injection_scanner import InjectionScanner

        return InjectionScanner()
    except Exception:  # noqa: BLE001 — scanner is an optional defence layer
        logger.debug(
            "Injection scanner unavailable; memory capture unguarded", exc_info=True
        )
        return None


def publish_completed_exchange(
    bus: EventBus | None,
    user_text: str,
    assistant_text: str = "",
    *,
    source: str = "",
) -> bool:
    """Publish a completed chat exchange for lifecycle subscribers."""
    if bus is None or not user_text or not user_text.strip():
        return False
    bus.publish(
        EventType.CHAT_EXCHANGE_COMPLETED,
        {
            "user_text": user_text,
            "assistant_text": assistant_text or "",
            "source": source,
        },
    )
    return True


__all__ = ["MemoryService", "build_memory_service", "publish_completed_exchange"]
