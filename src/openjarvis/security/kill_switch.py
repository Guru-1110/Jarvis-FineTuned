"""Global kill switch — fail-closed emergency halt across agents, jobs, and tools.

Design guarantees (PRD §4 / §8, F12):
- **Single source of truth**: Process-wide reload-stable singleton
  (``get_kill_switch()``) backed by a durable JSON state file written atomically.
- **Fail-closed persistence**: If the persisted state file exists and is
  corrupted, truncated, unreadable, or has an unknown state, the switch treats
  itself as ``ACTIVE`` (engaged) until an explicit ``release(actor, confirm=True)``
  overwrites the file cleanly.
- **Cross-process visibility**: Independent worker processes refresh cached
  state against the persisted file at most once every ``poll_interval_seconds``
  (clamped <= 0.5 s), guaranteeing propagation well within the 2-second SLA.
- **Safety over logging on engage**: Calling ``engage(actor, reason)`` writes
  the durable ACTIVE state and triggers cooperative cancellation hooks *before*
  emitting audit records. If writing to the audit log fails on engage, the
  switch remains **ENGAGED** and logs a redacted warning.
- **Fail-closed on release**: Calling ``release(actor, confirm=True)`` writes
  ``KILL_SWITCH_RELEASED`` to the audit log *first* and raises
  ``AuditWriteError`` without clearing the switch if audit persistence fails.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, Tuple, Union

from openjarvis.core.events import EventType
from openjarvis.core.paths import get_config_dir
from openjarvis.security.file_utils import secure_create, secure_mkdir
from openjarvis.security.types import (
    AUDIT_SCHEMA_VERSION,
    AuditEvent,
    AuditEventType,
    AuditWriteError,
    redact,
)

logger = logging.getLogger(__name__)

KILL_SWITCH_STATE_ACTIVE = "ACTIVE"
KILL_SWITCH_STATE_RELEASED = "RELEASED"
DEFAULT_POLL_INTERVAL_SECONDS = 0.25
MAX_POLL_INTERVAL_SECONDS = 0.5
ENV_KILL_SWITCH_PATH = "OPENJARVIS_KILL_SWITCH_PATH"
_UNSET = object()

_PREV_ENGAGED_ERROR = globals().get("KillSwitchEngagedError")


class KillSwitchEngagedError(RuntimeError):
    """Raised when an operation is rejected while the kill switch is engaged."""


if isinstance(_PREV_ENGAGED_ERROR, type) and issubclass(
    _PREV_ENGAGED_ERROR, RuntimeError
):
    KillSwitchEngagedError = _PREV_ENGAGED_ERROR

_ACTIVE_CANCEL_EVENT: contextvars.ContextVar[Optional[threading.Event]] = globals().get(
    "_ACTIVE_CANCEL_EVENT"
) or contextvars.ContextVar("openjarvis_kill_switch_cancel_event", default=None)


def get_active_cancel_event() -> Optional[threading.Event]:
    """Return the active cooperative cancellation Event for the running task, if any."""
    return _ACTIVE_CANCEL_EVENT.get()


@contextlib.contextmanager
def bind_cancel_event(event: Optional[threading.Event]) -> Iterator[None]:
    """Bind *event* as the active cooperative cancel signal for the current context."""
    token = _ACTIVE_CANCEL_EVENT.set(event)
    try:
        yield
    finally:
        _ACTIVE_CANCEL_EVENT.reset(token)


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _path_env_key() -> Tuple[str, str, str, str, str]:
    return (
        os.environ.get(ENV_KILL_SWITCH_PATH, ""),
        os.environ.get("OPENJARVIS_HOME", ""),
        os.environ.get("XDG_DATA_HOME", ""),
        os.environ.get("HOME", ""),
        os.environ.get("USERPROFILE", ""),
    )


def _default_state_path() -> Path:
    override = os.environ.get(ENV_KILL_SWITCH_PATH, "").strip()
    if override:
        return Path(override)
    return get_config_dir() / "kill_switch.json"


def _released_payload(
    *,
    state_path: Path,
    released_at: Optional[str] = None,
    released_by: str = "",
) -> Dict[str, Any]:
    return {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "state": KILL_SWITCH_STATE_RELEASED,
        "engaged": False,
        "activated_at": None,
        "activated_by": "",
        "reason": "",
        "released_at": released_at,
        "released_by": released_by,
        "state_path": str(state_path),
    }


def _corrupted_payload(state_path: Path) -> Dict[str, Any]:
    return {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "state": KILL_SWITCH_STATE_ACTIVE,
        "engaged": True,
        "activated_at": _now_utc_iso(),
        "activated_by": "system:fail_closed",
        "reason": "Corrupted or unreadable kill switch state file (fail-closed)",
        "released_at": None,
        "released_by": "",
        "state_path": str(state_path),
        "fail_closed": True,
    }


class KillSwitch:
    """Thread-safe, durable, reload-stable global kill switch."""

    def __init__(
        self,
        state_path: Optional[Union[str, Path]] = None,
        *,
        audit_logger: Optional[Any] = None,
        bus: Optional[Any] = None,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        auto_audit: bool = True,
    ) -> None:
        self._explicit_state_path = Path(state_path) if state_path is not None else None
        self._audit_logger = audit_logger
        self._bus = bus
        self._auto_audit = auto_audit
        self._poll_interval = min(
            MAX_POLL_INTERVAL_SECONDS, max(0.0, float(poll_interval_seconds))
        )
        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._cancel_hooks: list[Callable[[], None]] = []
        self._resolved_path: Optional[Path] = None
        self._resolved_env_key: Optional[Tuple[str, str, str, str, str]] = None
        self._last_sync_monotonic: float = -1.0
        self._last_file_sig: Optional[Tuple[int, int]] = None
        self._engaged: bool = False
        self._status_data: Dict[str, Any] = _released_payload(
            state_path=self._current_state_path_safe()
        )
        # Load persisted state immediately (survives restarts; corrupted -> ACTIVE).
        with self._lock:
            self._sync_from_disk_locked(force=True)

    @property
    def cancel_event(self) -> threading.Event:
        """Cooperative cancellation signal: set while engaged, clear when released."""
        return self._cancel_event

    @property
    def state_path(self) -> Path:
        """Return the active persisted state path."""
        if self._explicit_state_path is not None:
            return self._explicit_state_path
        return _default_state_path()

    def _current_state_path_safe(self) -> Path:
        try:
            return self.state_path
        except Exception:
            return Path("kill_switch.json")

    def bind(
        self,
        *,
        audit_logger: Any = _UNSET,
        bus: Any = _UNSET,
        state_path: Any = _UNSET,
    ) -> None:
        """Attach runtime audit logger, EventBus, or state path in place."""
        with self._lock:
            if audit_logger is not _UNSET:
                self._audit_logger = audit_logger
            if bus is not _UNSET:
                self._bus = bus
            if state_path is not _UNSET:
                self._explicit_state_path = (
                    Path(state_path) if state_path is not None else None
                )
                self._last_sync_monotonic = -1.0
                self._sync_from_disk_locked(force=True)

    def register_cancel_hook(self, callback: Callable[[], None]) -> None:
        """Register an in-flight cooperative cancellation callback invoked on engage."""
        with self._lock:
            if callback not in self._cancel_hooks:
                self._cancel_hooks.append(callback)
            already_engaged = self._engaged
        if already_engaged:
            try:
                callback()
            except Exception:
                logger.debug("Kill switch cancel hook failed", exc_info=True)

    def unregister_cancel_hook(self, callback: Callable[[], None]) -> None:
        """Remove a previously registered cancellation callback."""
        with self._lock:
            try:
                self._cancel_hooks.remove(callback)
            except ValueError:
                pass

    def wait_cancelled(self, timeout: float) -> bool:
        """Wait up to *timeout* seconds or return early when engaged.

        Refreshes persisted state on short slices (capped at ``poll_interval``) so
        even a cross-process engage wakes a waiting loop within the 2-second bound.
        """
        if timeout <= 0:
            return self.is_engaged(force_refresh=True)
        deadline = time.monotonic() + timeout
        slice_sec = max(0.05, self._poll_interval or 0.1)
        while True:
            if self.is_engaged():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return self.is_engaged(force_refresh=True)
            if self._cancel_event.wait(timeout=min(remaining, slice_sec)):
                return True

    def _apply_corrupted_locked(self, path: Path) -> None:
        self._engaged = True
        self._status_data = _corrupted_payload(path)
        self._last_file_sig = None
        self._cancel_event.set()

    def _sync_from_disk_locked(self, *, force: bool = False) -> bool:
        env_key = None if self._explicit_state_path is not None else _path_env_key()
        now_mono = time.monotonic()
        if (
            not force
            and self._resolved_path is not None
            and (
                self._explicit_state_path is not None
                or env_key == self._resolved_env_key
            )
            and self._last_sync_monotonic >= 0.0
            and (now_mono - self._last_sync_monotonic) < self._poll_interval
        ):
            return self._engaged

        if self._explicit_state_path is not None:
            path = self._explicit_state_path
        elif self._resolved_path is not None and env_key == self._resolved_env_key:
            path = self._resolved_path
        else:
            try:
                path = self.state_path
            except Exception as exc:
                logger.warning(
                    "Kill switch state path resolution failed (%s); failing closed",
                    type(exc).__name__,
                )
                self._apply_corrupted_locked(Path("kill_switch.json"))
                self._resolved_path = None
                self._resolved_env_key = None
                self._last_sync_monotonic = now_mono
                return True
            self._resolved_env_key = env_key

        if path != self._resolved_path:
            self._last_file_sig = None
        self._resolved_path = path
        self._last_sync_monotonic = now_mono

        try:
            st = os.stat(path)
        except FileNotFoundError:
            # No state file yet -> clean initial RELEASED state.
            self._last_file_sig = None
            self._engaged = False
            self._status_data = _released_payload(state_path=path)
            self._cancel_event.clear()
            return False
        except OSError as exc:
            logger.error(
                "Unable to stat kill switch state file (%s); failing closed",
                type(exc).__name__,
            )
            self._apply_corrupted_locked(path)
            return True

        sig = (getattr(st, "st_mtime_ns", int(st.st_mtime)), st.st_size)
        if not force and sig == self._last_file_sig and self._last_file_sig is not None:
            return self._engaged

        try:
            raw_text = path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            logger.error(
                "Corrupted or unreadable kill switch state file (%s); failing closed",
                type(exc).__name__,
            )
            self._apply_corrupted_locked(path)
            return True

        if not isinstance(parsed, dict):
            logger.error("Kill switch state file JSON is not an object; failing closed")
            self._apply_corrupted_locked(path)
            return True

        state = parsed.get("state")
        if state not in (KILL_SWITCH_STATE_ACTIVE, KILL_SWITCH_STATE_RELEASED):
            logger.error("Unknown kill switch state %r; failing closed", state)
            self._apply_corrupted_locked(path)
            return True

        activated_by = parsed.get("activated_by", "")
        reason = parsed.get("reason", "")
        released_by = parsed.get("released_by", "")
        activated_at = parsed.get("activated_at")
        released_at = parsed.get("released_at")
        if (
            not isinstance(activated_by, str)
            or not isinstance(reason, str)
            or not isinstance(released_by, str)
            or (activated_at is not None and not isinstance(activated_at, str))
            or (released_at is not None and not isinstance(released_at, str))
        ):
            logger.error("Malformed kill switch fields; failing closed")
            self._apply_corrupted_locked(path)
            return True

        engaged = state == KILL_SWITCH_STATE_ACTIVE
        self._last_file_sig = sig
        self._engaged = engaged
        self._status_data = {
            "schema_version": str(parsed.get("schema_version") or AUDIT_SCHEMA_VERSION),
            "state": state,
            "engaged": engaged,
            "activated_at": activated_at,
            "activated_by": str(redact(activated_by)) if activated_by else "",
            "reason": str(redact(reason)) if reason else "",
            "released_at": released_at,
            "released_by": str(redact(released_by)) if released_by else "",
            "state_path": str(path),
        }
        if engaged:
            self._cancel_event.set()
        else:
            self._cancel_event.clear()
        return engaged

    def _persist_state_locked(self, payload: Dict[str, Any], path: Path) -> None:
        secure_mkdir(path.parent)
        tmp_name = f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        tmp_path = path.parent / tmp_name
        serialized = json.dumps(
            {k: v for k, v in payload.items() if k != "state_path"},
            indent=2,
            sort_keys=True,
        )
        try:
            secure_create(tmp_path)
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            for attempt in range(5):
                try:
                    os.replace(tmp_path, path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.01)
            st = os.stat(path)
            self._last_file_sig = (
                getattr(st, "st_mtime_ns", int(st.st_mtime)),
                st.st_size,
            )
            self._resolved_path = path
            self._last_sync_monotonic = time.monotonic()
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _build_audit_record(
        self,
        event_type: AuditEventType,
        *,
        actor: str,
        outcome: str,
        reason: str,
        status_payload: Dict[str, Any],
    ) -> AuditEvent:
        safe_actor = str(redact(actor))
        safe_reason = str(redact(reason))
        return AuditEvent(
            event_type=event_type,
            tool_name="kill_switch",
            action_type="kill_switch",
            target="global",
            risk_tier="critical",
            source_run="global",
            outcome=outcome,
            reason=safe_reason,
            params_summary={
                "state": status_payload.get("state", ""),
                "engaged": bool(status_payload.get("engaged", False)),
                "activated_at": status_payload.get("activated_at"),
                "released_at": status_payload.get("released_at"),
                "reason": safe_reason,
            },
            actor=safe_actor,
        )

    def _persist_audit_record(
        self,
        audit_ev: AuditEvent,
        *,
        audit_logger: Optional[Any],
        fail_closed: bool,
    ) -> bool:
        target_audit = audit_logger if audit_logger is not None else self._audit_logger
        ephemeral_audit = None
        if target_audit is None and self._auto_audit:
            from openjarvis.security.audit import AuditLogger

            ephemeral_audit = AuditLogger(db_path=self.state_path.parent / "audit.db")
            target_audit = ephemeral_audit

        if target_audit is None:
            return False

        try:
            target_audit.log_audit(audit_ev)
            return True
        except Exception as exc:
            if fail_closed:
                if isinstance(exc, AuditWriteError):
                    raise
                raise AuditWriteError(
                    f"Audit logging failed for kill switch release: {redact(exc)}"
                ) from exc
            # Engage safety-over-logging rule: keep switch ENGAGED and warn only.
            logger.warning(
                "Kill switch engaged by %s, but audit persistence failed (%s); "
                "keeping kill switch ENGAGED (safety over logging).",
                audit_ev.actor,
                redact(exc),
            )
            return False
        finally:
            if ephemeral_audit is not None:
                try:
                    ephemeral_audit.close()
                except Exception:
                    pass

    def _publish_bus_event(
        self,
        audit_ev: AuditEvent,
        *,
        status_payload: Dict[str, Any],
        persisted: bool,
        bus: Optional[Any],
    ) -> None:
        target_bus = bus if bus is not None else self._bus
        if target_bus is None:
            return
        bus_event_type = (
            EventType.KILL_SWITCH_ACTIVATED
            if audit_ev.event_type == AuditEventType.KILL_SWITCH_ACTIVATED
            else EventType.KILL_SWITCH_RELEASED
        )
        target_bus.publish(
            bus_event_type,
            {
                "state": status_payload.get("state"),
                "engaged": status_payload.get("engaged"),
                "actor": audit_ev.actor,
                "reason": audit_ev.reason,
                "activated_at": status_payload.get("activated_at"),
                "released_at": status_payload.get("released_at"),
                "event_id": audit_ev.event_id,
            },
        )
        target_bus.publish_audit_event(
            {**audit_ev.to_dict(), "_audit_persisted": persisted}
        )

    def engage(
        self,
        actor: str,
        reason: str = "",
        *,
        audit_logger: Optional[Any] = None,
        bus: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Engage the global kill switch immediately (safety over logging)."""
        actor_raw = str(actor).strip() if actor is not None else ""
        if not actor_raw:
            raise ValueError("actor is required to engage the kill switch")
        actor_clean = str(redact(actor_raw))
        reason_clean = str(redact(str(reason).strip())) if reason else ""

        hooks: list[Callable[[], None]] = []
        with self._lock:
            self._sync_from_disk_locked(force=True)
            if self._engaged:
                return {
                    **self._status_data,
                    "changed": False,
                    "already_engaged": True,
                }
            path = self.state_path
            payload: Dict[str, Any] = {
                "schema_version": AUDIT_SCHEMA_VERSION,
                "state": KILL_SWITCH_STATE_ACTIVE,
                "engaged": True,
                "activated_at": _now_utc_iso(),
                "activated_by": actor_clean,
                "reason": reason_clean,
                "released_at": None,
                "released_by": "",
                "state_path": str(path),
            }
            self._persist_state_locked(payload, path)
            self._engaged = True
            self._status_data = payload
            self._cancel_event.set()
            hooks = list(self._cancel_hooks)

        for callback in hooks:
            try:
                callback()
            except Exception:
                logger.debug("Kill switch cancel hook raised", exc_info=True)

        audit_ev = self._build_audit_record(
            AuditEventType.KILL_SWITCH_ACTIVATED,
            actor=actor_clean,
            outcome="engaged",
            reason=reason_clean,
            status_payload=payload,
        )
        persisted = self._persist_audit_record(
            audit_ev, audit_logger=audit_logger, fail_closed=False
        )
        self._publish_bus_event(
            audit_ev, status_payload=payload, persisted=persisted, bus=bus
        )
        return {**payload, "changed": True, "already_engaged": False}

    def release(
        self,
        actor: str,
        confirm: bool = False,
        *,
        audit_logger: Optional[Any] = None,
        bus: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Release the kill switch (requires confirm=True and non-empty actor)."""
        actor_raw = str(actor).strip() if actor is not None else ""
        if not actor_raw:
            raise ValueError("actor is required to release the kill switch")
        if confirm is not True:
            raise ValueError(
                "Explicit confirm=True is required to release the kill switch"
            )
        actor_clean = str(redact(actor_raw))

        with self._lock:
            self._sync_from_disk_locked(force=True)
            if not self._engaged:
                return {
                    **self._status_data,
                    "changed": False,
                    "already_released": True,
                }
            path = self.state_path
            payload = _released_payload(
                state_path=path,
                released_at=_now_utc_iso(),
                released_by=actor_clean,
            )
            audit_ev = self._build_audit_record(
                AuditEventType.KILL_SWITCH_RELEASED,
                actor=actor_clean,
                outcome="released",
                reason="Explicit kill switch release confirmed",
                status_payload=payload,
            )
            # Fail closed on release: persist KILL_SWITCH_RELEASED BEFORE clearing.
            persisted = self._persist_audit_record(
                audit_ev, audit_logger=audit_logger, fail_closed=True
            )
            self._persist_state_locked(payload, path)
            self._engaged = False
            self._status_data = payload
            self._cancel_event.clear()

        self._publish_bus_event(
            audit_ev, status_payload=payload, persisted=persisted, bus=bus
        )
        return {**payload, "changed": True, "already_released": False}

    def is_engaged(self, *, force_refresh: bool = False) -> bool:
        """Return ``True`` if the global kill switch is currently active."""
        with self._lock:
            return self._sync_from_disk_locked(force=force_refresh)

    def status(self) -> Dict[str, Any]:
        """Return the full current kill-switch status dictionary."""
        with self._lock:
            self._sync_from_disk_locked(force=True)
            return dict(self._status_data)


# Reload-safe process-wide singleton (F9b/F10/F11 pattern)
_KILL_SWITCH_LOCK = globals().get("_KILL_SWITCH_LOCK") or threading.RLock()
_DEFAULT_KILL_SWITCH: Optional[KillSwitch] = globals().get("_DEFAULT_KILL_SWITCH")


def get_kill_switch() -> KillSwitch:
    """Return the process-wide reload-stable ``KillSwitch`` singleton."""
    global _DEFAULT_KILL_SWITCH
    with _KILL_SWITCH_LOCK:
        if _DEFAULT_KILL_SWITCH is None:
            _DEFAULT_KILL_SWITCH = KillSwitch()
        return _DEFAULT_KILL_SWITCH


def reset_kill_switch() -> None:
    """Reset the module-level singleton (intended for test teardown)."""
    global _DEFAULT_KILL_SWITCH
    with _KILL_SWITCH_LOCK:
        _DEFAULT_KILL_SWITCH = None


__all__ = [
    "DEFAULT_POLL_INTERVAL_SECONDS",
    "ENV_KILL_SWITCH_PATH",
    "KILL_SWITCH_STATE_ACTIVE",
    "KILL_SWITCH_STATE_RELEASED",
    "KillSwitch",
    "KillSwitchEngagedError",
    "bind_cancel_event",
    "get_active_cancel_event",
    "get_kill_switch",
    "reset_kill_switch",
]
