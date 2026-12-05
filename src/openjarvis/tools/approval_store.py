"""ApprovalStore — SQLite-backed store for proactive agent action approvals.

Two tables:
- ``pending_actions``: actions proposed by the proactive agent awaiting user decision
- ``permission_memory``: remembered user decisions keyed by action pattern

Permission key format: ``"{action_type}:{fingerprint}"``
e.g. ``"email_delete:domain:noreply.github.com"``
     ``"sms_draft_reply:contact:+15551234567"``
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from openjarvis.core.paths import get_config_dir
from openjarvis.tools._stubs import (
    APPROVAL_TTL_SECONDS,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalHashMismatchError,
    ApprovalStateError,
    compute_action_hash,
    extract_action_target,
)

# ---------------------------------------------------------------------------
# Decision constants
# ---------------------------------------------------------------------------

DECISION_ALWAYS_APPROVE = "always_approve"
DECISION_ALWAYS_DENY = "always_deny"
DECISION_ASK = "ask"

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_DENIED = "denied"
STATUS_EXPIRED = "expired"
STATUS_EXECUTED = "executed"

DEFAULT_APPROVAL_TTL_SECONDS = APPROVAL_TTL_SECONDS  # 15 minutes

# Tiers govern default ask behavior
TIER_TRIVIAL = "trivial"  # Execute immediately, no ask
TIER_LOW = "low"  # Ask once, then remember
TIER_MEDIUM = "medium"  # Ask each time unless remembered
TIER_HIGH = "high"  # Always ask, never auto-remember

_PENDING_COLUMNS = (
    "id, action_type, description, payload, permission_key, tier, status, "
    "created_at, expires_at, notification_sent, decision_at, "
    "target, source_run, action_hash, consumed_at"
)


def _db_locked(func):
    """Serialize SQLite operations on an ApprovalStore instance."""

    @wraps(func)
    def wrapped(self, *args, **kwargs):
        with self._db_lock:
            return func(self, *args, **kwargs)

    return wrapped


def _is_expired(expires_at: str, now: Optional[datetime] = None) -> bool:
    """Return True if *expires_at* is missing, malformed, or <= *now* (fail-closed)."""
    if not expires_at:
        return True
    try:
        exp_dt = datetime.fromisoformat(expires_at)
    except ValueError:
        return True
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return exp_dt <= current


@dataclass
class PendingAction:
    """An action proposed by an agent awaiting or holding bound user approval."""

    id: str
    action_type: str
    description: str
    payload: Dict[str, Any]
    permission_key: str
    tier: str
    status: str = STATUS_PENDING
    created_at: str = ""
    expires_at: str = ""
    notification_sent: bool = False
    decision_at: Optional[str] = None
    target: str = ""
    source_run: str = ""
    action_hash: str = ""
    consumed_at: Optional[str] = None

    @property
    def risk_tier(self) -> str:
        return self.tier

    @property
    def parameters(self) -> Dict[str, Any]:
        return dict(self.payload)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type,
            "description": self.description,
            "payload": json.dumps(self.payload),
            "permission_key": self.permission_key,
            "tier": self.tier,
            "status": self.status,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "notification_sent": int(self.notification_sent),
            "decision_at": self.decision_at,
            "target": self.target,
            "source_run": self.source_run,
            "action_hash": self.action_hash,
            "consumed_at": self.consumed_at,
        }

    def to_screen_dict(self) -> Dict[str, Any]:
        """Return Phase 1 approval-screen fields for UI/API inspection."""
        return {
            "id": self.id,
            "action_type": self.action_type,
            "target": self.target,
            "description": self.description,
            "payload": dict(self.payload),
            "parameters": dict(self.payload),
            "permission_key": self.permission_key,
            "tier": self.tier,
            "risk_tier": self.tier,
            "source_run": self.source_run,
            "action_hash": self.action_hash,
            "status": self.status,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "consumed_at": self.consumed_at,
        }

    @classmethod
    def from_row(cls, row: tuple) -> PendingAction:
        (
            id_,
            action_type,
            description,
            payload_json,
            permission_key,
            tier,
            status,
            created_at,
            expires_at,
            notification_sent,
            decision_at,
            target,
            source_run,
            action_hash,
            consumed_at,
        ) = row
        return cls(
            id=id_,
            action_type=action_type,
            description=description,
            payload=json.loads(payload_json) if payload_json else {},
            permission_key=permission_key,
            tier=tier,
            status=status,
            created_at=created_at or "",
            expires_at=expires_at or "",
            notification_sent=bool(notification_sent),
            decision_at=decision_at,
            target=target or "",
            source_run=source_run or "",
            action_hash=action_hash or "",
            consumed_at=consumed_at,
        )


@dataclass
class PermissionRule:
    """A remembered user decision for a permission pattern."""

    permission_key: str
    decision: str  # always_approve | always_deny
    times_approved: int = 0
    times_denied: int = 0
    last_updated: str = ""
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "permission_key": self.permission_key,
            "decision": self.decision,
            "times_approved": self.times_approved,
            "times_denied": self.times_denied,
            "last_updated": self.last_updated,
            "notes": self.notes,
        }

    @classmethod
    def from_row(cls, row: tuple) -> PermissionRule:
        (
            permission_key,
            decision,
            times_approved,
            times_denied,
            last_updated,
            notes,
        ) = row
        return cls(
            permission_key=permission_key,
            decision=decision,
            times_approved=times_approved,
            times_denied=times_denied,
            last_updated=last_updated or "",
            notes=notes or "",
        )


class ApprovalStore:
    """SQLite store for proactive agent action approvals and permission memory."""

    def __init__(
        self,
        db_path: str = "",
        *,
        audit_logger: Optional[Any] = None,
        bus: Optional[Any] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        if not db_path:
            db_path = str(get_config_dir() / "approvals.db")
        self._db_path = db_path
        self._audit_logger = audit_logger
        self._bus = bus
        self._kill_switch = kill_switch
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db_lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30.0)
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._create_tables()
        self._migrate_schema()
        self._conn.commit()

    def _create_tables(self) -> None:
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS pending_actions (
                id TEXT PRIMARY KEY,
                action_type TEXT NOT NULL,
                description TEXT NOT NULL,
                payload TEXT NOT NULL,
                permission_key TEXT NOT NULL,
                tier TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                notification_sent INTEGER NOT NULL DEFAULT 0,
                decision_at TEXT,
                target TEXT NOT NULL DEFAULT '',
                source_run TEXT NOT NULL DEFAULT '',
                action_hash TEXT NOT NULL DEFAULT '',
                consumed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS permission_memory (
                permission_key TEXT PRIMARY KEY,
                decision TEXT NOT NULL,
                times_approved INTEGER NOT NULL DEFAULT 0,
                times_denied INTEGER NOT NULL DEFAULT 0,
                last_updated TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT ''
            );
        """)

    @_db_locked
    def _migrate_schema(self) -> None:
        """Add Approval Engine v2 columns if upgrading an existing DB."""
        columns = {
            row[1]
            for row in self._conn.execute(
                "PRAGMA table_info(pending_actions)"
            ).fetchall()
        }
        migrations = (
            (
                "target",
                "ALTER TABLE pending_actions "
                "ADD COLUMN target TEXT NOT NULL DEFAULT ''",
            ),
            (
                "source_run",
                "ALTER TABLE pending_actions "
                "ADD COLUMN source_run TEXT NOT NULL DEFAULT ''",
            ),
            (
                "action_hash",
                "ALTER TABLE pending_actions "
                "ADD COLUMN action_hash TEXT NOT NULL DEFAULT ''",
            ),
            (
                "consumed_at",
                "ALTER TABLE pending_actions ADD COLUMN consumed_at TEXT",
            ),
        )
        for col, ddl in migrations:
            if col not in columns:
                self._conn.execute(ddl)

    # -- Audit integration ---------------------------------------------------

    def _effective_kill_switch(self) -> Any:
        if self._kill_switch is not None:
            return self._kill_switch
        from openjarvis.security.kill_switch import get_kill_switch

        return get_kill_switch()

    def _reject_if_kill_switch_engaged(
        self,
        *,
        action_id: str,
        default_action_type: str,
        outcome: str,
        message: str,
        action_type: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        target: Optional[str] = None,
        actor: str = "",
    ) -> Optional[str]:
        """Audit and return denial message when the kill switch is engaged."""
        from openjarvis.security.types import AuditEventType

        if self._effective_kill_switch().is_engaged() is not True:
            return None
        snapshot = self.get_action(action_id)
        self._emit_audit(
            AuditEventType.TOOL_CALL_DENIED,
            action=snapshot,
            action_id=action_id,
            action_type=action_type
            or (snapshot.action_type if snapshot else default_action_type),
            payload=payload,
            target=target or "",
            outcome=outcome,
            reason="KILL_SWITCH",
            error_code="KillSwitchEngaged",
            actor=actor,
        )
        return message

    @staticmethod
    def _audit_type_for_error(exc: ApprovalError) -> Any:
        from openjarvis.security.types import AuditEventType

        if isinstance(exc, ApprovalExpiredError):
            return AuditEventType.APPROVAL_EXPIRED
        if isinstance(exc, ApprovalHashMismatchError):
            return AuditEventType.APPROVAL_HASH_MISMATCH
        return AuditEventType.APPROVAL_REPLAY_REJECTED

    def _emit_audit(
        self,
        event_type: Any,
        *,
        action: Optional[PendingAction] = None,
        action_id: str = "",
        action_type: str = "",
        payload: Optional[Dict[str, Any]] = None,
        target: str = "",
        tier: str = "",
        source_run: str = "",
        action_hash: str = "",
        outcome: str = "",
        reason: str = "",
        error_code: str = "",
        actor: str = "",
        fail_closed: bool = False,
    ) -> bool:
        if self._audit_logger is None and self._bus is None:
            return True
        from openjarvis.security.types import AuditEvent, AuditWriteError, redact

        raw_payload = (
            payload if payload is not None else (action.payload if action else {})
        )
        safe_params = redact(raw_payload or {})
        if not isinstance(safe_params, dict):
            safe_params = {"value": safe_params}
        atype = action_type or (action.action_type if action else "")
        audit_ev = AuditEvent(
            event_type=event_type,
            tool_name=atype,
            action_type=atype,
            target=str(redact(target or (action.target if action else ""))),
            risk_tier=tier or (action.tier if action else ""),
            source_run=source_run or (action.source_run if action else ""),
            approval_id=action_id or (action.id if action else ""),
            action_hash=action_hash or (action.action_hash if action else ""),
            outcome=outcome,
            reason=str(redact(reason)),
            error_code=str(redact(error_code)),
            params_summary=safe_params,
            actor=str(redact(actor or "approval_store")),
        )
        persisted = False
        if self._audit_logger is not None:
            try:
                self._audit_logger.log_audit(audit_ev)
                persisted = True
            except Exception as exc:
                if fail_closed:
                    raise AuditWriteError(
                        f"Audit logging failed for approval action: {redact(exc)}"
                    ) from exc
        if self._bus is not None:
            self._bus.publish_audit_event(
                {**audit_ev.to_dict(), "_audit_persisted": persisted}
            )
        return True

    # -- Pending actions -------------------------------------------------------

    @_db_locked
    def queue_action(
        self,
        action_type: str,
        description: str,
        payload: Dict[str, Any],
        permission_key: str,
        tier: str,
        ttl_hours: Optional[float] = None,
        *,
        target: str = "",
        source_run: str = "",
        ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        actor: str = "",
    ) -> PendingAction:
        """Persist a hash-bound pending action (15-minute default TTL)."""
        clean_payload = dict(payload or {})
        resolved_target = target or extract_action_target(clean_payload)
        action_hash = compute_action_hash(
            action_type, clean_payload, target=resolved_target
        )
        delta = (
            timedelta(hours=ttl_hours)
            if ttl_hours is not None
            else timedelta(seconds=ttl_seconds)
        )
        if delta.total_seconds() <= 0:
            raise ValueError("Approval TTL must be positive")
        now = datetime.now(timezone.utc)
        action = PendingAction(
            id=uuid.uuid4().hex[:12],
            action_type=action_type,
            description=description,
            payload=clean_payload,
            permission_key=permission_key,
            tier=tier,
            status=STATUS_PENDING,
            created_at=now.isoformat(),
            expires_at=(now + delta).isoformat(),
            target=resolved_target,
            source_run=source_run,
            action_hash=action_hash,
        )
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO pending_actions
                    (id, action_type, description, payload, permission_key,
                     tier, status, created_at, expires_at, notification_sent,
                     decision_at, target, source_run, action_hash, consumed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action.id,
                    action.action_type,
                    action.description,
                    json.dumps(action.payload),
                    action.permission_key,
                    action.tier,
                    action.status,
                    action.created_at,
                    action.expires_at,
                    int(action.notification_sent),
                    action.decision_at,
                    action.target,
                    action.source_run,
                    action.action_hash,
                    action.consumed_at,
                ),
            )
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        from openjarvis.security.types import AuditEventType

        self._emit_audit(
            AuditEventType.APPROVAL_REQUESTED,
            action=action,
            outcome="requested",
            actor=actor,
        )
        return action

    def _fetch_action_locked(self, action_id: str) -> Optional[PendingAction]:
        row = self._conn.execute(
            f"SELECT {_PENDING_COLUMNS} FROM pending_actions WHERE id = ?",
            (action_id,),
        ).fetchone()
        return PendingAction.from_row(row) if row else None

    @_db_locked
    def get_action(self, action_id: str) -> Optional[PendingAction]:
        return self._fetch_action_locked(action_id)

    @_db_locked
    def list_pending(self) -> List[PendingAction]:
        """Return all non-expired pending actions."""
        now = datetime.now(timezone.utc).isoformat()
        rows = self._conn.execute(
            f"SELECT {_PENDING_COLUMNS} "
            "FROM pending_actions WHERE status = ? AND expires_at > ? "
            "ORDER BY created_at",
            (STATUS_PENDING, now),
        ).fetchall()
        return [PendingAction.from_row(r) for r in rows]

    @_db_locked
    def list_approved(self) -> List[PendingAction]:
        """Return non-expired approved-but-not-yet-executed actions."""
        now = datetime.now(timezone.utc).isoformat()
        rows = self._conn.execute(
            f"SELECT {_PENDING_COLUMNS} "
            "FROM pending_actions WHERE status = ? AND expires_at > ? "
            "ORDER BY created_at",
            (STATUS_APPROVED, now),
        ).fetchall()
        return [PendingAction.from_row(r) for r in rows]

    @_db_locked
    def update_status(
        self,
        action_id: str,
        status: str,
        *,
        notification_sent: Optional[bool] = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        if notification_sent is not None:
            self._conn.execute(
                "UPDATE pending_actions SET status = ?, decision_at = ?, "
                "notification_sent = ? WHERE id = ?",
                (status, now, int(notification_sent), action_id),
            )
        elif status == STATUS_EXECUTED:
            self._conn.execute(
                "UPDATE pending_actions SET status = ?, decision_at = ?, "
                "consumed_at = COALESCE(consumed_at, ?) WHERE id = ?",
                (status, now, now, action_id),
            )
        else:
            self._conn.execute(
                "UPDATE pending_actions SET status = ?, decision_at = ? WHERE id = ?",
                (status, now, action_id),
            )
        self._conn.commit()

    @_db_locked
    def expire_stale(self) -> int:
        """Mark past-TTL pending or unconsumed approved actions as expired."""
        now = datetime.now(timezone.utc).isoformat()
        expired_actions: List[PendingAction] = []
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if self._audit_logger is not None or self._bus is not None:
                rows = self._conn.execute(
                    f"SELECT {_PENDING_COLUMNS} FROM pending_actions "
                    "WHERE status IN (?, ?) AND expires_at <= ?",
                    (STATUS_PENDING, STATUS_APPROVED, now),
                ).fetchall()
                expired_actions = [PendingAction.from_row(r) for r in rows]
            cur = self._conn.execute(
                "UPDATE pending_actions SET status = ? "
                "WHERE status IN (?, ?) AND expires_at <= ?",
                (STATUS_EXPIRED, STATUS_PENDING, STATUS_APPROVED, now),
            )
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        if expired_actions:
            from openjarvis.security.types import AuditEventType

            for act in expired_actions:
                self._emit_audit(
                    AuditEventType.APPROVAL_EXPIRED,
                    action=act,
                    outcome="expired",
                    reason="Approval TTL expired",
                    error_code="ApprovalExpired",
                )
        return cur.rowcount

    def _validate_record_hash(
        self,
        action: PendingAction,
        *,
        action_type: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        target: Optional[str] = None,
        expected_hash: Optional[str] = None,
    ) -> Optional[str]:
        """Return an error reason if hash binding fails, or None if valid."""
        if not action.action_hash:
            return f"Approval {action.id} lacks an action hash; re-approval required"
        stored_hash = compute_action_hash(
            action.action_type, action.payload, target=action.target
        )
        if action.action_hash != stored_hash:
            return (
                f"Approval {action.id} hash integrity check failed; "
                "re-approval required"
            )
        check_type = action.action_type if action_type is None else action_type
        check_payload = action.payload if payload is None else payload
        check_target = action.target if target is None else target
        candidate_hash = compute_action_hash(
            check_type, check_payload, target=check_target
        )
        if candidate_hash != action.action_hash:
            return (
                f"Approval {action.id} hash mismatch: action or parameters changed; "
                "re-approval required"
            )
        if expected_hash is not None and expected_hash != action.action_hash:
            return (
                f"Approval {action.id} expected_hash mismatch: action changed; "
                "re-approval required"
            )
        return None

    @_db_locked
    def approve_action(
        self,
        action_id: str,
        *,
        expected_hash: Optional[str] = None,
        actor: str = "",
    ) -> PendingAction:
        """Approve a non-expired pending action after verifying its action hash."""
        from openjarvis.security.kill_switch import KillSwitchEngagedError
        from openjarvis.security.types import AuditEventType

        denied_msg = self._reject_if_kill_switch_engaged(
            action_id=action_id,
            default_action_type="approval_approve",
            outcome="rejected",
            message="Kill switch engaged: cannot approve action until released.",
            actor=actor,
        )
        if denied_msg is not None:
            raise KillSwitchEngagedError(denied_msg)

        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            action = self._fetch_action_locked(action_id)
            if action is None:
                self._conn.rollback()
                raise KeyError(f"Action not found: {action_id}")
            if action.status in (STATUS_PENDING, STATUS_APPROVED) and _is_expired(
                action.expires_at, now_dt
            ):
                self._conn.execute(
                    "UPDATE pending_actions SET status = ? WHERE id = ?",
                    (STATUS_EXPIRED, action_id),
                )
                self._conn.commit()
                err = ApprovalExpiredError(f"Approval {action_id} has expired")
                self._emit_audit(
                    self._audit_type_for_error(err),
                    action=action,
                    outcome="expired",
                    reason=str(err),
                    error_code="ApprovalExpiredError",
                    actor=actor,
                )
                raise err
            if action.status == STATUS_EXPIRED:
                self._conn.rollback()
                err = ApprovalExpiredError(f"Approval {action_id} has expired")
                self._emit_audit(
                    self._audit_type_for_error(err),
                    action=action,
                    outcome="expired",
                    reason=str(err),
                    error_code="ApprovalExpiredError",
                    actor=actor,
                )
                raise err
            if action.status != STATUS_PENDING:
                self._conn.rollback()
                err = ApprovalStateError(
                    f"Approval {action_id} is '{action.status}' and cannot be approved"
                )
                self._emit_audit(
                    self._audit_type_for_error(err),
                    action=action,
                    outcome="rejected",
                    reason=str(err),
                    error_code="ApprovalStateError",
                    actor=actor,
                )
                raise err
            hash_error = self._validate_record_hash(action, expected_hash=expected_hash)
            if hash_error is not None:
                self._conn.rollback()
                err = ApprovalHashMismatchError(hash_error)
                self._emit_audit(
                    self._audit_type_for_error(err),
                    action=action,
                    outcome="hash_mismatch",
                    reason=str(err),
                    error_code="ApprovalHashMismatchError",
                    actor=actor,
                )
                raise err

            cur = self._conn.execute(
                "UPDATE pending_actions SET status = ?, decision_at = ? "
                "WHERE id = ? AND status = ?",
                (STATUS_APPROVED, now, action_id, STATUS_PENDING),
            )
            if cur.rowcount != 1:
                self._conn.rollback()
                raise ApprovalStateError(
                    f"Approval {action_id} state changed concurrently"
                )
            updated = self._fetch_action_locked(action_id)
            assert updated is not None
            # Fail closed: roll back approval if recording APPROVAL_GRANTED fails.
            self._emit_audit(
                AuditEventType.APPROVAL_GRANTED,
                action=updated,
                outcome="granted",
                actor=actor,
                fail_closed=True,
            )
            self._conn.commit()
            return updated
        except ApprovalError:
            raise
        except KillSwitchEngagedError:
            raise
        except KeyError:
            raise
        except BaseException:
            self._conn.rollback()
            raise

    @_db_locked
    def deny_action(self, action_id: str, *, actor: str = "") -> PendingAction:
        """Deny a pending or approved (unconsumed) action."""
        from openjarvis.security.types import AuditEventType

        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            action = self._fetch_action_locked(action_id)
            if action is None:
                self._conn.rollback()
                raise KeyError(f"Action not found: {action_id}")
            if action.status == STATUS_EXECUTED:
                self._conn.rollback()
                err = ApprovalStateError(f"Approval {action_id} was already executed")
                self._emit_audit(
                    self._audit_type_for_error(err),
                    action=action,
                    outcome="replay_rejected",
                    reason=str(err),
                    error_code="ApprovalStateError",
                    actor=actor,
                )
                raise err
            if action.status == STATUS_EXPIRED:
                self._conn.rollback()
                err = ApprovalExpiredError(f"Approval {action_id} has expired")
                self._emit_audit(
                    self._audit_type_for_error(err),
                    action=action,
                    outcome="expired",
                    reason=str(err),
                    error_code="ApprovalExpiredError",
                    actor=actor,
                )
                raise err
            self._conn.execute(
                "UPDATE pending_actions SET status = ?, decision_at = ? WHERE id = ?",
                (STATUS_DENIED, now, action_id),
            )
            updated = self._fetch_action_locked(action_id)
            self._conn.commit()
            assert updated is not None
            self._emit_audit(
                AuditEventType.APPROVAL_DENIED,
                action=updated,
                outcome="denied",
                actor=actor,
            )
            return updated
        except (ApprovalError, KeyError):
            raise
        except BaseException:
            self._conn.rollback()
            raise

    @_db_locked
    def verify_approved(
        self,
        action_id: str,
        *,
        action_type: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        target: Optional[str] = None,
        expected_hash: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Verify an approval is approved, unexpired, unused, and hash-matched."""
        from openjarvis.security.types import AuditEventType

        denied_msg = self._reject_if_kill_switch_engaged(
            action_id=action_id,
            default_action_type="approval_verify",
            outcome="denied",
            message="Kill switch engaged: cannot verify approval until released.",
            action_type=action_type,
            payload=payload,
            target=target,
        )
        if denied_msg is not None:
            return False, denied_msg

        now_dt = datetime.now(timezone.utc)
        action = self._fetch_action_locked(action_id)
        if action is None:
            msg = f"Approval {action_id} not found"
            self._emit_audit(
                AuditEventType.APPROVAL_REPLAY_REJECTED,
                action_id=action_id,
                action_type=action_type or "",
                payload=payload,
                target=target or "",
                outcome="not_found",
                reason=msg,
                error_code="ApprovalNotFound",
            )
            return False, msg
        if action.status in (STATUS_PENDING, STATUS_APPROVED) and _is_expired(
            action.expires_at, now_dt
        ):
            self._conn.execute(
                "UPDATE pending_actions SET status = ? WHERE id = ?",
                (STATUS_EXPIRED, action_id),
            )
            self._conn.commit()
            msg = f"Approval {action_id} has expired"
            self._emit_audit(
                AuditEventType.APPROVAL_EXPIRED,
                action=action,
                outcome="expired",
                reason=msg,
                error_code="ApprovalExpiredError",
            )
            return False, msg
        if action.status == STATUS_EXPIRED:
            msg = f"Approval {action_id} has expired"
            self._emit_audit(
                AuditEventType.APPROVAL_EXPIRED,
                action=action,
                outcome="expired",
                reason=msg,
                error_code="ApprovalExpiredError",
            )
            return False, msg
        if action.status == STATUS_EXECUTED or action.consumed_at is not None:
            msg = f"Approval {action_id} has already been used (single-use)"
            self._emit_audit(
                AuditEventType.APPROVAL_REPLAY_REJECTED,
                action=action,
                outcome="replay_rejected",
                reason=msg,
                error_code="ApprovalReplayRejected",
            )
            return False, msg
        if action.status != STATUS_APPROVED:
            msg = f"Approval {action_id} is '{action.status}', not approved"
            self._emit_audit(
                AuditEventType.APPROVAL_DENIED,
                action=action,
                outcome="not_approved",
                reason=msg,
                error_code="ApprovalStateError",
            )
            return False, msg
        hash_error = self._validate_record_hash(
            action,
            action_type=action_type,
            payload=payload,
            target=target,
            expected_hash=expected_hash,
        )
        if hash_error is not None:
            self._emit_audit(
                AuditEventType.APPROVAL_HASH_MISMATCH,
                action=action,
                action_type=action_type or action.action_type,
                payload=payload if payload is not None else action.payload,
                target=target if target is not None else action.target,
                outcome="hash_mismatch",
                reason=hash_error,
                error_code="ApprovalHashMismatchError",
            )
            return False, hash_error
        return True, action.action_hash

    @_db_locked
    def consume_approved(
        self,
        action_id: str,
        *,
        action_type: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        target: Optional[str] = None,
        expected_hash: Optional[str] = None,
        actor: str = "",
    ) -> Tuple[bool, str]:
        """Atomically verify and single-use consume an approved action."""
        from openjarvis.security.types import AuditEventType, AuditWriteError

        denied_msg = self._reject_if_kill_switch_engaged(
            action_id=action_id,
            default_action_type="approval_consume",
            outcome="denied",
            message="Kill switch engaged: cannot consume approval until released.",
            action_type=action_type,
            payload=payload,
            target=target,
            actor=actor,
        )
        if denied_msg is not None:
            return False, denied_msg

        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            action = self._fetch_action_locked(action_id)
            if action is None:
                self._conn.rollback()
                msg = f"Approval {action_id} not found"
                self._emit_audit(
                    AuditEventType.APPROVAL_REPLAY_REJECTED,
                    action_id=action_id,
                    action_type=action_type or "",
                    payload=payload,
                    target=target or "",
                    outcome="not_found",
                    reason=msg,
                    error_code="ApprovalNotFound",
                    actor=actor,
                )
                return False, msg
            if action.status in (STATUS_PENDING, STATUS_APPROVED) and _is_expired(
                action.expires_at, now_dt
            ):
                self._conn.execute(
                    "UPDATE pending_actions SET status = ? WHERE id = ?",
                    (STATUS_EXPIRED, action_id),
                )
                self._conn.commit()
                msg = f"Approval {action_id} has expired"
                self._emit_audit(
                    AuditEventType.APPROVAL_EXPIRED,
                    action=action,
                    outcome="expired",
                    reason=msg,
                    error_code="ApprovalExpiredError",
                    actor=actor,
                )
                return False, msg
            if action.status == STATUS_EXPIRED:
                self._conn.rollback()
                msg = f"Approval {action_id} has expired"
                self._emit_audit(
                    AuditEventType.APPROVAL_EXPIRED,
                    action=action,
                    outcome="expired",
                    reason=msg,
                    error_code="ApprovalExpiredError",
                    actor=actor,
                )
                return False, msg
            if action.status == STATUS_EXECUTED or action.consumed_at is not None:
                self._conn.rollback()
                msg = f"Approval {action_id} has already been used (single-use)"
                self._emit_audit(
                    AuditEventType.APPROVAL_REPLAY_REJECTED,
                    action=action,
                    outcome="replay_rejected",
                    reason=msg,
                    error_code="ApprovalReplayRejected",
                    actor=actor,
                )
                return False, msg
            if action.status != STATUS_APPROVED:
                self._conn.rollback()
                msg = f"Approval {action_id} is '{action.status}', not approved"
                self._emit_audit(
                    AuditEventType.APPROVAL_DENIED,
                    action=action,
                    outcome="not_approved",
                    reason=msg,
                    error_code="ApprovalStateError",
                    actor=actor,
                )
                return False, msg
            hash_error = self._validate_record_hash(
                action,
                action_type=action_type,
                payload=payload,
                target=target,
                expected_hash=expected_hash,
            )
            if hash_error is not None:
                self._conn.rollback()
                self._emit_audit(
                    AuditEventType.APPROVAL_HASH_MISMATCH,
                    action=action,
                    action_type=action_type or action.action_type,
                    payload=payload if payload is not None else action.payload,
                    target=target if target is not None else action.target,
                    outcome="hash_mismatch",
                    reason=hash_error,
                    error_code="ApprovalHashMismatchError",
                    actor=actor,
                )
                return False, hash_error

            cur = self._conn.execute(
                "UPDATE pending_actions SET status = ?, consumed_at = ? "
                "WHERE id = ? AND status = ? AND action_hash = ? "
                "AND consumed_at IS NULL",
                (STATUS_EXECUTED, now, action_id, STATUS_APPROVED, action.action_hash),
            )
            if cur.rowcount != 1:
                self._conn.rollback()
                msg = f"Approval {action_id} could not be consumed (already used)"
                self._emit_audit(
                    AuditEventType.APPROVAL_REPLAY_REJECTED,
                    action=action,
                    outcome="replay_rejected",
                    reason=msg,
                    error_code="ApprovalReplayRejected",
                    actor=actor,
                )
                return False, msg

            # Fail closed: roll back consumption if recording APPROVAL_CONSUMED fails.
            try:
                self._emit_audit(
                    AuditEventType.APPROVAL_CONSUMED,
                    action=action,
                    outcome="consumed",
                    actor=actor,
                    fail_closed=True,
                )
            except AuditWriteError as exc:
                self._conn.rollback()
                return False, f"Audit logging failed (fail-closed): {exc}"

            self._conn.commit()
            return True, action.action_hash
        except BaseException:
            self._conn.rollback()
            raise

    # -- Permission memory -----------------------------------------------------

    def get_permission(self, permission_key: str) -> Optional[PermissionRule]:
        row = self._conn.execute(
            "SELECT permission_key, decision, times_approved, times_denied, "
            "last_updated, notes FROM permission_memory WHERE permission_key = ?",
            (permission_key,),
        ).fetchone()
        return PermissionRule.from_row(row) if row else None

    def set_permission(
        self,
        permission_key: str,
        decision: str,
        *,
        approved: bool = False,
        notes: str = "",
    ) -> None:
        """Upsert a permission rule, incrementing the relevant counter."""
        now = datetime.now(timezone.utc).isoformat()
        existing = self.get_permission(permission_key)
        if existing:
            times_approved = existing.times_approved + (1 if approved else 0)
            times_denied = existing.times_denied + (0 if approved else 1)
            self._conn.execute(
                "UPDATE permission_memory SET decision = ?, times_approved = ?, "
                "times_denied = ?, last_updated = ?, notes = ? "
                "WHERE permission_key = ?",
                (
                    decision,
                    times_approved,
                    times_denied,
                    now,
                    notes or existing.notes,
                    permission_key,
                ),
            )
        else:
            self._conn.execute(
                "INSERT INTO permission_memory "
                "(permission_key, decision, times_approved, times_denied, "
                "last_updated, notes) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    permission_key,
                    decision,
                    1 if approved else 0,
                    0 if approved else 1,
                    now,
                    notes,
                ),
            )
        self._conn.commit()

    def clear_permission(self, permission_key: str) -> None:
        self._conn.execute(
            "DELETE FROM permission_memory WHERE permission_key = ?",
            (permission_key,),
        )
        self._conn.commit()

    def list_permissions(self) -> List[PermissionRule]:
        rows = self._conn.execute(
            "SELECT permission_key, decision, times_approved, times_denied, "
            "last_updated, notes FROM permission_memory ORDER BY last_updated DESC"
        ).fetchall()
        return [PermissionRule.from_row(r) for r in rows]

    def get_seen_ids(self) -> set:
        """Return all doc_ids and message_ids previously queued (any status).

        Used by ``ProactiveAgent`` to skip items it has already proposed so
        they don't resurface on every run while still unread/unanswered.
        """
        seen: set = set()
        rows = self._conn.execute("SELECT payload FROM pending_actions").fetchall()
        for (payload_json,) in rows:
            try:
                payload = json.loads(payload_json) if payload_json else {}
            except json.JSONDecodeError:
                continue
            doc_id = payload.get("doc_id", "")
            if doc_id:
                seen.add(doc_id)
            msg_id = payload.get("message_id", "")
            if msg_id:
                seen.add(f"gmail:{msg_id}")
        return seen

    def close(self) -> None:
        self._conn.close()


__all__ = [
    "ApprovalError",
    "ApprovalExpiredError",
    "ApprovalHashMismatchError",
    "ApprovalStateError",
    "ApprovalStore",
    "DEFAULT_APPROVAL_TTL_SECONDS",
    "PendingAction",
    "PermissionRule",
    "DECISION_ALWAYS_APPROVE",
    "DECISION_ALWAYS_DENY",
    "DECISION_ASK",
    "STATUS_PENDING",
    "STATUS_APPROVED",
    "STATUS_DENIED",
    "STATUS_EXPIRED",
    "STATUS_EXECUTED",
    "TIER_TRIVIAL",
    "TIER_LOW",
    "TIER_MEDIUM",
    "TIER_HIGH",
]
