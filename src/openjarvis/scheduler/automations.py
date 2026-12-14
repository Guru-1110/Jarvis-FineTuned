"""F28: User-defined personal automations gated by F12 kill switch & F10."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitchEngagedError, get_kill_switch
from openjarvis.security.taint import get_active_run_taint
from openjarvis.security.types import AuditEvent, AuditEventType
from openjarvis.tools._stubs import ApprovalError
from openjarvis.tools.approval_store import ApprovalStore, PendingAction

EXTERNAL_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "email_send",
        "github_comment",
        "calendar_create",
        "calendar_update",
        "calendar_accept",
        "calendar_decline",
        "http_post",
        "external_write",
        "shell_exec",
    }
)

AutomationExecutor = Callable[[str, Dict[str, Any]], Dict[str, Any]]


@dataclass(slots=True)
class AutomationRule:
    """User-configured recurring automation definition."""

    id: str
    name: str
    action_type: str
    trigger_spec: str = "daily"
    payload: Dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = True
    enabled: bool = True
    created_at: str = ""
    last_run_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "action_type": self.action_type,
            "trigger_spec": self.trigger_spec,
            "payload": dict(self.payload),
            "requires_approval": self.requires_approval,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "last_run_at": self.last_run_at,
        }


@dataclass(slots=True)
class AutomationRun:
    """Recorded execution or security-blocked attempt of an automation rule."""

    id: str
    rule_id: str
    status: str
    approval_id: str = ""
    detail: str = ""
    ran_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "status": self.status,
            "approval_id": self.approval_id,
            "detail": self.detail,
            "ran_at": self.ran_at,
        }


class AutomationManager:
    """Scheduled automation registry enforcing F12 kill switch and F10/N1."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        approval_store: Optional[ApprovalStore] = None,
        audit_logger: Optional[Any] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        resolved = (
            Path(db_path)
            if db_path is not None
            else (get_config_dir() / "automations.db")
        )
        self._db_path = resolved
        if str(resolved) != ":memory:":
            resolved.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(resolved), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if str(resolved) != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._audit_logger = audit_logger
        self._kill_switch = kill_switch
        self._owns_approval_store = approval_store is None
        if approval_store is not None:
            self._approval_store = approval_store
        elif str(resolved) == ":memory:":
            self._approval_store = ApprovalStore(":memory:", audit_logger=audit_logger)
        else:
            self._approval_store = ApprovalStore(
                resolved.parent / "approvals.db", audit_logger=audit_logger
            )
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS automation_rules (
                    id                TEXT PRIMARY KEY,
                    name              TEXT NOT NULL,
                    action_type       TEXT NOT NULL,
                    trigger_spec      TEXT NOT NULL DEFAULT 'daily',
                    payload           TEXT NOT NULL DEFAULT '{}',
                    requires_approval INTEGER NOT NULL DEFAULT 1,
                    enabled           INTEGER NOT NULL DEFAULT 1,
                    created_at        TEXT NOT NULL,
                    last_run_at       TEXT
                );
                CREATE TABLE IF NOT EXISTS automation_runs (
                    id          TEXT PRIMARY KEY,
                    rule_id     TEXT NOT NULL,
                    status      TEXT NOT NULL,
                    approval_id TEXT NOT NULL DEFAULT '',
                    detail      TEXT NOT NULL DEFAULT '',
                    ran_at      TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
        if self._owns_approval_store:
            self._approval_store.close()

    def _ensure_not_killed(self, action: str, target: str = "") -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks.is_engaged():
            self._emit_audit(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                action_type=action,
                target=target or action,
                outcome="blocked",
                reason="kill_switch_active",
                actor="system",
            )
            raise KillSwitchEngagedError(f"Blocked {action}: kill switch is active")

    def _emit_audit(
        self,
        *,
        event_type: AuditEventType,
        action_type: str,
        target: str,
        outcome: str,
        reason: str = "",
        actor: str = "agent",
    ) -> None:
        if self._audit_logger is None:
            return
        try:
            self._audit_logger.log_audit(
                AuditEvent(
                    event_type=event_type,
                    tool_name="automation_manager",
                    action_type=action_type,
                    target=target,
                    risk_tier="high",
                    outcome=outcome,
                    reason=reason,
                    actor=actor,
                )
            )
        except Exception:
            pass

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> AutomationRule:
        return AutomationRule(
            id=str(row["id"]),
            name=str(row["name"]),
            action_type=str(row["action_type"]),
            trigger_spec=str(row["trigger_spec"]),
            payload=json.loads(row["payload"] or "{}"),
            requires_approval=bool(row["requires_approval"]),
            enabled=bool(row["enabled"]),
            created_at=str(row["created_at"]),
            last_run_at=row["last_run_at"],
        )

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> AutomationRun:
        return AutomationRun(
            id=str(row["id"]),
            rule_id=str(row["rule_id"]),
            status=str(row["status"]),
            approval_id=str(row["approval_id"]),
            detail=str(row["detail"]),
            ran_at=str(row["ran_at"]),
        )

    def create_rule(
        self,
        name: str,
        action_type: str,
        *,
        trigger_spec: str = "daily",
        payload: Optional[Dict[str, Any]] = None,
        requires_approval: Optional[bool] = None,
        enabled: bool = True,
    ) -> AutomationRule:
        """Create an automation rule; external actions default to approval-gated."""
        self._ensure_not_killed("create_automation")
        clean_name = str(name or "").strip()
        clean_type = str(action_type or "").strip().lower()
        if not clean_name or not clean_type:
            raise ValueError("name and action_type are required")
        # N1: external actions fail closed to requires_approval=True.
        is_external = clean_type in EXTERNAL_ACTION_TYPES
        req_app = True if is_external else bool(requires_approval)
        rule_id = f"auto_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO automation_rules (
                    id, name, action_type, trigger_spec, payload,
                    requires_approval, enabled, created_at, last_run_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    rule_id,
                    clean_name,
                    clean_type,
                    str(trigger_spec or "daily").strip(),
                    json.dumps(dict(payload or {})),
                    int(req_app),
                    int(bool(enabled)),
                    now_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM automation_rules WHERE id = ?", (rule_id,)
            ).fetchone()
        return self._row_to_rule(row)

    def get_rule(self, rule_id: str) -> Optional[AutomationRule]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM automation_rules WHERE id = ?",
                (str(rule_id or "").strip(),),
            ).fetchone()
        return self._row_to_rule(row) if row is not None else None

    def list_rules(self) -> List[AutomationRule]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM automation_rules ORDER BY created_at DESC"
            ).fetchall()
        return [self._row_to_rule(r) for r in rows]

    @staticmethod
    def _approval_payload(rule: AutomationRule) -> Dict[str, Any]:
        return {
            "rule_id": rule.id,
            "action_type": rule.action_type,
            "payload": dict(rule.payload),
        }

    def queue_rule_approval(
        self,
        rule_id: str,
        *,
        source_run: str = "",
        expires_in_seconds: float = 900.0,
        actor: str = "user",
    ) -> PendingAction:
        """Queue an F10 SHA-256 bound approval request for an automation rule."""
        self._ensure_not_killed("queue_automation_approval", target=rule_id)
        rule = self.get_rule(rule_id)
        if rule is None:
            raise KeyError(f"Unknown automation rule: {rule_id}")
        return self._approval_store.queue_action(
            action_type=rule.action_type,
            description=f"Run automation '{rule.name}' ({rule.action_type})",
            payload=self._approval_payload(rule),
            permission_key=f"automation:{rule.action_type}",
            tier="high",
            target=rule.id,
            source_run=source_run,
            ttl_seconds=int(expires_in_seconds),
            actor=actor,
        )

    def _record_run(
        self, rule_id: str, status: str, *, approval_id: str = "", detail: str = ""
    ) -> AutomationRun:
        run_id = f"autorun_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO automation_runs
                    (id, rule_id, status, approval_id, detail, ran_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (run_id, rule_id, status, approval_id, detail, now_iso),
            )
            if status == "succeeded":
                self._conn.execute(
                    "UPDATE automation_rules SET last_run_at = ? WHERE id = ?",
                    (now_iso, rule_id),
                )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM automation_runs WHERE id = ?", (run_id,)
            ).fetchone()
        return self._row_to_run(row)

    def list_runs(self, rule_id: Optional[str] = None) -> List[AutomationRun]:
        with self._lock:
            if rule_id:
                rows = self._conn.execute(
                    "SELECT * FROM automation_runs WHERE rule_id = ? "
                    "ORDER BY ran_at DESC",
                    (rule_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM automation_runs ORDER BY ran_at DESC"
                ).fetchall()
        return [self._row_to_run(r) for r in rows]

    def run_rule(
        self,
        rule_id: str,
        *,
        approval_id: Optional[str] = None,
        payload_override: Optional[Dict[str, Any]] = None,
        actor: str = "user",
        executor: Optional[AutomationExecutor] = None,
    ) -> AutomationRun:
        """Execute an automation rule after F12 kill switch, N2, and F10 checks."""
        self._ensure_not_killed("run_automation", target=rule_id)
        rule = self.get_rule(rule_id)
        if rule is None:
            raise KeyError(f"Unknown automation rule: {rule_id}")
        if not rule.enabled:
            self._record_run(rule.id, "skipped_disabled", detail="Rule is disabled")
            raise SecurityBlockError(f"Automation rule {rule.id!r} is disabled.")

        needs_gate = rule.requires_approval or rule.action_type in EXTERNAL_ACTION_TYPES
        if needs_gate:
            taint = get_active_run_taint()
            if taint is not None and taint.tainted:
                self._record_run(
                    rule.id,
                    "blocked_tainted",
                    detail="Tainted run cannot execute approval-gated automation",
                )
                raise SecurityBlockError("Blocked automation during tainted run (N2).")
            if not approval_id:
                self._record_run(
                    rule.id,
                    "blocked_missing_approval",
                    detail="F10 approval_id is required",
                )
                raise ApprovalError(
                    f"Automation '{rule.name}' requires an F10 approval_id."
                )
            expected_payload = self._approval_payload(rule)
            if payload_override is not None:
                expected_payload["payload"] = dict(payload_override)
            ok, msg = self._approval_store.consume_approved(
                approval_id,
                action_type=rule.action_type,
                payload=expected_payload,
                target=rule.id,
                actor=actor,
            )
            if not ok:
                self._record_run(
                    rule.id,
                    "blocked_approval_invalid",
                    approval_id=approval_id,
                    detail=msg,
                )
                raise ApprovalError(msg)

        out_detail = "ok"
        if executor is not None:
            res = executor(rule.action_type, dict(rule.payload))
            out_detail = json.dumps(res)
        run = self._record_run(
            rule.id,
            "succeeded",
            approval_id=str(approval_id or ""),
            detail=out_detail,
        )
        self._emit_audit(
            event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type=rule.action_type,
            target=rule.id,
            outcome="allowed",
            actor=actor,
        )
        return run
