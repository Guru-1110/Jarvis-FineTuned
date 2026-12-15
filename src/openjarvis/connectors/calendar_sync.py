"""F26: Calendar read, conflict detection & F10 approval-gated writes."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError, _resolve_audit_logger
from openjarvis.security.injection_scanner import sanitize_untrusted_text
from openjarvis.security.kill_switch import KillSwitchEngagedError
from openjarvis.security.taint import get_active_run_taint, mark_active_run_tainted
from openjarvis.security.types import AuditEvent, AuditEventType, redact
from openjarvis.tools._stubs import ApprovalError
from openjarvis.tools.approval_store import TIER_HIGH, ApprovalStore, PendingAction

CALENDAR_WRITE_ACTION_TYPES = frozenset(
    {"calendar_create", "calendar_update", "calendar_accept", "calendar_decline"}
)


def parse_utc_datetime(value: str | datetime) -> datetime:
    """Parse an ISO/RFC3339 date or datetime into a UTC-aware datetime."""
    if isinstance(value, datetime):
        return (
            value.astimezone(timezone.utc)
            if value.tzinfo
            else value.replace(tzinfo=timezone.utc)
        )
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Empty timestamp")
    normalized = raw.replace("Z", "+00:00")
    if len(normalized) == 10 and normalized[4] == "-" and normalized[7] == "-":
        normalized = f"{normalized}T00:00:00+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(slots=True)
class CalendarEventRecord:
    """Normalized calendar event record persisted for conflict inspection."""

    id: str
    calendar_id: str
    title: str
    start_at: str
    end_at: str
    source: str = "gcalendar"
    location: str = ""
    description: str = ""
    response_status: str = ""
    attendees: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "calendar_id": self.calendar_id,
            "title": self.title,
            "start_at": self.start_at,
            "end_at": self.end_at,
            "source": self.source,
            "location": self.location,
            "description": self.description,
            "response_status": self.response_status,
            "attendees": list(self.attendees),
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True)
class CalendarConflict:
    """A scheduling clash involving calendar events, TestRounds, tasks, or slots."""

    conflict_type: (
        str  # event_overlap | test_round_clash | deadline_clash | busy_hours_clash
    )
    severity: str
    summary: str
    primary_id: str
    conflicting_id: str
    overlap_start: str
    overlap_end: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "conflict_type": self.conflict_type,
            "severity": self.severity,
            "summary": self.summary,
            "primary_id": self.primary_id,
            "conflicting_id": self.conflicting_id,
            "overlap_start": self.overlap_start,
            "overlap_end": self.overlap_end,
        }


@dataclass(slots=True)
class CalendarWriteProposal:
    """Staged calendar write waiting for F10 single-use bound approval."""

    id: str
    action_type: str
    calendar_id: str
    event_id: str
    title: str
    start_at: str
    end_at: str
    description: str
    attendees: List[str]
    status: str
    approval_id: str
    created_at: str
    executed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type,
            "calendar_id": self.calendar_id,
            "event_id": self.event_id,
            "title": self.title,
            "start_at": self.start_at,
            "end_at": self.end_at,
            "description": self.description,
            "attendees": list(self.attendees),
            "status": self.status,
            "approval_id": self.approval_id,
            "created_at": self.created_at,
            "executed_at": self.executed_at,
        }


class CalendarManager:
    """Read-first calendar aggregator, clash detector & F10 write gate (F26)."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        approval_db_path: str | Path | None = None,
        audit_logger: Any = None,
        kill_switch: Any = None,
    ) -> None:
        base_dir = get_config_dir()
        resolved = (
            Path(db_path).expanduser()
            if db_path is not None and str(db_path).strip()
            else base_dir / "calendar_sync.db"
        )
        self._db_path = resolved
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._approval_db_path = (
            str(Path(approval_db_path).expanduser())
            if approval_db_path is not None
            else str(resolved.parent / "approvals.db")
        )
        self._audit_logger = audit_logger
        self._kill_switch = kill_switch
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(resolved), check_same_thread=False, timeout=30.0
        )
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._create_tables()

    def _create_tables(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS calendar_events (
                id TEXT PRIMARY KEY,
                calendar_id TEXT NOT NULL DEFAULT 'primary',
                title TEXT NOT NULL,
                start_at TEXT NOT NULL,
                end_at TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'gcalendar',
                location TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                response_status TEXT NOT NULL DEFAULT '',
                attendees TEXT NOT NULL DEFAULT '[]',
                metadata TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS calendar_write_proposals (
                id TEXT PRIMARY KEY,
                action_type TEXT NOT NULL,
                calendar_id TEXT NOT NULL DEFAULT 'primary',
                event_id TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL DEFAULT '',
                start_at TEXT NOT NULL DEFAULT '',
                end_at TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                attendees TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'pending_approval',
                approval_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                executed_at TEXT
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _effective_kill_switch(self) -> Any:
        if self._kill_switch is not None:
            return self._kill_switch
        from openjarvis.security.kill_switch import get_kill_switch

        return get_kill_switch()

    def _check_kill_switch(self) -> None:
        if self._effective_kill_switch().is_engaged():
            raise KillSwitchEngagedError(
                "Operation blocked: global kill switch is engaged."
            )

    def _emit_audit(
        self,
        event_type: AuditEventType,
        *,
        action_type: str,
        target: str = "",
        outcome: str = "",
        reason: str = "",
        error_code: str = "",
        approval_id: str = "",
        actor: str = "calendar_sync",
        params: Optional[Dict[str, Any]] = None,
    ) -> None:
        audit = _resolve_audit_logger(self._audit_logger)
        if audit is None:
            return
        try:
            audit.log_audit(
                AuditEvent(
                    event_type=event_type,
                    tool_name="calendar_sync",
                    action_type=action_type,
                    target=str(redact(target)),
                    risk_tier="high" if "calendar_" in action_type else "low",
                    approval_id=approval_id,
                    outcome=outcome,
                    reason=str(redact(reason)),
                    error_code=str(redact(error_code)),
                    params_summary=redact(params or {}),
                    actor=str(redact(actor)),
                )
            )
        except Exception:
            pass

    def upsert_event(
        self,
        *,
        event_id: Optional[str] = None,
        calendar_id: str = "primary",
        title: str,
        start_at: str,
        end_at: Optional[str] = None,
        source: str = "gcalendar",
        location: str = "",
        description: str = "",
        response_status: str = "",
        attendees: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        untrusted: bool = False,
    ) -> CalendarEventRecord:
        """Persist or update a read calendar event locally."""
        start_dt = parse_utc_datetime(start_at)
        end_dt = parse_utc_datetime(end_at) if end_at else start_dt + timedelta(hours=1)
        if end_dt <= start_dt:
            raise ValueError("Calendar event end_at must be after start_at")
        clean_title = (title or "").strip() or "(Untitled Event)"
        clean_desc = description or ""
        if untrusted:
            mark_active_run_tainted(f"calendar:{source}:{event_id or clean_title}")
            clean_title, _ = sanitize_untrusted_text(clean_title)
            clean_desc, _ = sanitize_untrusted_text(clean_desc)

        rec = CalendarEventRecord(
            id=event_id or f"cal_{uuid.uuid4().hex[:12]}",
            calendar_id=calendar_id or "primary",
            title=clean_title,
            start_at=start_dt.isoformat(),
            end_at=end_dt.isoformat(),
            source=source or "gcalendar",
            location=str(location or ""),
            description=clean_desc,
            response_status=str(response_status or ""),
            attendees=list(attendees or []),
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO calendar_events
                    (id, calendar_id, title, start_at, end_at, source,
                     location, description, response_status, attendees, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.id,
                    rec.calendar_id,
                    rec.title,
                    rec.start_at,
                    rec.end_at,
                    rec.source,
                    rec.location,
                    rec.description,
                    rec.response_status,
                    json.dumps(rec.attendees),
                    json.dumps(rec.metadata),
                ),
            )
            self._conn.commit()
        return rec

    def ingest_raw_events(
        self,
        raw_events: Iterable[Dict[str, Any]],
        *,
        calendar_id: str = "primary",
        source: str = "gcalendar",
    ) -> List[CalendarEventRecord]:
        """Normalize raw Google Calendar API event dicts (marks run tainted N2)."""
        self._check_kill_switch()
        records: List[CalendarEventRecord] = []
        for raw in raw_events:
            evt_id = str(raw.get("id") or uuid.uuid4().hex[:12])
            start_obj = raw.get("start") if isinstance(raw.get("start"), dict) else {}
            end_obj = raw.get("end") if isinstance(raw.get("end"), dict) else {}
            start_s = str(
                start_obj.get("dateTime")
                or start_obj.get("date")
                or raw.get("start_at")
                or ""
            )
            end_s = str(
                end_obj.get("dateTime")
                or end_obj.get("date")
                or raw.get("end_at")
                or ""
            )
            if not start_s:
                continue
            attendees_raw = raw.get("attendees") or []
            attendees: List[str] = []
            self_status = str(raw.get("response_status") or "")
            for item in attendees_raw:
                if isinstance(item, dict):
                    email_val = str(item.get("email") or "").strip()
                    if email_val:
                        attendees.append(email_val)
                    if item.get("self") and not self_status:
                        self_status = str(item.get("responseStatus") or "")
                elif isinstance(item, str) and item.strip():
                    attendees.append(item.strip())

            records.append(
                self.upsert_event(
                    event_id=evt_id,
                    calendar_id=str(raw.get("calendar_id") or calendar_id),
                    title=str(raw.get("summary") or raw.get("title") or "(No title)"),
                    start_at=start_s,
                    end_at=end_s or None,
                    source=source,
                    location=str(raw.get("location") or ""),
                    description=str(raw.get("description") or ""),
                    response_status=self_status,
                    attendees=attendees,
                    untrusted=True,
                )
            )
        return records

    def list_events(
        self,
        *,
        start_after: Optional[str] = None,
        end_before: Optional[str] = None,
    ) -> List[CalendarEventRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, calendar_id, title, start_at, end_at, source, "
                "location, description, response_status, attendees, metadata "
                "FROM calendar_events ORDER BY start_at ASC"
            ).fetchall()
        start_bound = parse_utc_datetime(start_after) if start_after else None
        end_bound = parse_utc_datetime(end_before) if end_before else None
        records: List[CalendarEventRecord] = []
        for row in rows:
            rec = CalendarEventRecord(
                id=row[0],
                calendar_id=row[1],
                title=row[2],
                start_at=row[3],
                end_at=row[4],
                source=row[5],
                location=row[6],
                description=row[7],
                response_status=row[8],
                attendees=json.loads(row[9] or "[]"),
                metadata=json.loads(row[10] or "{}"),
            )
            s_dt = parse_utc_datetime(rec.start_at)
            e_dt = parse_utc_datetime(rec.end_at)
            if start_bound and e_dt <= start_bound:
                continue
            if end_bound and s_dt >= end_bound:
                continue
            records.append(rec)
        return records

    def detect_conflicts(
        self,
        *,
        career_db_path: str | Path | None = None,
        scheduler_db_path: str | Path | None = None,
        planner_db_path: str | Path | None = None,
        start_after: Optional[str] = None,
        end_before: Optional[str] = None,
    ) -> List[CalendarConflict]:
        """Detect clashes across calendar events, TestRounds, tasks & slots."""
        events = self.list_events(start_after=start_after, end_before=end_before)
        parsed_events: List[Tuple[CalendarEventRecord, datetime, datetime]] = [
            (ev, parse_utc_datetime(ev.start_at), parse_utc_datetime(ev.end_at))
            for ev in events
        ]
        conflicts: List[CalendarConflict] = []

        # 1. Event-vs-Event overlaps
        for i, (ev1, s1, e1) in enumerate(parsed_events):
            if ev1.response_status == "declined":
                continue
            for ev2, s2, e2 in parsed_events[i + 1 :]:
                if ev2.response_status == "declined":
                    continue
                if s1 < e2 and s2 < e1:
                    conflicts.append(
                        CalendarConflict(
                            conflict_type="event_overlap",
                            severity="high",
                            summary=f"'{ev1.title}' overlaps '{ev2.title}'",
                            primary_id=ev1.id,
                            conflicting_id=ev2.id,
                            overlap_start=max(s1, s2).isoformat(),
                            overlap_end=min(e1, e2).isoformat(),
                        )
                    )

        # 2. Calendar Events vs CareerTrackerStore TestRounds
        c_db = (
            Path(career_db_path).expanduser()
            if career_db_path
            else self._db_path.parent / "career.db"
        )
        if c_db.exists():
            from openjarvis.career.tracker import CareerTrackerStore

            tracker = CareerTrackerStore(db_path=str(c_db))
            try:
                for rnd in tracker.list_test_rounds():
                    if not rnd.scheduled_at or rnd.result in ("passed", "failed"):
                        continue
                    r_start = parse_utc_datetime(rnd.scheduled_at)
                    r_end = r_start + timedelta(minutes=60)
                    for ev, s_dt, e_dt in parsed_events:
                        if ev.response_status == "declined":
                            continue
                        if s_dt < r_end and r_start < e_dt:
                            conflicts.append(
                                CalendarConflict(
                                    conflict_type="test_round_clash",
                                    severity="critical",
                                    summary=(
                                        f"Calendar event '{ev.title}' clashes with "
                                        f"test round '{rnd.round_name}'"
                                    ),
                                    primary_id=ev.id,
                                    conflicting_id=rnd.id,
                                    overlap_start=max(s_dt, r_start).isoformat(),
                                    overlap_end=min(e_dt, r_end).isoformat(),
                                )
                            )
            finally:
                tracker.close()

        # 3. Calendar Events vs Pending TodoTask deadlines
        s_db = (
            Path(scheduler_db_path).expanduser()
            if scheduler_db_path
            else self._db_path.parent / "scheduler.db"
        )
        if s_db.exists():
            from openjarvis.scheduler.scheduler import TaskScheduler
            from openjarvis.scheduler.store import SchedulerStore

            sched_store = SchedulerStore(str(s_db))
            sched = TaskScheduler(sched_store)
            try:
                for task in sched.list_deadline_tasks(include_done=False):
                    if not task.deadline_at:
                        continue
                    t_end = parse_utc_datetime(task.deadline_at)
                    t_start = t_end - timedelta(minutes=max(15, task.estimated_minutes))
                    for ev, s_dt, e_dt in parsed_events:
                        if ev.response_status == "declined":
                            continue
                        if s_dt < t_end and t_start < e_dt:
                            conflicts.append(
                                CalendarConflict(
                                    conflict_type="deadline_clash",
                                    severity="medium",
                                    summary=(
                                        f"Calendar event '{ev.title}' overlaps "
                                        f"task window '{task.title}'"
                                    ),
                                    primary_id=ev.id,
                                    conflicting_id=task.id,
                                    overlap_start=max(s_dt, t_start).isoformat(),
                                    overlap_end=min(e_dt, t_end).isoformat(),
                                )
                            )
            finally:
                sched_store.close()

        # 4. Flag events outside FreeSlots on configured weekdays
        p_db = (
            Path(planner_db_path).expanduser()
            if planner_db_path
            else self._db_path.parent / "planner.db"
        )
        if p_db.exists():
            from openjarvis.agents.planner import (
                WEEKDAY_LABELS,
                PlannerStore,
                _parse_hhmm_minutes,
            )

            planner = PlannerStore(db_path=str(p_db))
            try:
                all_slots = planner.list_free_slots()
                if all_slots:
                    by_day: Dict[int, List[Any]] = {}
                    for slot in all_slots:
                        by_day.setdefault(slot.weekday, []).append(slot)
                    for ev, s_dt, e_dt in parsed_events:
                        if ev.response_status == "declined":
                            continue
                        day_slots = by_day.get(s_dt.weekday(), [])
                        if not day_slots:
                            continue
                        ev_start_min = s_dt.hour * 60 + s_dt.minute
                        ev_end_min = e_dt.hour * 60 + e_dt.minute
                        if ev_end_min <= ev_start_min:
                            ev_end_min = 24 * 60
                        fits_any = any(
                            _parse_hhmm_minutes(slot.start_time) <= ev_start_min
                            and ev_end_min <= _parse_hhmm_minutes(slot.end_time)
                            for slot in day_slots
                        )
                        if not fits_any:
                            day_name = WEEKDAY_LABELS[s_dt.weekday()]
                            conflicts.append(
                                CalendarConflict(
                                    conflict_type="busy_hours_clash",
                                    severity="medium",
                                    summary=(
                                        f"'{ev.title}' on {day_name} falls outside "
                                        "your configured free slots"
                                    ),
                                    primary_id=ev.id,
                                    conflicting_id=f"weekday:{s_dt.weekday()}",
                                    overlap_start=ev.start_at,
                                    overlap_end=ev.end_at,
                                )
                            )
            finally:
                planner.close()

        return conflicts

    def queue_event_write(
        self,
        action_type: str,
        *,
        calendar_id: str = "primary",
        event_id: str = "",
        title: str = "",
        start_at: str = "",
        end_at: str = "",
        description: str = "",
        attendees: Optional[List[str]] = None,
        source_run: str = "calendar_sync",
        actor: str = "agent",
    ) -> Tuple[CalendarWriteProposal, PendingAction]:
        """Stage a calendar mutation behind F10 single-use SHA-256 approval (N1)."""
        self._check_kill_switch()
        if action_type not in CALENDAR_WRITE_ACTION_TYPES:
            raise ValueError(
                f"Invalid calendar write action_type: {action_type!r}. "
                f"Must be one of {sorted(CALENDAR_WRITE_ACTION_TYPES)}."
            )
        norm_start = parse_utc_datetime(start_at).isoformat() if start_at else ""
        norm_end = parse_utc_datetime(end_at).isoformat() if end_at else ""
        if action_type == "calendar_create" and (not title.strip() or not norm_start):
            raise ValueError("calendar_create requires title and start_at")
        if action_type in {
            "calendar_update",
            "calendar_accept",
            "calendar_decline",
        } and (not event_id.strip()):
            raise ValueError(f"{action_type} requires event_id")

        proposal = CalendarWriteProposal(
            id=f"calw_{uuid.uuid4().hex[:12]}",
            action_type=action_type,
            calendar_id=calendar_id or "primary",
            event_id=event_id.strip(),
            title=title.strip(),
            start_at=norm_start,
            end_at=norm_end,
            description=description,
            attendees=list(attendees or []),
            status="pending_approval",
            approval_id="",
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        target = f"{proposal.calendar_id}:{proposal.event_id or proposal.title}"
        payload = {
            "proposal_id": proposal.id,
            "calendar_id": proposal.calendar_id,
            "event_id": proposal.event_id,
            "title": proposal.title,
            "start_at": proposal.start_at,
            "end_at": proposal.end_at,
            "attendees": proposal.attendees,
        }
        store = ApprovalStore(
            self._approval_db_path,
            audit_logger=self._audit_logger,
            kill_switch=self._effective_kill_switch(),
        )
        try:
            action = store.queue_action(
                action_type,
                f"{action_type} on {target}",
                payload,
                f"{action_type}:{target}",
                TIER_HIGH,
                target=target,
                source_run=source_run,
                actor=actor,
            )
        finally:
            store.close()

        proposal.approval_id = action.id
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO calendar_write_proposals
                    (id, action_type, calendar_id, event_id, title, start_at,
                     end_at, description, attendees, status, approval_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proposal.id,
                    proposal.action_type,
                    proposal.calendar_id,
                    proposal.event_id,
                    proposal.title,
                    proposal.start_at,
                    proposal.end_at,
                    proposal.description,
                    json.dumps(proposal.attendees),
                    proposal.status,
                    proposal.approval_id,
                    proposal.created_at,
                ),
            )
            self._conn.commit()
        return proposal, action

    def get_write_proposal(self, proposal_id: str) -> Optional[CalendarWriteProposal]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, action_type, calendar_id, event_id, title, start_at, "
                "end_at, description, attendees, status, approval_id, created_at, "
                "executed_at FROM calendar_write_proposals WHERE id = ?",
                (proposal_id,),
            ).fetchone()
        if row is None:
            return None
        return CalendarWriteProposal(
            id=row[0],
            action_type=row[1],
            calendar_id=row[2],
            event_id=row[3],
            title=row[4],
            start_at=row[5],
            end_at=row[6],
            description=row[7],
            attendees=json.loads(row[8] or "[]"),
            status=row[9],
            approval_id=row[10],
            created_at=row[11],
            executed_at=row[12],
        )

    def execute_approved_write(
        self,
        action_id: str,
        *,
        payload_override: Optional[Dict[str, Any]] = None,
        actor: str = "user",
        executor_fn: Optional[Callable[[CalendarWriteProposal], Any]] = None,
    ) -> CalendarWriteProposal:
        """Consume single-use bound approval and apply calendar write (N1, N2, F12)."""
        self._check_kill_switch()
        active_taint = get_active_run_taint()
        if active_taint is not None and active_taint.tainted:
            self._emit_audit(
                AuditEventType.CAPABILITY_BLOCKED,
                action_type="calendar_write",
                target=action_id,
                outcome="blocked",
                reason="Refusing calendar write from a tainted run (N2).",
                error_code="TaintedRunBlocked",
                approval_id=action_id,
                actor=actor,
            )
            raise SecurityBlockError(
                "Refusing calendar write from a run tainted by untrusted content (N2)."
            )

        store = ApprovalStore(
            self._approval_db_path,
            audit_logger=self._audit_logger,
            kill_switch=self._effective_kill_switch(),
        )
        try:
            action = store.get_action(action_id)
            if action is None:
                raise ApprovalError(f"Approval {action_id} not found")
            prop_id = str(action.payload.get("proposal_id") or "")
            proposal = self.get_write_proposal(prop_id) if prop_id else None
            if proposal is None:
                raise ApprovalError(f"Calendar proposal '{prop_id}' not found")

            target = f"{proposal.calendar_id}:{proposal.event_id or proposal.title}"
            verify_payload = {
                "proposal_id": proposal.id,
                "calendar_id": proposal.calendar_id,
                "event_id": proposal.event_id,
                "title": proposal.title,
                "start_at": proposal.start_at,
                "end_at": proposal.end_at,
                "attendees": proposal.attendees,
            }
            if payload_override:
                verify_payload.update(payload_override)

            consumed, detail = store.consume_approved(
                action_id,
                action_type=proposal.action_type,
                payload=verify_payload,
                target=target,
                actor=actor,
            )
            if not consumed:
                raise ApprovalError(detail)
        finally:
            store.close()

        if executor_fn is not None:
            executor_fn(proposal)

        # Reflect approved write inside local calendar mirror cleanly
        if proposal.action_type in {"calendar_create", "calendar_update"} and (
            proposal.start_at
        ):
            self.upsert_event(
                event_id=proposal.event_id or proposal.id,
                calendar_id=proposal.calendar_id,
                title=proposal.title or "Updated event",
                start_at=proposal.start_at,
                end_at=proposal.end_at or None,
                source="user_approved",
                description=proposal.description,
                attendees=proposal.attendees,
            )
        elif proposal.action_type in {"calendar_accept", "calendar_decline"} and (
            proposal.event_id
        ):
            status_val = (
                "accepted" if proposal.action_type == "calendar_accept" else "declined"
            )
            with self._lock:
                self._conn.execute(
                    "UPDATE calendar_events SET response_status = ? WHERE id = ?",
                    (status_val, proposal.event_id),
                )
                self._conn.commit()

        done_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "UPDATE calendar_write_proposals SET status = ?, executed_at = ? "
                "WHERE id = ?",
                ("executed", done_at, proposal.id),
            )
            self._conn.commit()
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type=proposal.action_type,
            target=f"{proposal.calendar_id}:{proposal.event_id or proposal.title}",
            outcome="executed",
            reason="Executed user-approved calendar write",
            approval_id=action_id,
            actor=actor,
            params={"proposal_id": proposal.id},
        )
        updated = self.get_write_proposal(proposal.id)
        assert updated is not None
        return updated


__all__ = [
    "CALENDAR_WRITE_ACTION_TYPES",
    "CalendarConflict",
    "CalendarEventRecord",
    "CalendarManager",
    "CalendarWriteProposal",
    "parse_utc_datetime",
]
