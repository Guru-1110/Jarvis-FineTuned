"""Task scheduler — cron/interval/once execution with background polling."""

from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

from openjarvis.scheduler.store import SchedulerStore

logger = logging.getLogger(__name__)

# Event type strings (avoids editing core EventType enum)
SCHEDULER_TASK_START = "scheduler_task_start"
SCHEDULER_TASK_END = "scheduler_task_end"
SCHEDULER_REMINDER_DUE = "scheduler_reminder_due"
SCHEDULER_REMINDER_DEFERRED = "scheduler_reminder_deferred"

REMINDER_OFFSET_DELTAS: Dict[str, timedelta] = {
    "7d": timedelta(days=7),
    "1d": timedelta(days=1),
    "2h": timedelta(hours=2),
}


def parse_iso_datetime(value: str | datetime) -> datetime:
    """Parse an ISO-8601 timestamp or datetime into timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_hhmm(hhmm: str) -> tuple[int, int]:
    parts = str(hhmm).strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid HH:MM time string: {hhmm!r}")
    hour = int(parts[0])
    minute = int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Out-of-range HH:MM time string: {hhmm!r}")
    return hour, minute


@dataclass(slots=True)
class QuietHoursConfig:
    """Quiet-hours window where non-urgent reminders defer until window end."""

    enabled: bool = True
    start: str = "22:00"
    end: str = "07:00"
    timezone_name: str = "UTC"

    def _local_tz(self):
        return ZoneInfo(self.timezone_name) if self.timezone_name else timezone.utc

    def is_quiet_at(self, moment: datetime) -> bool:
        if not self.enabled:
            return False
        sh, sm = _parse_hhmm(self.start)
        eh, em = _parse_hhmm(self.end)
        start_min = sh * 60 + sm
        end_min = eh * 60 + em
        if start_min == end_min:
            return False
        local_dt = parse_iso_datetime(moment).astimezone(self._local_tz())
        cur_min = local_dt.hour * 60 + local_dt.minute
        if start_min < end_min:
            return start_min <= cur_min < end_min
        # Overnight window (e.g. 22:00 -> 07:00)
        return cur_min >= start_min or cur_min < end_min

    def next_window_end(self, moment: datetime) -> datetime:
        utc_dt = parse_iso_datetime(moment)
        if not self.is_quiet_at(utc_dt):
            return utc_dt
        eh, em = _parse_hhmm(self.end)
        local_dt = utc_dt.astimezone(self._local_tz())
        candidate = local_dt.replace(hour=eh, minute=em, second=0, microsecond=0)
        if candidate <= local_dt:
            candidate += timedelta(days=1)
        return candidate.astimezone(timezone.utc)


def advance_deadline(
    current_deadline: Optional[str],
    recurrence_spec: str,
    *,
    base_time: Optional[datetime] = None,
) -> Optional[str]:
    """Compute the next deadline ISO string for a recurring TaskItem."""
    spec = (recurrence_spec or "").strip()
    if not spec:
        return None
    anchor = (
        parse_iso_datetime(current_deadline)
        if current_deadline
        else (
            parse_iso_datetime(base_time) if base_time else datetime.now(timezone.utc)
        )
    )
    low = spec.lower()
    if low == "daily":
        return (anchor + timedelta(days=1)).isoformat()
    if low == "weekly":
        return (anchor + timedelta(days=7)).isoformat()
    if low.startswith("every ") and low.endswith(" days"):
        days_num = int(low[6:-5].strip())
        if days_num <= 0:
            raise ValueError(f"Recurrence interval must be positive: {spec!r}")
        return (anchor + timedelta(days=days_num)).isoformat()
    if low.startswith("interval:"):
        sec = float(low.split(":", 1)[1].strip())
        if sec <= 0:
            raise ValueError(f"Recurrence interval must be positive: {spec!r}")
        return (anchor + timedelta(seconds=sec)).isoformat()
    if low.startswith("cron:"):
        expr = spec.split(":", 1)[1].strip()
        return TaskScheduler._compute_next_cron(expr, anchor)
    raise ValueError(f"Unsupported recurrence_spec: {recurrence_spec!r}")


@dataclass(slots=True)
class TaskItem:
    """First-class F16 task supporting deadlines, recurrence, and provenance links."""

    id: str
    title: str
    description: str = ""
    deadline_at: Optional[str] = None
    recurrence_spec: str = ""
    source_type: str = "user"
    source_id: str = ""
    priority: int = 2
    estimated_minutes: int = 30
    status: str = "pending"
    urgent: bool = False
    rollover_count: int = 0
    parent_task_id: str = ""
    completed_at: Optional[str] = None
    created_at: str = ""
    updated_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "deadline_at": self.deadline_at,
            "recurrence_spec": self.recurrence_spec,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "priority": self.priority,
            "estimated_minutes": self.estimated_minutes,
            "status": self.status,
            "urgent": self.urgent,
            "rollover_count": self.rollover_count,
            "parent_task_id": self.parent_task_id,
            "completed_at": self.completed_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> TaskItem:
        return cls(
            id=d["id"],
            title=d["title"],
            description=d.get("description", ""),
            deadline_at=d.get("deadline_at"),
            recurrence_spec=d.get("recurrence_spec", ""),
            source_type=d.get("source_type", "user"),
            source_id=d.get("source_id", ""),
            priority=int(d.get("priority", 2)),
            estimated_minutes=int(d.get("estimated_minutes", 30)),
            status=d.get("status", "pending"),
            urgent=bool(d.get("urgent", False)),
            rollover_count=int(d.get("rollover_count", 0)),
            parent_task_id=d.get("parent_task_id", ""),
            completed_at=d.get("completed_at"),
            created_at=d.get("created_at", ""),
            updated_at=d.get("updated_at", ""),
            metadata=dict(d.get("metadata") or {}),
        )


@dataclass(slots=True)
class TaskReminder:
    """Scheduled pre-deadline notification record (`7d`, `1d`, `2h`)."""

    id: str
    task_id: str
    offset_label: str
    remind_at: str
    deliver_after: str
    status: str = "pending"
    urgent: bool = False
    message: str = ""
    sent_at: Optional[str] = None
    deferred_until: Optional[str] = None
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "offset_label": self.offset_label,
            "remind_at": self.remind_at,
            "deliver_after": self.deliver_after,
            "status": self.status,
            "urgent": self.urgent,
            "message": self.message,
            "sent_at": self.sent_at,
            "deferred_until": self.deferred_until,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> TaskReminder:
        return cls(
            id=d["id"],
            task_id=d["task_id"],
            offset_label=d["offset_label"],
            remind_at=d["remind_at"],
            deliver_after=d["deliver_after"],
            status=d.get("status", "pending"),
            urgent=bool(d.get("urgent", False)),
            message=d.get("message", ""),
            sent_at=d.get("sent_at"),
            deferred_until=d.get("deferred_until"),
            created_at=d.get("created_at", ""),
        )


@dataclass(slots=True)
class ScheduledTask:
    """A task scheduled for future or recurring execution."""

    id: str
    prompt: str
    schedule_type: str  # "cron" | "interval" | "once"
    schedule_value: str  # cron expression, interval seconds, ISO datetime
    context_mode: str = "isolated"
    status: str = "active"
    next_run: Optional[str] = None
    last_run: Optional[str] = None
    agent: str = "simple"
    tools: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a plain dict for store persistence."""
        return {
            "id": self.id,
            "prompt": self.prompt,
            "schedule_type": self.schedule_type,
            "schedule_value": self.schedule_value,
            "context_mode": self.context_mode,
            "status": self.status,
            "next_run": self.next_run,
            "last_run": self.last_run,
            "agent": self.agent,
            "tools": self.tools,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> ScheduledTask:
        """Deserialize from a plain dict."""
        return cls(
            id=d["id"],
            prompt=d["prompt"],
            schedule_type=d["schedule_type"],
            schedule_value=d["schedule_value"],
            context_mode=d.get("context_mode", "isolated"),
            status=d.get("status", "active"),
            next_run=d.get("next_run"),
            last_run=d.get("last_run"),
            agent=d.get("agent", "simple"),
            tools=d.get("tools", ""),
            metadata=d.get("metadata", {}),
        )


def _now_iso() -> str:
    """Return current UTC time as ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()


class TaskScheduler:
    """Scheduler that polls for due tasks and executes them.

    Parameters
    ----------
    store:
        The persistence backend.
    system:
        Optional ``JarvisSystem`` instance for executing prompts.
    poll_interval:
        Seconds between poll cycles (default 60).
    bus:
        Optional event bus for publishing scheduler events.
    """

    def __init__(
        self,
        store: SchedulerStore,
        system: Any = None,
        *,
        poll_interval: int = 60,
        bus: Any = None,
        kill_switch: Any = None,
        quiet_hours: Optional[QuietHoursConfig] = None,
        audit_logger: Any = None,
    ) -> None:
        self._store = store
        self._system = system
        self._poll_interval = poll_interval
        self._bus = bus
        self._kill_switch = kill_switch
        self._quiet_hours = quiet_hours or QuietHoursConfig()
        self._audit_logger = audit_logger
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()

    def _emit_audit(
        self,
        event_type: Any,
        *,
        action_type: str,
        target: str = "",
        outcome: str = "",
        reason: str = "",
        error_code: str = "",
        params: Optional[Dict[str, Any]] = None,
    ) -> None:
        from openjarvis.security.boundary import _resolve_audit_logger
        from openjarvis.security.types import AuditEvent, redact

        audit = _resolve_audit_logger(self._audit_logger)
        ev = AuditEvent(
            event_type=event_type,
            tool_name="task_scheduler",
            action_type=action_type,
            target=str(redact(target)),
            risk_tier="low",
            outcome=outcome,
            reason=str(redact(reason)),
            error_code=str(redact(error_code)),
            params_summary=redact(params or {}),
            actor="scheduler",
        )
        persisted = False
        if audit is not None:
            try:
                audit.log_audit(ev)
                persisted = True
            except Exception as exc:
                logger.debug("Scheduler audit write failed: %s", exc)
        if self._bus is not None and hasattr(self._bus, "publish_audit_event"):
            try:
                self._bus.publish_audit_event(
                    {**ev.to_dict(), "_audit_persisted": persisted}
                )
            except Exception:
                pass

    def _effective_kill_switch(self) -> Any:
        if self._kill_switch is not None:
            return self._kill_switch
        from openjarvis.security.kill_switch import get_kill_switch

        return get_kill_switch()

    # -- Public API ----------------------------------------------------------

    def start(self) -> None:
        """Start the background polling daemon thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="jarvis-scheduler"
        )
        self._thread.start()
        logger.info("Scheduler started (poll_interval=%ds)", self._poll_interval)

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=self._poll_interval + 5)
            self._thread = None
        logger.info("Scheduler stopped")

    def create_task(
        self,
        prompt: str,
        schedule_type: str,
        schedule_value: str,
        **kwargs: Any,
    ) -> ScheduledTask:
        """Create and persist a new scheduled task."""
        task = ScheduledTask(
            id=uuid.uuid4().hex[:16],
            prompt=prompt,
            schedule_type=schedule_type,
            schedule_value=schedule_value,
            agent=kwargs.get("agent", "simple"),
            tools=kwargs.get("tools", ""),
            context_mode=kwargs.get("context_mode", "isolated"),
            metadata=kwargs.get("metadata", {}),
        )
        task.next_run = self._compute_next_run(task)
        with self._lock:
            self._store.save_task(task.to_dict())
        return task

    def list_tasks(self, *, status: Optional[str] = None) -> List[ScheduledTask]:
        """Return tasks, optionally filtered by *status*."""
        with self._lock:
            rows = self._store.list_tasks(status=status)
        return [ScheduledTask.from_dict(r) for r in rows]

    def pause_task(self, task_id: str) -> None:
        """Pause an active task."""
        with self._lock:
            d = self._store.get_task(task_id)
            if d is None:
                raise KeyError(f"Task not found: {task_id}")
            d["status"] = "paused"
            self._store.update_task(d)

    def resume_task(self, task_id: str) -> None:
        """Resume a paused task."""
        with self._lock:
            d = self._store.get_task(task_id)
            if d is None:
                raise KeyError(f"Task not found: {task_id}")
            d["status"] = "active"
            # Recompute next_run from now
            task = ScheduledTask.from_dict(d)
            task.next_run = self._compute_next_run(task)
            self._store.update_task(task.to_dict())

    def cancel_task(self, task_id: str) -> None:
        """Cancel a task (sets status to cancelled)."""
        with self._lock:
            d = self._store.get_task(task_id)
            if d is None:
                raise KeyError(f"Task not found: {task_id}")
            d["status"] = "cancelled"
            d["next_run"] = None
            self._store.update_task(d)

    # -- F16 Deadline tasks & quiet-hours reminders -------------------------

    def _schedule_reminders_for_task(
        self,
        task: TaskItem,
        *,
        offsets: tuple[str, ...] = ("7d", "1d", "2h"),
        created_dt: datetime,
    ) -> List[TaskReminder]:
        if not task.deadline_at:
            return []
        deadline_dt = parse_iso_datetime(task.deadline_at)
        created: List[TaskReminder] = []
        valid_pairs: List[tuple[str, datetime]] = []
        for label in offsets:
            delta = REMINDER_OFFSET_DELTAS.get(label)
            if delta is None:
                raise ValueError(f"Unsupported reminder offset: {label!r}")
            remind_dt = deadline_dt - delta
            if remind_dt >= created_dt:
                valid_pairs.append((label, remind_dt))
        # Short deadline (< shortest offset, e.g. due in 1h): still attach 2h now.
        if not valid_pairs and deadline_dt > created_dt and "2h" in offsets:
            valid_pairs.append(("2h", created_dt))

        now_str = created_dt.isoformat()
        for label, remind_dt in valid_pairs:
            rem = TaskReminder(
                id=f"rem_{uuid.uuid4().hex[:12]}",
                task_id=task.id,
                offset_label=label,
                remind_at=remind_dt.isoformat(),
                deliver_after=remind_dt.isoformat(),
                status="pending",
                urgent=task.urgent,
                message=f"[{label}] {task.title} (due {task.deadline_at})",
                created_at=now_str,
            )
            self._store.save_reminder(rem.to_dict())
            created.append(rem)
        return created

    def create_deadline_task(
        self,
        title: str,
        *,
        description: str = "",
        deadline_at: Optional[str] = None,
        recurrence_spec: str = "",
        source_type: str = "user",
        source_id: str = "",
        priority: int = 2,
        estimated_minutes: int = 30,
        urgent: bool = False,
        reminder_offsets: tuple[str, ...] = ("7d", "1d", "2h"),
        metadata: Optional[Dict[str, Any]] = None,
        now: Optional[datetime] = None,
        parent_task_id: str = "",
        rollover_count: int = 0,
    ) -> TaskItem:
        """Create a deadline/recurring task with automatic 7d/1d/2h reminders."""
        clean_title = (title or "").strip()
        if not clean_title:
            raise ValueError("Task title cannot be empty")
        now_dt = (
            parse_iso_datetime(now) if now is not None else datetime.now(timezone.utc)
        )
        norm_deadline = (
            parse_iso_datetime(deadline_at).isoformat() if deadline_at else None
        )
        if recurrence_spec:
            advance_deadline(norm_deadline, recurrence_spec, base_time=now_dt)
        now_iso = now_dt.isoformat()
        task = TaskItem(
            id=f"task_{uuid.uuid4().hex[:12]}",
            title=clean_title,
            description=str(description or ""),
            deadline_at=norm_deadline,
            recurrence_spec=str(recurrence_spec or "").strip(),
            source_type=str(source_type or "user").strip() or "user",
            source_id=str(source_id or "").strip(),
            priority=int(priority),
            estimated_minutes=max(5, int(estimated_minutes)),
            status="pending",
            urgent=bool(urgent),
            rollover_count=int(rollover_count),
            parent_task_id=str(parent_task_id or ""),
            completed_at=None,
            created_at=now_iso,
            updated_at=now_iso,
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._store.save_todo_task(task.to_dict())
            if norm_deadline:
                self._schedule_reminders_for_task(
                    task, offsets=reminder_offsets, created_dt=now_dt
                )
        return task

    def list_deadline_tasks(
        self,
        *,
        status: Optional[str] = None,
        source_type: Optional[str] = None,
        include_done: bool = True,
    ) -> List[TaskItem]:
        with self._lock:
            rows = self._store.list_todo_tasks(
                status=status, source_type=source_type, include_done=include_done
            )
        return [TaskItem.from_dict(r) for r in rows]

    def get_deadline_task(self, task_id: str) -> Optional[TaskItem]:
        with self._lock:
            row = self._store.get_todo_task(task_id)
        return TaskItem.from_dict(row) if row is not None else None

    def complete_deadline_task(
        self,
        task_id: str,
        *,
        now: Optional[datetime] = None,
    ) -> tuple[TaskItem, Optional[TaskItem]]:
        """Mark a task done and spawn the next instance if recurring."""
        now_dt = (
            parse_iso_datetime(now) if now is not None else datetime.now(timezone.utc)
        )
        now_iso = now_dt.isoformat()
        next_task: Optional[TaskItem] = None
        with self._lock:
            raw = self._store.get_todo_task(task_id)
            if raw is None:
                raise KeyError(f"Task not found: {task_id}")
            task = TaskItem.from_dict(raw)
            task.status = "done"
            task.completed_at = now_iso
            task.updated_at = now_iso
            self._store.save_todo_task(task.to_dict())
            self._store.cancel_reminders_for_task(task.id)
            if task.recurrence_spec:
                next_deadline = advance_deadline(
                    task.deadline_at, task.recurrence_spec, base_time=now_dt
                )
                next_task = self.create_deadline_task(
                    task.title,
                    description=task.description,
                    deadline_at=next_deadline,
                    recurrence_spec=task.recurrence_spec,
                    source_type=task.source_type,
                    source_id=task.source_id or task.id,
                    priority=task.priority,
                    estimated_minutes=task.estimated_minutes,
                    urgent=task.urgent,
                    metadata=task.metadata,
                    now=now_dt,
                    parent_task_id=task.id,
                )
        return task, next_task

    def rollover_deadline_task(
        self,
        task_id: str,
        *,
        new_deadline_at: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> TaskItem:
        """Roll an unfinished task forward without duplicating it."""
        now_dt = (
            parse_iso_datetime(now) if now is not None else datetime.now(timezone.utc)
        )
        with self._lock:
            raw = self._store.get_todo_task(task_id)
            if raw is None:
                raise KeyError(f"Task not found: {task_id}")
            task = TaskItem.from_dict(raw)
            if new_deadline_at is not None:
                target_deadline = parse_iso_datetime(new_deadline_at).isoformat()
            elif task.deadline_at:
                cur_dl = parse_iso_datetime(task.deadline_at)
                target_deadline = (max(cur_dl, now_dt) + timedelta(days=1)).isoformat()
            else:
                target_deadline = (now_dt + timedelta(days=1)).isoformat()
            task.deadline_at = target_deadline
            task.status = "pending"
            task.rollover_count += 1
            task.updated_at = now_dt.isoformat()
            meta = dict(task.metadata)
            meta["last_rolled_over_at"] = now_dt.isoformat()
            task.metadata = meta
            self._store.save_todo_task(task.to_dict())
            self._store.cancel_reminders_for_task(task.id)
            self._schedule_reminders_for_task(task, created_dt=now_dt)
        return task

    def list_reminders(
        self, *, task_id: Optional[str] = None, status: Optional[str] = None
    ) -> List[TaskReminder]:
        with self._lock:
            rows = self._store.list_reminders(task_id=task_id, status=status)
        return [TaskReminder.from_dict(r) for r in rows]

    def evaluate_reminders(
        self, *, now: Optional[datetime] = None
    ) -> List[Dict[str, Any]]:
        """Evaluate due reminders, honoring quiet hours unless urgent=True."""
        from openjarvis.security.types import AuditEventType

        ks = self._effective_kill_switch()
        if ks.is_engaged():
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="reminder_dispatch",
                outcome="blocked",
                reason="Kill switch engaged: reminders paused",
                error_code="KillSwitchEngaged",
            )
            return []

        now_dt = (
            parse_iso_datetime(now) if now is not None else datetime.now(timezone.utc)
        )
        now_iso = now_dt.isoformat()
        with self._lock:
            due = self._store.get_due_reminders(now_iso)
        events_out: List[Dict[str, Any]] = []
        for row in due:
            if ks.is_engaged():
                break
            rem = TaskReminder.from_dict(row)
            in_quiet = self._quiet_hours.is_quiet_at(now_dt)
            if in_quiet and not rem.urgent:
                wake_iso = self._quiet_hours.next_window_end(now_dt).isoformat()
                with self._lock:
                    self._store.update_reminder_status(
                        rem.id,
                        "deferred",
                        deliver_after=wake_iso,
                        deferred_until=wake_iso,
                    )
                ev_payload = {
                    "reminder_id": rem.id,
                    "task_id": rem.task_id,
                    "offset_label": rem.offset_label,
                    "status": "deferred",
                    "deferred_until": wake_iso,
                    "urgent": rem.urgent,
                }
                if self._bus is not None:
                    self._bus.publish(SCHEDULER_REMINDER_DEFERRED, ev_payload)
                self._emit_audit(
                    AuditEventType.TOOL_CALL_DENIED,
                    action_type="reminder_deferred",
                    target=rem.task_id,
                    outcome="deferred",
                    reason=f"Quiet hours active until {wake_iso}",
                    params=ev_payload,
                )
                events_out.append(ev_payload)
                continue

            with self._lock:
                self._store.update_reminder_status(
                    rem.id, "sent", sent_at=now_iso, deferred_until=None
                )
            ev_payload = {
                "reminder_id": rem.id,
                "task_id": rem.task_id,
                "offset_label": rem.offset_label,
                "status": "sent",
                "sent_at": now_iso,
                "urgent": rem.urgent,
                "message": rem.message,
            }
            if self._bus is not None:
                self._bus.publish(SCHEDULER_REMINDER_DUE, ev_payload)
            self._emit_audit(
                AuditEventType.TOOL_CALL_SUCCEEDED,
                action_type="reminder_sent",
                target=rem.task_id,
                outcome="sent",
                reason=rem.message,
                params=ev_payload,
            )
            events_out.append(ev_payload)
        return events_out

    # -- Background loop -----------------------------------------------------

    def tick(self, *, now: Optional[datetime] = None) -> int:
        """Run one poll cycle, returning executed tasks + sent reminders."""
        ks = self._effective_kill_switch()
        if ks.is_engaged():
            from openjarvis.security.types import AuditEventType

            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="scheduler_tick",
                outcome="blocked",
                reason="Kill switch engaged: scheduler halted",
                error_code="KillSwitchEngaged",
            )
            return 0
        now_str = parse_iso_datetime(now).isoformat() if now is not None else _now_iso()
        with self._lock:
            due = self._store.get_due_tasks(now_str)
        executed = 0
        for task_dict in due:
            if ks.is_engaged():
                break
            task = ScheduledTask.from_dict(task_dict)
            self._execute_task(task)
            executed += 1
        reminder_events = self.evaluate_reminders(now=now)
        executed += sum(1 for ev in reminder_events if ev.get("status") == "sent")
        return executed

    def _poll_loop(self) -> None:
        """Poll for due tasks and execute them until stopped."""
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception:
                logger.exception("Scheduler poll error")
            self._stop_event.wait(timeout=self._poll_interval)

    def _execute_task(self, task: ScheduledTask) -> None:
        """Execute a single due task and log the result."""
        if self._effective_kill_switch().is_engaged():
            return
        started_at = _now_iso()

        # Publish start event
        if self._bus is not None:
            self._bus.publish(
                SCHEDULER_TASK_START,
                {"task_id": task.id, "prompt": task.prompt},
            )

        success = False
        result_text = ""
        error_text = ""

        try:
            if self._system is not None:
                raw_tools = (
                    task.tools
                    if isinstance(task.tools, list)
                    else task.tools.split(",")
                )
                tools_list = (
                    [t.strip() for t in raw_tools if t.strip()] if task.tools else []
                )
                ask_kwargs: Dict[str, Any] = {
                    "agent": task.agent,
                    "tools": tools_list if tools_list else None,
                }
                meta = task.metadata or {}
                if meta.get("operator_id"):
                    ask_kwargs["system_prompt"] = meta.get("system_prompt", "")
                    ask_kwargs["operator_id"] = meta["operator_id"]
                result_text = self._system.ask(
                    task.prompt,
                    **ask_kwargs,
                )
            else:
                result_text = f"[dry-run] Would execute: {task.prompt}"
            success = True
        except Exception as exc:
            error_text = str(exc)
            logger.error("Task %s failed: %s", task.id, exc)

        finished_at = _now_iso()

        # Log the run
        with self._lock:
            self._store.log_run(
                task_id=task.id,
                started_at=started_at,
                finished_at=finished_at,
                success=success,
                result=result_text,
                error=error_text,
            )

            # Update task state
            d = self._store.get_task(task.id)
            if d is not None:
                d["last_run"] = finished_at
                next_run = self._compute_next_run(ScheduledTask.from_dict(d))
                d["next_run"] = next_run
                if next_run is None:
                    d["status"] = "completed"
                self._store.update_task(d)

        # Publish end event
        if self._bus is not None:
            self._bus.publish(
                SCHEDULER_TASK_END,
                {
                    "task_id": task.id,
                    "success": success,
                    "result": result_text,
                    "error": error_text,
                },
            )

    def _compute_next_run(self, task: ScheduledTask) -> Optional[str]:
        """Compute the next run time for a task.

        Returns an ISO 8601 string, or ``None`` if the task should not run again.
        """
        now = datetime.now(timezone.utc)

        if task.schedule_type == "once":
            # If already run, no more runs
            if task.last_run is not None:
                return None
            # Otherwise the schedule_value is the target ISO datetime
            return task.schedule_value

        if task.schedule_type == "interval":
            seconds = float(task.schedule_value)
            next_time = now + timedelta(seconds=seconds)
            return next_time.isoformat()

        if task.schedule_type == "cron":
            timezone_name = str((task.metadata or {}).get("timezone") or "") or None
            return self._compute_next_cron(task.schedule_value, now, timezone_name)

        return None

    @staticmethod
    def _compute_next_cron(
        cron_expr: str,
        now: datetime,
        timezone_name: str | None = None,
    ) -> Optional[str]:
        """Compute the next run time from a cron expression.

        Evaluate in the configured IANA timezone and persist the result in UTC.
        Missing cron support is fatal instead of silently changing semantics.
        """
        try:
            from croniter import croniter  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError(
                "croniter is required for cron schedules; reinstall OpenJarvis"
            ) from exc

        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        local_now = now.astimezone(ZoneInfo(timezone_name)) if timezone_name else now
        next_local = croniter(cron_expr, local_now).get_next(datetime)
        if next_local.tzinfo is None:
            next_local = next_local.replace(tzinfo=local_now.tzinfo)
        return next_local.astimezone(timezone.utc).isoformat()


__all__ = [
    "SCHEDULER_TASK_END",
    "SCHEDULER_TASK_START",
    "ScheduledTask",
    "TaskScheduler",
]
