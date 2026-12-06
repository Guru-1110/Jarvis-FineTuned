"""F17: Free-Slot Map, Today Planner, Grounded Briefing & Evening Check-in."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from openjarvis.core.paths import get_config_dir

_WEEKDAY_ALIASES = {
    "0": 0,
    "mon": 0,
    "monday": 0,
    "1": 1,
    "tue": 1,
    "tuesday": 1,
    "2": 2,
    "wed": 2,
    "wednesday": 2,
    "3": 3,
    "thu": 3,
    "thursday": 3,
    "4": 4,
    "fri": 4,
    "friday": 4,
    "5": 5,
    "sat": 5,
    "saturday": 5,
    "6": 6,
    "sun": 6,
    "sunday": 6,
}

WEEKDAY_LABELS = (
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
)


def normalize_weekday(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError("Weekday cannot be bool")
    if isinstance(value, int):
        if 0 <= value <= 6:
            return value
        raise ValueError(f"Weekday out of range 0..6: {value}")
    key = str(value).strip().lower()
    if key in _WEEKDAY_ALIASES:
        return _WEEKDAY_ALIASES[key]
    raise ValueError(f"Invalid weekday: {value!r}")


def _parse_hhmm_minutes(hhmm: str) -> int:
    parts = str(hhmm).strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid HH:MM time: {hhmm!r}")
    hour = int(parts[0])
    minute = int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Time out of range: {hhmm!r}")
    return hour * 60 + minute


def _parse_target_date(value: date | str | None) -> date:
    if value is None:
        return datetime.now(timezone.utc).date()
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    raw = str(value).strip()
    if "T" in raw:
        raw = raw.split("T", 1)[0]
    return date.fromisoformat(raw)


@dataclass(slots=True)
class FreeSlot:
    """Recurring weekly open time window for planning (e.g. class gap, evening)."""

    id: str
    weekday: int
    start_time: str
    end_time: str
    slot_type: str = "class_gap"
    label: str = ""
    capacity_minutes: int = 0
    active: bool = True
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "weekday": self.weekday,
            "weekday_name": WEEKDAY_LABELS[self.weekday],
            "start_time": self.start_time,
            "end_time": self.end_time,
            "slot_type": self.slot_type,
            "label": self.label,
            "capacity_minutes": self.capacity_minutes,
            "active": self.active,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class PlannedBlock:
    """Concrete work item fitted into a FreeSlot without exceeding capacity."""

    slot_id: str
    slot_label: str
    start_time: str
    end_time: str
    block_kind: str
    title: str
    estimated_minutes: int
    source_type: str
    source_id: str
    priority: int = 2

    def to_dict(self) -> Dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "slot_label": self.slot_label,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "block_kind": self.block_kind,
            "title": self.title,
            "estimated_minutes": self.estimated_minutes,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "priority": self.priority,
        }


@dataclass(slots=True)
class DailyPlan:
    """Morning schedule assigning verified work into a day's FreeSlots."""

    plan_date: str
    weekday: int
    slots_available: List[FreeSlot]
    blocks: List[PlannedBlock]
    unscheduled: List[Dict[str, Any]]
    total_planned_minutes: int
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_date": self.plan_date,
            "weekday": self.weekday,
            "weekday_name": WEEKDAY_LABELS[self.weekday],
            "slots_available": [s.to_dict() for s in self.slots_available],
            "blocks": [b.to_dict() for b in self.blocks],
            "unscheduled": list(self.unscheduled),
            "total_planned_minutes": self.total_planned_minutes,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class BriefingItem:
    """Single briefing bullet with mandatory record provenance (zero fabrication)."""

    section: str
    title: str
    source_type: str
    source_id: str
    due_at: Optional[str] = None
    details: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "section": self.section,
            "title": self.title,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "due_at": self.due_at,
            "details": self.details,
        }


@dataclass(slots=True)
class DailyBriefing:
    """Grounded daily briefing built only from verified tasks, tests, and approvals."""

    briefing_date: str
    today_tasks: List[BriefingItem] = field(default_factory=list)
    deadlines_7d: List[BriefingItem] = field(default_factory=list)
    upcoming_tests: List[BriefingItem] = field(default_factory=list)
    followups: List[BriefingItem] = field(default_factory=list)
    pending_approvals: List[BriefingItem] = field(default_factory=list)
    generated_at: str = ""
    summary_text: str = ""

    def all_items(self) -> List[BriefingItem]:
        return (
            self.today_tasks
            + self.deadlines_7d
            + self.upcoming_tests
            + self.followups
            + self.pending_approvals
        )

    def verify_grounded(self) -> bool:
        """Return True iff every item links to a concrete source_type & source_id."""
        return all(
            bool(item.source_type and item.source_id) for item in self.all_items()
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "briefing_date": self.briefing_date,
            "today_tasks": [i.to_dict() for i in self.today_tasks],
            "deadlines_7d": [i.to_dict() for i in self.deadlines_7d],
            "upcoming_tests": [i.to_dict() for i in self.upcoming_tests],
            "followups": [i.to_dict() for i in self.followups],
            "pending_approvals": [i.to_dict() for i in self.pending_approvals],
            "generated_at": self.generated_at,
            "summary_text": self.summary_text,
            "grounded": self.verify_grounded(),
        }


@dataclass(slots=True)
class EveningCheckinResult:
    """Outcome of the 2-minute evening check-in and rollover."""

    checkin_date: str
    done_ids: List[str]
    rolled_over_ids: List[str]
    spawned_recurring_ids: List[str]
    notes: str
    recorded_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "checkin_date": self.checkin_date,
            "done_ids": list(self.done_ids),
            "rolled_over_ids": list(self.rolled_over_ids),
            "spawned_recurring_ids": list(self.spawned_recurring_ids),
            "notes": self.notes,
            "recorded_at": self.recorded_at,
        }


class PlannerStore:
    """SQLite persistence & planner for FreeSlots, Today Plan, Briefing & Check-in."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = (
            Path(db_path).expanduser()
            if db_path is not None and str(db_path).strip()
            else get_config_dir() / "planner.db"
        )
        self._db_path = resolved
        self._lock = threading.RLock()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(resolved), check_same_thread=False, timeout=30.0
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._create_tables()
        self._conn.commit()

    def _create_tables(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS free_slots (
                id               TEXT PRIMARY KEY,
                weekday          INTEGER NOT NULL,
                start_time       TEXT NOT NULL,
                end_time         TEXT NOT NULL,
                slot_type        TEXT NOT NULL DEFAULT 'class_gap',
                label            TEXT NOT NULL DEFAULT '',
                capacity_minutes INTEGER NOT NULL,
                active           INTEGER NOT NULL DEFAULT 1,
                created_at       TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_free_slots_day
                ON free_slots(weekday, start_time);

            CREATE TABLE IF NOT EXISTS daily_plans (
                plan_date  TEXT PRIMARY KEY,
                payload    TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS evening_checkins (
                id            TEXT PRIMARY KEY,
                checkin_date  TEXT NOT NULL,
                done_ids      TEXT NOT NULL,
                rolled_over_ids TEXT NOT NULL,
                spawned_ids   TEXT NOT NULL,
                notes         TEXT NOT NULL DEFAULT '',
                recorded_at   TEXT NOT NULL
            );
            """
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- FreeSlot CRUD -------------------------------------------------------

    def add_free_slot(
        self,
        weekday: int | str,
        start_time: str,
        end_time: str,
        *,
        slot_type: str = "class_gap",
        label: str = "",
        active: bool = True,
    ) -> FreeSlot:
        day = normalize_weekday(weekday)
        start_m = _parse_hhmm_minutes(start_time)
        end_m = _parse_hhmm_minutes(end_time)
        if end_m <= start_m:
            raise ValueError(
                f"Slot end_time ({end_time}) must be after start_time ({start_time})"
            )
        norm_start = f"{start_m // 60:02d}:{start_m % 60:02d}"
        norm_end = f"{end_m // 60:02d}:{end_m % 60:02d}"
        slot = FreeSlot(
            id=f"slot_{uuid.uuid4().hex[:10]}",
            weekday=day,
            start_time=norm_start,
            end_time=norm_end,
            slot_type=str(slot_type or "class_gap").strip() or "class_gap",
            label=str(label or f"{WEEKDAY_LABELS[day]} {norm_start}-{norm_end}"),
            capacity_minutes=end_m - start_m,
            active=bool(active),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO free_slots (
                    id, weekday, start_time, end_time, slot_type,
                    label, capacity_minutes, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    slot.id,
                    slot.weekday,
                    slot.start_time,
                    slot.end_time,
                    slot.slot_type,
                    slot.label,
                    slot.capacity_minutes,
                    int(slot.active),
                    slot.created_at,
                ),
            )
            self._conn.commit()
        return slot

    def list_free_slots(
        self,
        *,
        weekday: Optional[int | str] = None,
        active_only: bool = True,
    ) -> List[FreeSlot]:
        clauses: List[str] = []
        params: List[Any] = []
        if weekday is not None:
            clauses.append("weekday = ?")
            params.append(normalize_weekday(weekday))
        if active_only:
            clauses.append("active = 1")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM free_slots {where} "
                "ORDER BY weekday, start_time, end_time",
                params,
            ).fetchall()
        return [
            FreeSlot(
                id=str(r["id"]),
                weekday=int(r["weekday"]),
                start_time=str(r["start_time"]),
                end_time=str(r["end_time"]),
                slot_type=str(r["slot_type"]),
                label=str(r["label"]),
                capacity_minutes=int(r["capacity_minutes"]),
                active=bool(r["active"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def delete_free_slot(self, slot_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM free_slots WHERE id = ?", (slot_id,))
            self._conn.commit()
            return bool(cur.rowcount)

    # -- Candidate gathering & Today Planner --------------------------------

    @staticmethod
    def _task_due_date(deadline_at: Optional[str]) -> Optional[date]:
        if not deadline_at:
            return None
        try:
            return _parse_target_date(deadline_at)
        except ValueError:
            return None

    def _gather_candidates(
        self,
        target: date,
        *,
        scheduler_store: Any = None,
        dsa_engine: Any = None,
        pending_memory_store: Any = None,
    ) -> List[Dict[str, Any]]:
        candidates: List[Dict[str, Any]] = []

        if dsa_engine is not None and hasattr(dsa_engine, "get_due_revisions"):
            for rev in dsa_engine.get_due_revisions(as_of_date=target):
                p_name = getattr(rev, "problem_name", None) or getattr(
                    rev, "problem_id", "DSA revision"
                )
                day_num = getattr(rev, "interval_day", 1)
                candidates.append(
                    {
                        "block_kind": "revision",
                        "title": f"DSA Day-{day_num} re-solve: {p_name}",
                        "estimated_minutes": int(getattr(rev, "estimated_minutes", 25)),
                        "source_type": "dsa_revision",
                        "source_id": str(rev.id),
                        "priority": 3,
                        "due_date": getattr(rev, "due_date", target.isoformat()),
                    }
                )
            if hasattr(dsa_engine, "weak_patterns"):
                weak = dsa_engine.weak_patterns(limit=1)
                if weak:
                    pat = str(weak[0]["pattern"])
                    anchor_id = str(weak[0].get("sample_problem_id") or pat)
                    candidates.append(
                        {
                            "block_kind": "dsa",
                            "title": f"DSA weak-pattern drill: {pat}",
                            "estimated_minutes": 30,
                            "source_type": "dsa_weak_pattern",
                            "source_id": anchor_id,
                            "priority": 2,
                            "due_date": target.isoformat(),
                        }
                    )

        if scheduler_store is not None and hasattr(scheduler_store, "list_todo_tasks"):
            for t in scheduler_store.list_todo_tasks(include_done=False):
                dl = self._task_due_date(t.get("deadline_at"))
                if dl is not None and dl > target + timedelta(days=7):
                    continue
                meta = dict(t.get("metadata") or {})
                cat = (
                    str(meta.get("category") or t.get("source_type") or "task")
                    .strip()
                    .lower()
                )
                kind = {
                    "application": "application",
                    "resume": "application",
                    "opportunity": "application",
                    "skill": "skill",
                    "dsa": "dsa",
                    "revision": "revision",
                }.get(cat, "task")
                is_due_today_or_past = dl is not None and dl <= target
                prio = int(t.get("priority", 2)) + (1 if is_due_today_or_past else 0)
                candidates.append(
                    {
                        "block_kind": kind,
                        "title": str(t["title"]),
                        "estimated_minutes": max(
                            5, int(t.get("estimated_minutes", 30))
                        ),
                        "source_type": str(t.get("source_type") or "task"),
                        "source_id": str(t["id"]),
                        "priority": prio,
                        "due_date": t.get("deadline_at") or "9999-12-31",
                    }
                )

        if pending_memory_store is not None and hasattr(
            pending_memory_store, "list_pending"
        ):
            pending_items = pending_memory_store.list_pending(limit=20)
            if pending_items:
                candidates.append(
                    {
                        "block_kind": "memory_review",
                        "title": f"Review {len(pending_items)} pending memory item(s)",
                        "estimated_minutes": 10,
                        "source_type": "pending_memory",
                        "source_id": str(pending_items[0].id),
                        "priority": 2,
                        "due_date": target.isoformat(),
                    }
                )

        # Prioritize overdue/due urgent items first, then shorter items to pack cleanly.
        candidates.sort(
            key=lambda c: (
                -int(c["priority"]),
                str(c["due_date"]),
                int(c["estimated_minutes"]),
            )
        )
        return candidates

    def build_daily_plan(
        self,
        target_date: date | str | None = None,
        *,
        scheduler_store: Any = None,
        dsa_engine: Any = None,
        pending_memory_store: Any = None,
    ) -> DailyPlan:
        target = _parse_target_date(target_date)
        slots = self.list_free_slots(weekday=target.weekday(), active_only=True)
        candidates = self._gather_candidates(
            target,
            scheduler_store=scheduler_store,
            dsa_engine=dsa_engine,
            pending_memory_store=pending_memory_store,
        )

        remaining_candidates = list(candidates)
        blocks: List[PlannedBlock] = []
        total_minutes = 0

        for slot in slots:
            rem_cap = slot.capacity_minutes
            placed_in_slot = True
            while rem_cap > 0 and placed_in_slot:
                placed_in_slot = False
                for idx, cand in enumerate(remaining_candidates):
                    est = int(cand["estimated_minutes"])
                    if est <= rem_cap:
                        blocks.append(
                            PlannedBlock(
                                slot_id=slot.id,
                                slot_label=slot.label,
                                start_time=slot.start_time,
                                end_time=slot.end_time,
                                block_kind=str(cand["block_kind"]),
                                title=str(cand["title"]),
                                estimated_minutes=est,
                                source_type=str(cand["source_type"]),
                                source_id=str(cand["source_id"]),
                                priority=int(cand["priority"]),
                            )
                        )
                        rem_cap -= est
                        total_minutes += est
                        remaining_candidates.pop(idx)
                        placed_in_slot = True
                        break

        now_iso = datetime.now(timezone.utc).isoformat()
        plan = DailyPlan(
            plan_date=target.isoformat(),
            weekday=target.weekday(),
            slots_available=slots,
            blocks=blocks,
            unscheduled=remaining_candidates,
            total_planned_minutes=total_minutes,
            created_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO daily_plans (plan_date, payload, created_at) "
                "VALUES (?, ?, ?)",
                (plan.plan_date, json.dumps(plan.to_dict()), now_iso),
            )
            self._conn.commit()
        return plan

    def get_saved_plan(
        self, plan_date: date | str | None = None
    ) -> Optional[Dict[str, Any]]:
        target = _parse_target_date(plan_date).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM daily_plans WHERE plan_date = ?", (target,)
            ).fetchone()
        return json.loads(str(row["payload"])) if row is not None else None

    # -- Grounded Daily Briefing --------------------------------------------

    def build_grounded_briefing(
        self,
        target_date: date | str | None = None,
        *,
        scheduler_store: Any = None,
        dsa_engine: Any = None,
        pending_memory_store: Any = None,
        approval_store: Any = None,
        window_days: int = 7,
    ) -> DailyBriefing:
        target = _parse_target_date(target_date)
        horizon = target + timedelta(days=max(1, int(window_days)))

        today_tasks: List[BriefingItem] = []
        deadlines_7d: List[BriefingItem] = []
        upcoming_tests: List[BriefingItem] = []
        followups: List[BriefingItem] = []
        pending_approvals: List[BriefingItem] = []

        if scheduler_store is not None and hasattr(scheduler_store, "list_todo_tasks"):
            for t in scheduler_store.list_todo_tasks(include_done=False):
                task_id = str(t["id"])
                src_type = str(t.get("source_type") or "task")
                dl = self._task_due_date(t.get("deadline_at"))
                meta = dict(t.get("metadata") or {})
                cat = str(meta.get("category") or src_type).strip().lower()

                if dl is None or dl <= target:
                    today_tasks.append(
                        BriefingItem(
                            section="today_tasks",
                            title=str(t["title"]),
                            source_type=src_type,
                            source_id=task_id,
                            due_at=t.get("deadline_at"),
                            details=str(t.get("description") or ""),
                        )
                    )
                if dl is not None and target <= dl <= horizon:
                    deadlines_7d.append(
                        BriefingItem(
                            section="deadlines_7d",
                            title=str(t["title"]),
                            source_type=src_type,
                            source_id=task_id,
                            due_at=t.get("deadline_at"),
                        )
                    )
                if cat in {"test_round", "assessment", "test"} or meta.get("is_test"):
                    if dl is None or dl <= horizon:
                        upcoming_tests.append(
                            BriefingItem(
                                section="upcoming_tests",
                                title=str(t["title"]),
                                source_type=src_type,
                                source_id=task_id,
                                due_at=t.get("deadline_at"),
                            )
                        )
                if cat == "followup":
                    followups.append(
                        BriefingItem(
                            section="followups",
                            title=str(t["title"]),
                            source_type=src_type,
                            source_id=task_id,
                            due_at=t.get("deadline_at"),
                        )
                    )

        if dsa_engine is not None and hasattr(dsa_engine, "get_due_revisions"):
            for rev in dsa_engine.get_due_revisions(as_of_date=target):
                p_name = getattr(rev, "problem_name", None) or getattr(
                    rev, "problem_id", "DSA revision"
                )
                today_tasks.append(
                    BriefingItem(
                        section="today_tasks",
                        title=f"DSA Day-{getattr(rev, 'interval_day', 1)}: {p_name}",
                        source_type="dsa_revision",
                        source_id=str(rev.id),
                        due_at=getattr(rev, "due_date", None),
                    )
                )

        if approval_store is not None and hasattr(approval_store, "list_pending"):
            for act in approval_store.list_pending():
                pending_approvals.append(
                    BriefingItem(
                        section="pending_approvals",
                        title=str(getattr(act, "description", "") or act.action_type),
                        source_type="approval",
                        source_id=str(act.id),
                        due_at=str(getattr(act, "expires_at", "") or ""),
                    )
                )

        if pending_memory_store is not None and hasattr(
            pending_memory_store, "list_pending"
        ):
            for pm in pending_memory_store.list_pending():
                pending_approvals.append(
                    BriefingItem(
                        section="pending_approvals",
                        title=f"Memory suggestion: {pm.text[:80]}",
                        source_type="pending_memory",
                        source_id=str(pm.id),
                    )
                )

        lines: List[str] = [f"# Daily Briefing ({target.isoformat()})"]
        for heading, bucket in (
            ("Today's Tasks", today_tasks),
            ("Deadlines (Next 7 Days)", deadlines_7d),
            ("Upcoming Tests", upcoming_tests),
            ("Follow-ups", followups),
            ("Pending Approvals", pending_approvals),
        ):
            if not bucket:
                continue
            lines.append(f"## {heading}")
            for item in bucket:
                due_note = f" (due {item.due_at})" if item.due_at else ""
                lines.append(
                    f"- {item.title}{due_note} [{item.source_type}:{item.source_id}]"
                )
        if len(lines) == 1:
            lines.append(f"No scheduled items found for {target.isoformat()}.")

        now_iso = datetime.now(timezone.utc).isoformat()
        briefing = DailyBriefing(
            briefing_date=target.isoformat(),
            today_tasks=today_tasks,
            deadlines_7d=deadlines_7d,
            upcoming_tests=upcoming_tests,
            followups=followups,
            pending_approvals=pending_approvals,
            generated_at=now_iso,
            summary_text="\n".join(lines),
        )
        assert briefing.verify_grounded()
        return briefing

    # -- 2-Minute Evening Check-in & Rollover --------------------------------

    def evening_checkin(
        self,
        checkin_date: date | str | None = None,
        *,
        done_ids: Iterable[str] = (),
        not_done_ids: Iterable[str] = (),
        scheduler_store: Any = None,
        roll_remaining_planned: bool = True,
        notes: str = "",
    ) -> EveningCheckinResult:
        from openjarvis.scheduler.scheduler import TaskScheduler

        target = _parse_target_date(checkin_date)
        next_day_deadline = (
            datetime(target.year, target.month, target.day, 23, 59, tzinfo=timezone.utc)
            + timedelta(days=1)
        ).isoformat()
        anchor_now = datetime(
            target.year, target.month, target.day, 20, 0, tzinfo=timezone.utc
        )

        done_list = [str(x).strip() for x in done_ids if str(x).strip()]
        done_set = set(done_list)
        explicit_not_done = [
            str(x).strip()
            for x in not_done_ids
            if str(x).strip() and str(x).strip() not in done_set
        ]
        roll_targets: List[str] = list(explicit_not_done)
        seen_roll = set(roll_targets)

        if roll_remaining_planned:
            saved = self.get_saved_plan(target)
            if saved is not None:
                for blk in saved.get("blocks", []):
                    sid = str(blk.get("source_id", ""))
                    stype = str(blk.get("source_type", ""))
                    if (
                        sid
                        and stype
                        not in {"dsa_revision", "dsa_weak_pattern", "pending_memory"}
                        and sid not in done_set
                        and sid not in seen_roll
                    ):
                        roll_targets.append(sid)
                        seen_roll.add(sid)

        completed_ok: List[str] = []
        rolled_over: List[str] = []
        spawned_ids: List[str] = []

        if scheduler_store is not None:
            sched = TaskScheduler(scheduler_store)
            for tid in done_list:
                if scheduler_store.get_todo_task(tid) is None:
                    continue
                done_item, next_item = sched.complete_deadline_task(tid, now=anchor_now)
                completed_ok.append(done_item.id)
                if next_item is not None:
                    spawned_ids.append(next_item.id)

            for tid in roll_targets:
                task_row = scheduler_store.get_todo_task(tid)
                if task_row is None or task_row.get("status") in {"done", "cancelled"}:
                    continue
                updated = sched.rollover_deadline_task(
                    tid, new_deadline_at=next_day_deadline, now=anchor_now
                )
                rolled_over.append(updated.id)

        recorded_at = datetime.now(timezone.utc).isoformat()
        cid = f"chk_{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO evening_checkins (
                    id, checkin_date, done_ids, rolled_over_ids,
                    spawned_ids, notes, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    target.isoformat(),
                    json.dumps(completed_ok),
                    json.dumps(rolled_over),
                    json.dumps(spawned_ids),
                    str(notes or ""),
                    recorded_at,
                ),
            )
            self._conn.commit()
        return EveningCheckinResult(
            checkin_date=target.isoformat(),
            done_ids=completed_ok,
            rolled_over_ids=rolled_over,
            spawned_recurring_ids=spawned_ids,
            notes=str(notes or ""),
            recorded_at=recorded_at,
        )


__all__ = [
    "BriefingItem",
    "DailyBriefing",
    "DailyPlan",
    "EveningCheckinResult",
    "FreeSlot",
    "PlannedBlock",
    "PlannerStore",
    "WEEKDAY_LABELS",
    "normalize_weekday",
]
