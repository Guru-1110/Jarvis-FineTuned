"""F24: Programs & Courses Tracker + Grounded Weekly Review (PRD §7)."""

from __future__ import annotations

import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

PROGRAM_STATUSES: Tuple[str, ...] = (
    "discovered",
    "interested",
    "active",
    "paused",
    "completed",
    "rejected",
    "expired",
)


def normalize_program_status(status: str) -> str:
    clean = str(status or "").strip().lower()
    if clean in PROGRAM_STATUSES:
        return clean
    raise ValueError(
        f"Invalid program status {status!r}. "
        f"Expected one of: {', '.join(PROGRAM_STATUSES)}"
    )


def _parse_iso_dt(ts: Optional[str]) -> Optional[datetime]:
    if not ts or not str(ts).strip():
        return None
    dt = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass(slots=True)
class Program:
    """Tracked fellowship, course, hackathon, or skilling program."""

    id: str
    name: str
    provider: str = ""
    category: str = "program"
    status: str = "active"
    deadline_at: Optional[str] = None
    next_step: str = ""
    pause_reason: str = ""
    resume_at: Optional[str] = None
    link: str = ""
    notes: str = ""
    deadline_task_id: str = ""
    resume_task_id: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "provider": self.provider,
            "category": self.category,
            "status": self.status,
            "deadline_at": self.deadline_at,
            "next_step": self.next_step,
            "pause_reason": self.pause_reason,
            "resume_at": self.resume_at,
            "link": self.link,
            "notes": self.notes,
            "deadline_task_id": self.deadline_task_id,
            "resume_task_id": self.resume_task_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Program:
        return cls(
            id=str(row["id"]),
            name=str(row["name"]),
            provider=str(row["provider"] or ""),
            category=str(row["category"] or "program"),
            status=str(row["status"] or "active"),
            deadline_at=row["deadline_at"],
            next_step=str(row["next_step"] or ""),
            pause_reason=str(row["pause_reason"] or ""),
            resume_at=row["resume_at"],
            link=str(row["link"] or ""),
            notes=str(row["notes"] or ""),
            deadline_task_id=str(row["deadline_task_id"] or ""),
            resume_task_id=str(row["resume_task_id"] or ""),
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


@dataclass(slots=True)
class WeeklyReviewReport:
    """Grounded weekly review across applications, tests, DSA, defense & programs."""

    as_of_date: str
    applications_sent: int
    total_opportunities: int
    tests_done: int
    tests_upcoming: int
    dsa_hint_free_rate: float
    dsa_problems_solved: int
    dsa_weak_patterns: List[str] = field(default_factory=list)
    defended_items: int = 0
    undefended_items: int = 0
    active_programs: int = 0
    paused_programs: int = 0
    resuming_programs: List[Dict[str, Any]] = field(default_factory=list)
    adjustment_for_next_week: str = ""
    generated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "as_of_date": self.as_of_date,
            "applications_sent": self.applications_sent,
            "total_opportunities": self.total_opportunities,
            "tests_done": self.tests_done,
            "tests_upcoming": self.tests_upcoming,
            "dsa_hint_free_rate": self.dsa_hint_free_rate,
            "dsa_problems_solved": self.dsa_problems_solved,
            "dsa_weak_patterns": list(self.dsa_weak_patterns),
            "defended_items": self.defended_items,
            "undefended_items": self.undefended_items,
            "active_programs": self.active_programs,
            "paused_programs": self.paused_programs,
            "resuming_programs": list(self.resuming_programs),
            "adjustment_for_next_week": self.adjustment_for_next_week,
            "generated_at": self.generated_at,
        }


class ProgramTrackerStore:
    """SQLite store tracking skilling programs, pause/resume dates & reminders."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        scheduler: Optional[Any] = None,
        scheduler_db_path: Optional[Union[str, Path]] = None,
        audit_logger: Optional[Any] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        resolved = (
            Path(db_path) if db_path is not None else (get_config_dir() / "career.db")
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
        self._scheduler = scheduler
        self._owns_scheduler = False
        if self._scheduler is None:
            if scheduler_db_path is not None:
                self._scheduler_db_path: Optional[Path] = Path(scheduler_db_path)
            elif str(resolved) == ":memory:":
                self._scheduler_db_path = None
            else:
                self._scheduler_db_path = resolved.parent / "scheduler.db"
        else:
            self._scheduler_db_path = None
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS programs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    provider TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT 'program',
                    status TEXT NOT NULL DEFAULT 'active',
                    deadline_at TEXT,
                    next_step TEXT NOT NULL DEFAULT '',
                    pause_reason TEXT NOT NULL DEFAULT '',
                    resume_at TEXT,
                    link TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    deadline_task_id TEXT NOT NULL DEFAULT '',
                    resume_task_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_prog_status ON programs(status)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
            if self._owns_scheduler and self._scheduler is not None:
                store = getattr(self._scheduler, "_store", None)
                if store is not None and hasattr(store, "close"):
                    store.close()
                self._scheduler = None

    @property
    def scheduler(self) -> Optional[Any]:
        if self._scheduler is not None:
            return self._scheduler
        if self._scheduler_db_path is None:
            return None
        from openjarvis.scheduler.scheduler import TaskScheduler
        from openjarvis.scheduler.store import SchedulerStore

        store = SchedulerStore(db_path=str(self._scheduler_db_path))
        self._scheduler = TaskScheduler(
            store=store,
            kill_switch=self._kill_switch,
            audit_logger=self._audit_logger,
        )
        self._owns_scheduler = True
        return self._scheduler

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks is not None and ks.is_engaged():
            raise SecurityBlockError(
                f"Kill switch engaged: program tracker action '{action}' blocked."
            )

    def _emit_audit(
        self,
        *,
        action_type: str,
        target: str,
        outcome: str,
        reason: str,
    ) -> None:
        if self._audit_logger is None:
            return
        self._audit_logger.log_audit(
            AuditEvent(
                event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                tool_name="programs_tracker",
                action_type=action_type,
                target=target,
                outcome=outcome,
                reason=reason,
                actor="user",
            )
        )

    def _sync_task(
        self,
        *,
        title: str,
        due_iso: Optional[str],
        source_type: str,
        source_id: str,
        existing_task_id: str = "",
        category: str = "skill",
    ) -> str:
        sched = self.scheduler
        if sched is None or not due_iso:
            return existing_task_id
        if existing_task_id and hasattr(sched, "_store"):
            try:
                sched._store.cancel_reminders_for_task(existing_task_id)
                old = sched.get_deadline_task(existing_task_id)
                if old is not None and old.status == "pending":
                    d = old.to_dict()
                    d["status"] = "done"
                    sched._store.save_todo_task(d)
            except Exception:
                pass
        t = sched.create_deadline_task(
            title=title,
            deadline_at=due_iso,
            source_type=source_type,
            source_id=source_id,
            priority=2,
            estimated_minutes=30,
            metadata={"category": category, "program_id": source_id},
        )
        return str(t.id)

    def _close_task(self, task_id: str) -> None:
        sched = self.scheduler
        if not task_id or sched is None or not hasattr(sched, "_store"):
            return
        try:
            sched._store.cancel_reminders_for_task(task_id)
            old = sched.get_deadline_task(task_id)
            if old is not None and old.status == "pending":
                d = old.to_dict()
                d["status"] = "done"
                sched._store.save_todo_task(d)
        except Exception:
            pass

    def add_program(
        self,
        name: str,
        *,
        provider: str = "",
        category: str = "program",
        status: str = "active",
        deadline_at: Optional[str] = None,
        next_step: str = "",
        pause_reason: str = "",
        resume_at: Optional[str] = None,
        link: str = "",
        notes: str = "",
    ) -> Program:
        """Create a tracked program with optional deadline/pause reminder sync."""
        self._ensure_not_killed("add_program")
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Program name cannot be empty")
        norm_status = normalize_program_status(status)
        if norm_status == "paused":
            if not str(pause_reason or "").strip() or not _parse_iso_dt(resume_at):
                raise ValueError(
                    "Paused programs require both pause_reason and valid resume_at."
                )

        prog_id = f"prg_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        dl_task = self._sync_task(
            title=f"Program deadline: {clean_name}",
            due_iso=deadline_at,
            source_type="program",
            source_id=prog_id,
            category="skill",
        )
        res_task = (
            self._sync_task(
                title=f"Resume paused program: {clean_name}",
                due_iso=resume_at,
                source_type="program_resume",
                source_id=prog_id,
                category="skill",
            )
            if norm_status == "paused"
            else ""
        )
        prog = Program(
            id=prog_id,
            name=clean_name,
            provider=str(provider or "").strip(),
            category=str(category or "program").strip().lower(),
            status=norm_status,
            deadline_at=deadline_at,
            next_step=str(next_step or "").strip(),
            pause_reason=str(pause_reason or "").strip(),
            resume_at=resume_at,
            link=str(link or "").strip(),
            notes=str(notes or "").strip(),
            deadline_task_id=dl_task,
            resume_task_id=res_task,
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._save(prog)
        self._emit_audit(
            action_type="add_program",
            target=prog.id,
            outcome=prog.status,
            reason=prog.name,
        )
        return prog

    def _save(self, prog: Program) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO programs (
                    id, name, provider, category, status, deadline_at,
                    next_step, pause_reason, resume_at, link, notes,
                    deadline_task_id, resume_task_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    prog.id,
                    prog.name,
                    prog.provider,
                    prog.category,
                    prog.status,
                    prog.deadline_at,
                    prog.next_step,
                    prog.pause_reason,
                    prog.resume_at,
                    prog.link,
                    prog.notes,
                    prog.deadline_task_id,
                    prog.resume_task_id,
                    prog.created_at,
                    prog.updated_at,
                ),
            )
            self._conn.commit()

    def get_program(self, prog_id: str) -> Optional[Program]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM programs WHERE id = ?", (prog_id,)
            ).fetchone()
        return Program.from_row(row) if row is not None else None

    def list_programs(self, *, status: Optional[str] = None) -> List[Program]:
        sql = "SELECT * FROM programs"
        params: List[Any] = []
        if status:
            sql += " WHERE status = ?"
            params.append(normalize_program_status(status))
        sql += " ORDER BY COALESCE(deadline_at, resume_at, '9999-12-31') ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [Program.from_row(r) for r in rows]

    def pause_program(
        self, prog_id: str, *, pause_reason: str, resume_at: str
    ) -> Program:
        """Pause a program with mandatory reason + scheduled resume reminder."""
        self._ensure_not_killed("pause_program")
        clean_reason = str(pause_reason or "").strip()
        if not clean_reason:
            raise ValueError("pause_reason is required when pausing a program")
        parsed_resume = _parse_iso_dt(resume_at)
        if parsed_resume is None:
            raise ValueError("Valid ISO resume_at timestamp is required")
        prog = self.get_program(prog_id)
        if prog is None:
            raise KeyError(f"Program not found: {prog_id}")

        prog.status = "paused"
        prog.pause_reason = clean_reason
        prog.resume_at = parsed_resume.isoformat()
        prog.resume_task_id = self._sync_task(
            title=f"Resume paused program: {prog.name}",
            due_iso=prog.resume_at,
            source_type="program_resume",
            source_id=prog.id,
            existing_task_id=prog.resume_task_id,
            category="skill",
        )
        prog.updated_at = datetime.now(timezone.utc).isoformat()
        self._save(prog)
        self._emit_audit(
            action_type="pause_program",
            target=prog.id,
            outcome="paused",
            reason=clean_reason,
        )
        return prog

    def resume_program(
        self,
        prog_id: str,
        *,
        next_step: Optional[str] = None,
        status: str = "active",
    ) -> Program:
        """Resume a paused program and clear the scheduled resume reminder."""
        self._ensure_not_killed("resume_program")
        norm_st = normalize_program_status(status)
        if norm_st == "paused":
            raise ValueError("Use pause_program() to transition to paused")
        prog = self.get_program(prog_id)
        if prog is None:
            raise KeyError(f"Program not found: {prog_id}")

        self._close_task(prog.resume_task_id)
        prog.status = norm_st
        prog.pause_reason = ""
        prog.resume_at = None
        prog.resume_task_id = ""
        if next_step is not None:
            prog.next_step = str(next_step).strip()
        prog.updated_at = datetime.now(timezone.utc).isoformat()
        self._save(prog)
        self._emit_audit(
            action_type="resume_program",
            target=prog.id,
            outcome=prog.status,
            reason=prog.next_step or "resumed",
        )
        return prog


def build_weekly_review(
    *,
    as_of: date | str | None = None,
    tracker: Optional[Any] = None,
    dsa_engine: Optional[Any] = None,
    defense_store: Optional[Any] = None,
    program_store: Optional[ProgramTrackerStore] = None,
    window_days: int = 7,
) -> WeeklyReviewReport:
    """Aggregate real career, DSA, defense & program progress into weekly review."""
    if as_of is None:
        target_d = datetime.now(timezone.utc).date()
    elif isinstance(as_of, datetime):
        target_d = as_of.date()
    elif isinstance(as_of, date):
        target_d = as_of
    else:
        target_d = date.fromisoformat(str(as_of).split("T", 1)[0])

    apps_sent = 0
    total_opps = 0
    tests_done = 0
    tests_upcoming = 0
    horizon = target_d + timedelta(days=max(1, int(window_days)))

    if tracker is not None:
        opps = tracker.list_opportunities(limit=500)
        total_opps = len(opps)
        apps_sent = sum(
            1
            for o in opps
            if o.status
            in {
                "Applied",
                "Assessment pending",
                "Interview scheduled",
                "Shortlisted",
                "Selected",
            }
        )
        for r in tracker.list_test_rounds():
            if r.result in {"passed", "failed"}:
                tests_done += 1
            elif r.result in {"pending", "scheduled"} and r.scheduled_at:
                rdt = _parse_iso_dt(r.scheduled_at)
                if rdt is not None and target_d <= rdt.date() <= horizon:
                    tests_upcoming += 1

    hint_free_rate = 0.0
    dsa_solved = 0
    weak_pats: List[str] = []
    if dsa_engine is not None:
        raw_rate = dsa_engine.weekly_hint_free_rate(as_of_date=target_d)
        if isinstance(raw_rate, dict):
            hint_free_rate = float(raw_rate.get("hint_free_percent", 0.0))
        else:
            hint_free_rate = float(raw_rate)
        dsa_solved = len(dsa_engine.list_problems())
        weak_pats = [
            str(p["pattern"])
            for p in dsa_engine.weak_patterns(limit=3)
            if p.get("pattern")
        ]

    defended_cnt = 0
    undefended_cnt = 0
    if defense_store is not None:
        checks = defense_store.list_checks()
        defended_cnt = sum(1 for c in checks if c.status == "passed")
        undefended_cnt = sum(1 for c in checks if c.status != "passed")

    active_progs = 0
    paused_progs = 0
    resuming_list: List[Dict[str, Any]] = []
    if program_store is not None:
        for p in program_store.list_programs():
            if p.status == "active":
                active_progs += 1
            elif p.status == "paused":
                paused_progs += 1
                rdt = _parse_iso_dt(p.resume_at)
                if rdt is not None and rdt.date() <= horizon:
                    resuming_list.append(
                        {
                            "id": p.id,
                            "name": p.name,
                            "resume_at": p.resume_at,
                            "pause_reason": p.pause_reason,
                            "next_step": p.next_step,
                        }
                    )

    if tests_upcoming > 0 and weak_pats:
        adj = (
            f"Prioritize 2 timed drills on weak DSA pattern '{weak_pats[0]}' "
            f"ahead of {tests_upcoming} upcoming test round(s)."
        )
    elif dsa_solved > 0 and hint_free_rate < 60.0:
        adj = (
            f"Weekly hint-free rate is {hint_free_rate:.1f}% (<60%); replace one "
            "new-problem block with a blank spaced re-solve."
        )
    elif undefended_cnt > 0:
        adj = (
            f"Run explain-it DefenseChecks on {undefended_cnt} undefended item(s) "
            "before interviews."
        )
    elif resuming_list:
        adj = (
            f"Resume '{resuming_list[0]['name']}' scheduled for "
            f"{resuming_list[0]['resume_at']}."
        )
    elif total_opps > 0 and apps_sent == 0:
        adj = "Review 'Ready to submit' applications and manually confirm submissions."
    else:
        adj = (
            "Keep daily free-slot balance across DSA, applications, "
            "and active programs."
        )

    return WeeklyReviewReport(
        as_of_date=target_d.isoformat(),
        applications_sent=apps_sent,
        total_opportunities=total_opps,
        tests_done=tests_done,
        tests_upcoming=tests_upcoming,
        dsa_hint_free_rate=round(hint_free_rate, 2),
        dsa_problems_solved=dsa_solved,
        dsa_weak_patterns=weak_pats,
        defended_items=defended_cnt,
        undefended_items=undefended_cnt,
        active_programs=active_progs,
        paused_programs=paused_progs,
        resuming_programs=resuming_list,
        adjustment_for_next_week=adj,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )


__all__ = [
    "PROGRAM_STATUSES",
    "Program",
    "ProgramTrackerStore",
    "WeeklyReviewReport",
    "build_weekly_review",
    "normalize_program_status",
]
