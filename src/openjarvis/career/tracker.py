"""F19: Opportunity and Test/Round tracker with pipeline & reminder sync."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

PIPELINE_STAGES: Tuple[str, ...] = (
    "Discovered",
    "Interested",
    "Preparing",
    "Awaiting approval",
    "Ready to submit",
    "Applied",
    "Assessment pending",
    "Interview scheduled",
    "Shortlisted",
    "Selected",
    "Rejected",
    "Withdrawn",
    "Closed",
)

_STAGE_BY_LOWER: Dict[str, str] = {s.lower(): s for s in PIPELINE_STAGES}

VALID_ROUND_MODES: Tuple[str, ...] = (
    "online",
    "onsite",
    "phone",
    "take_home",
    "other",
)

VALID_ROUND_RESULTS: Tuple[str, ...] = (
    "pending",
    "scheduled",
    "passed",
    "failed",
    "cancelled",
)


class DuplicateOpportunityError(ValueError):
    """Raised when strict duplicate rejection is enabled and a match exists."""


def normalize_stage(stage: str) -> str:
    """Validate and canonicalize an opportunity pipeline stage (fail closed)."""
    clean = str(stage or "").strip().lower()
    if clean in _STAGE_BY_LOWER:
        return _STAGE_BY_LOWER[clean]
    raise ValueError(
        f"Invalid pipeline stage {stage!r}. Expected: {', '.join(PIPELINE_STAGES)}"
    )


def _normalize_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    host = (parsed.netloc or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = (parsed.path or "").rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    if host:
        return f"{host}{path}{query}"
    return raw.rstrip("/").lower()


def _normalize_text(value: str) -> str:
    return " ".join(str(value or "").strip().lower().split())


@dataclass(slots=True)
class DuplicateWarning:
    """Duplicate detection match on company+role or application link."""

    reason: str
    existing_id: str
    company: str
    role: str
    link: str
    status: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "reason": self.reason,
            "existing_id": self.existing_id,
            "company": self.company,
            "role": self.role,
            "link": self.link,
            "status": self.status,
        }


@dataclass(slots=True)
class Opportunity:
    """Tracked job/internship/program opportunity."""

    id: str
    company: str
    role: str
    location: str = ""
    eligibility: str = ""
    graduation_year: Optional[int] = None
    deadline_at: Optional[str] = None
    link: str = ""
    source: str = ""
    last_verified: Optional[str] = None
    status: str = "Discovered"
    notes: str = ""
    applied_at: Optional[str] = None
    applied_by: str = ""
    deadline_task_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    duplicate_warnings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "company": self.company,
            "role": self.role,
            "location": self.location,
            "eligibility": self.eligibility,
            "graduation_year": self.graduation_year,
            "deadline_at": self.deadline_at,
            "link": self.link,
            "source": self.source,
            "last_verified": self.last_verified,
            "status": self.status,
            "notes": self.notes,
            "applied_at": self.applied_at,
            "applied_by": self.applied_by,
            "deadline_task_id": self.deadline_task_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "metadata": dict(self.metadata),
            "duplicate_warnings": list(self.duplicate_warnings),
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Opportunity:
        raw_meta = row["metadata_json"] or "{}"
        try:
            meta = json.loads(raw_meta)
        except json.JSONDecodeError:
            meta = {}
        return cls(
            id=str(row["id"]),
            company=str(row["company"]),
            role=str(row["role"]),
            location=str(row["location"] or ""),
            eligibility=str(row["eligibility"] or ""),
            graduation_year=(
                int(row["graduation_year"])
                if row["graduation_year"] is not None
                else None
            ),
            deadline_at=row["deadline_at"],
            link=str(row["link"] or ""),
            source=str(row["source"] or ""),
            last_verified=row["last_verified"],
            status=str(row["status"] or "Discovered"),
            notes=str(row["notes"] or ""),
            applied_at=row["applied_at"],
            applied_by=str(row["applied_by"] or ""),
            deadline_task_id=str(row["deadline_task_id"] or ""),
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
            metadata=meta if isinstance(meta, dict) else {},
        )


@dataclass(slots=True)
class TestRound:
    """Child assessment/interview round attached to an Opportunity."""

    id: str
    opportunity_id: str
    round_name: str
    scheduled_at: Optional[str] = None
    mode: str = "online"
    sections: List[str] = field(default_factory=list)
    syllabus_link: str = ""
    result: str = "pending"
    notes: str = ""
    task_id: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "opportunity_id": self.opportunity_id,
            "round_name": self.round_name,
            "scheduled_at": self.scheduled_at,
            "mode": self.mode,
            "sections": list(self.sections),
            "syllabus_link": self.syllabus_link,
            "result": self.result,
            "notes": self.notes,
            "task_id": self.task_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> TestRound:
        try:
            sections = json.loads(row["sections_json"] or "[]")
        except json.JSONDecodeError:
            sections = []
        return cls(
            id=str(row["id"]),
            opportunity_id=str(row["opportunity_id"]),
            round_name=str(row["round_name"]),
            scheduled_at=row["scheduled_at"],
            mode=str(row["mode"] or "online"),
            sections=[str(s) for s in sections if str(s).strip()]
            if isinstance(sections, list)
            else [],
            syllabus_link=str(row["syllabus_link"] or ""),
            result=str(row["result"] or "pending"),
            notes=str(row["notes"] or ""),
            task_id=str(row["task_id"] or ""),
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


class CareerTrackerStore:
    """SQLite + FTS5 store for opportunities, test rounds, and F16 task sync."""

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
        self._conn.execute("PRAGMA foreign_keys = ON")
        if str(resolved) != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._audit_logger = audit_logger
        self._kill_switch = kill_switch
        self._fts_enabled = False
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
                CREATE TABLE IF NOT EXISTS opportunities (
                    id TEXT PRIMARY KEY,
                    company TEXT NOT NULL,
                    role TEXT NOT NULL,
                    location TEXT NOT NULL DEFAULT '',
                    eligibility TEXT NOT NULL DEFAULT '',
                    graduation_year INTEGER,
                    deadline_at TEXT,
                    link TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    last_verified TEXT,
                    status TEXT NOT NULL DEFAULT 'Discovered',
                    notes TEXT NOT NULL DEFAULT '',
                    applied_at TEXT,
                    applied_by TEXT NOT NULL DEFAULT '',
                    deadline_task_id TEXT NOT NULL DEFAULT '',
                    company_norm TEXT NOT NULL DEFAULT '',
                    role_norm TEXT NOT NULL DEFAULT '',
                    link_norm TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_opp_company_role "
                "ON opportunities(company_norm, role_norm)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_opp_link ON opportunities(link_norm)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_opp_status ON opportunities(status)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS test_rounds (
                    id TEXT PRIMARY KEY,
                    opportunity_id TEXT NOT NULL,
                    round_name TEXT NOT NULL,
                    scheduled_at TEXT,
                    mode TEXT NOT NULL DEFAULT 'online',
                    sections_json TEXT NOT NULL DEFAULT '[]',
                    syllabus_link TEXT NOT NULL DEFAULT '',
                    result TEXT NOT NULL DEFAULT 'pending',
                    notes TEXT NOT NULL DEFAULT '',
                    task_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (opportunity_id)
                        REFERENCES opportunities(id) ON DELETE CASCADE
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_round_opp "
                "ON test_rounds(opportunity_id)"
            )
            try:
                self._conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS opportunities_fts USING fts5(
                        id UNINDEXED,
                        company,
                        role,
                        location,
                        notes,
                        source
                    )
                    """
                )
                self._fts_enabled = True
            except sqlite3.OperationalError:
                self._fts_enabled = False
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
        """Lazily initialize and return the coupled F16 TaskScheduler."""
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
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type=action,
                target=action,
                outcome="blocked",
                reason="kill_switch_engaged",
                actor="system",
            )
            raise SecurityBlockError(
                f"Kill switch engaged: career tracker mutation '{action}' blocked."
            )

    def _emit_audit(
        self,
        event_type: AuditEventType,
        *,
        action_type: str,
        target: str,
        outcome: str,
        reason: str,
        actor: str = "system",
        params_summary: Optional[Dict[str, Any]] = None,
    ) -> None:
        if self._audit_logger is None:
            return
        self._audit_logger.log_audit(
            AuditEvent(
                event_type=event_type,
                tool_name="career_tracker",
                action_type=action_type,
                target=target,
                outcome=outcome,
                reason=reason,
                actor=actor,
                params_summary=params_summary or {},
            )
        )

    def _sync_fts_row(self, opp: Opportunity) -> None:
        if not self._fts_enabled:
            return
        self._conn.execute(
            "DELETE FROM opportunities_fts WHERE id = ?",
            (opp.id,),
        )
        self._conn.execute(
            "INSERT INTO opportunities_fts "
            "(id, company, role, location, notes, source) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                opp.id,
                opp.company,
                opp.role,
                opp.location,
                opp.notes,
                opp.source,
            ),
        )

    def _sync_deadline_task(
        self,
        *,
        title: str,
        due_iso: Optional[str],
        source_type: str,
        source_id: str,
        existing_task_id: str = "",
        priority: int = 3,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        sched = self.scheduler
        if sched is None or not due_iso:
            return existing_task_id
        # Cancel stale reminders for an earlier task version before replacing.
        if existing_task_id and hasattr(sched, "_store"):
            try:
                sched._store.cancel_reminders_for_task(existing_task_id)
                old = sched.get_deadline_task(existing_task_id)
                if old is not None and old.status == "pending":
                    old_dict = old.to_dict()
                    old_dict["status"] = "done"
                    sched._store.save_todo_task(old_dict)
            except Exception:
                pass
        task = sched.create_deadline_task(
            title=title,
            deadline_at=due_iso,
            source_type=source_type,
            source_id=source_id,
            priority=priority,
            estimated_minutes=45,
            metadata=metadata or {},
        )
        return str(task.id)

    @staticmethod
    def _enforce_manual_applied(
        target_status: str,
        *,
        actor: str,
        user_confirmed: bool,
        target_id: str,
        audit_fn: Any,
    ) -> None:
        if target_status != "Applied":
            return
        clean_actor = str(actor or "").strip().lower()
        if clean_actor == "user" and bool(user_confirmed):
            return
        audit_fn(
            AuditEventType.TOOL_CALL_DENIED,
            action_type="transition_status",
            target=target_id,
            outcome="blocked",
            reason="manual_applied_required",
            actor=actor or "unknown",
            params_summary={"requested_status": target_status},
        )
        raise SecurityBlockError(
            "Marking an opportunity as 'Applied' is strictly a manual user "
            "action (actor='user', user_confirmed=True required)."
        )

    def find_duplicates(
        self,
        *,
        company: str = "",
        role: str = "",
        link: str = "",
        exclude_id: str = "",
    ) -> List[DuplicateWarning]:
        comp_norm = _normalize_text(company)
        role_norm = _normalize_text(role)
        link_norm = _normalize_url(link)
        warnings: List[DuplicateWarning] = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, company, role, link, status, "
                "company_norm, role_norm, link_norm "
                "FROM opportunities"
            ).fetchall()
        for r in rows:
            if exclude_id and str(r["id"]) == exclude_id:
                continue
            cr_match = (
                bool(comp_norm)
                and bool(role_norm)
                and str(r["company_norm"]) == comp_norm
                and str(r["role_norm"]) == role_norm
            )
            url_match = bool(link_norm) and str(r["link_norm"]) == link_norm
            if cr_match and url_match:
                reason = "company_role_and_link"
            elif cr_match:
                reason = "company_role"
            elif url_match:
                reason = "link"
            else:
                continue
            warnings.append(
                DuplicateWarning(
                    reason=reason,
                    existing_id=str(r["id"]),
                    company=str(r["company"]),
                    role=str(r["role"]),
                    link=str(r["link"] or ""),
                    status=str(r["status"]),
                )
            )
        return warnings

    def create_opportunity(
        self,
        company: str,
        role: str,
        *,
        location: str = "",
        eligibility: str = "",
        graduation_year: Optional[int] = None,
        deadline_at: Optional[str] = None,
        link: str = "",
        source: str = "manual",
        last_verified: Optional[str] = None,
        status: str = "Discovered",
        notes: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        actor: str = "user",
        user_confirmed: bool = False,
        reject_duplicates: bool = False,
    ) -> Opportunity:
        """Create an opportunity record, flag duplicates, and sync deadline task."""
        self._ensure_not_killed("create_opportunity")
        clean_company = str(company or "").strip()
        clean_role = str(role or "").strip()
        if not clean_company or not clean_role:
            raise ValueError("Both company and role are required")
        canonical_status = normalize_stage(status)
        opp_id = f"opp_{uuid.uuid4().hex[:12]}"
        self._enforce_manual_applied(
            canonical_status,
            actor=actor,
            user_confirmed=user_confirmed,
            target_id=opp_id,
            audit_fn=self._emit_audit,
        )

        dups = self.find_duplicates(company=clean_company, role=clean_role, link=link)
        if reject_duplicates and dups:
            raise DuplicateOpportunityError(
                f"Duplicate opportunity matches existing record {dups[0].existing_id}"
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        applied_at = now_iso if canonical_status == "Applied" else None
        applied_by = "user" if canonical_status == "Applied" else ""
        task_id = self._sync_deadline_task(
            title=f"Application deadline: {clean_company} — {clean_role}",
            due_iso=deadline_at,
            source_type="opportunity",
            source_id=opp_id,
            priority=3,
            metadata={
                "category": "opportunity",
                "opportunity_id": opp_id,
                "company": clean_company,
                "role": clean_role,
            },
        )
        opp = Opportunity(
            id=opp_id,
            company=clean_company,
            role=clean_role,
            location=str(location or "").strip(),
            eligibility=str(eligibility or "").strip(),
            graduation_year=(
                int(graduation_year) if graduation_year is not None else None
            ),
            deadline_at=deadline_at,
            link=str(link or "").strip(),
            source=str(source or "manual").strip(),
            last_verified=last_verified or now_iso,
            status=canonical_status,
            notes=str(notes or ""),
            applied_at=applied_at,
            applied_by=applied_by,
            deadline_task_id=task_id,
            created_at=now_iso,
            updated_at=now_iso,
            metadata=dict(metadata or {}),
            duplicate_warnings=[d.to_dict() for d in dups],
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO opportunities (
                    id, company, role, location, eligibility, graduation_year,
                    deadline_at, link, source, last_verified, status, notes,
                    applied_at, applied_by, deadline_task_id, company_norm,
                    role_norm, link_norm, metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    opp.id,
                    opp.company,
                    opp.role,
                    opp.location,
                    opp.eligibility,
                    opp.graduation_year,
                    opp.deadline_at,
                    opp.link,
                    opp.source,
                    opp.last_verified,
                    opp.status,
                    opp.notes,
                    opp.applied_at,
                    opp.applied_by,
                    opp.deadline_task_id,
                    _normalize_text(opp.company),
                    _normalize_text(opp.role),
                    _normalize_url(opp.link),
                    json.dumps(opp.metadata),
                    opp.created_at,
                    opp.updated_at,
                ),
            )
            self._sync_fts_row(opp)
            self._conn.commit()
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="create_opportunity",
            target=opp.id,
            outcome="created",
            reason=f"status={opp.status}",
            actor=actor,
            params_summary={"company": opp.company, "role": opp.role},
        )
        return opp

    def get_opportunity(self, opp_id: str) -> Optional[Opportunity]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM opportunities WHERE id = ?", (opp_id,)
            ).fetchone()
        return Opportunity.from_row(row) if row is not None else None

    def list_opportunities(
        self, *, status: Optional[str] = None, limit: int = 100
    ) -> List[Opportunity]:
        params: List[Any] = []
        sql = "SELECT * FROM opportunities"
        if status:
            sql += " WHERE status = ?"
            params.append(normalize_stage(status))
        sql += (
            " ORDER BY COALESCE(deadline_at, '9999-12-31') ASC, created_at DESC LIMIT ?"
        )
        params.append(max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [Opportunity.from_row(r) for r in rows]

    def search_opportunities(self, query: str, *, limit: int = 25) -> List[Opportunity]:
        q = str(query or "").strip()
        if not q:
            return self.list_opportunities(limit=limit)
        with self._lock:
            if self._fts_enabled:
                tokens = [t for t in q.replace('"', " ").split() if t]
                fts_expr = " ".join(f'"{t}"*' for t in tokens)
                try:
                    rows = self._conn.execute(
                        """
                        SELECT o.* FROM opportunities o
                        JOIN opportunities_fts f ON o.id = f.id
                        WHERE opportunities_fts MATCH ?
                        ORDER BY rank LIMIT ?
                        """,
                        (fts_expr, max(1, int(limit))),
                    ).fetchall()
                    return [Opportunity.from_row(r) for r in rows]
                except sqlite3.OperationalError:
                    pass
            like_q = f"%{q.lower()}%"
            rows = self._conn.execute(
                """
                SELECT * FROM opportunities
                WHERE lower(company) LIKE ? OR lower(role) LIKE ?
                   OR lower(location) LIKE ? OR lower(notes) LIKE ?
                ORDER BY updated_at DESC LIMIT ?
                """,
                (like_q, like_q, like_q, like_q, max(1, int(limit))),
            ).fetchall()
        return [Opportunity.from_row(r) for r in rows]

    def transition_status(
        self,
        opp_id: str,
        target_status: str,
        *,
        actor: str = "user",
        user_confirmed: bool = False,
        notes: Optional[str] = None,
    ) -> Opportunity:
        """Move an opportunity along the 13-stage pipeline."""
        self._ensure_not_killed("transition_status")
        canonical = normalize_stage(target_status)
        self._enforce_manual_applied(
            canonical,
            actor=actor,
            user_confirmed=user_confirmed,
            target_id=opp_id,
            audit_fn=self._emit_audit,
        )
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM opportunities WHERE id = ?", (opp_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Opportunity not found: {opp_id}")
            opp = Opportunity.from_row(row)
            opp.status = canonical
            if canonical == "Applied":
                opp.applied_at = opp.applied_at or now_iso
                opp.applied_by = "user"
            if notes is not None:
                opp.notes = notes
            opp.updated_at = now_iso
            self._conn.execute(
                """
                UPDATE opportunities
                SET status = ?, notes = ?, applied_at = ?,
                    applied_by = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    opp.status,
                    opp.notes,
                    opp.applied_at,
                    opp.applied_by,
                    opp.updated_at,
                    opp.id,
                ),
            )
            self._sync_fts_row(opp)
            self._conn.commit()
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="transition_status",
            target=opp.id,
            outcome="updated",
            reason=f"status={opp.status}",
            actor=actor,
            params_summary={"status": opp.status},
        )
        return opp

    def update_opportunity(
        self,
        opp_id: str,
        *,
        deadline_at: Optional[str] = None,
        location: Optional[str] = None,
        eligibility: Optional[str] = None,
        notes: Optional[str] = None,
        last_verified: Optional[str] = None,
        link: Optional[str] = None,
    ) -> Opportunity:
        """Update opportunity metadata/deadline and re-sync F16 reminders."""
        self._ensure_not_killed("update_opportunity")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM opportunities WHERE id = ?", (opp_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Opportunity not found: {opp_id}")
            opp = Opportunity.from_row(row)
            if deadline_at is not None and deadline_at != opp.deadline_at:
                opp.deadline_at = deadline_at
                opp.deadline_task_id = self._sync_deadline_task(
                    title=f"Application deadline: {opp.company} — {opp.role}",
                    due_iso=deadline_at,
                    source_type="opportunity",
                    source_id=opp.id,
                    existing_task_id=opp.deadline_task_id,
                    priority=3,
                    metadata={
                        "category": "opportunity",
                        "opportunity_id": opp.id,
                        "company": opp.company,
                        "role": opp.role,
                    },
                )
            if location is not None:
                opp.location = location
            if eligibility is not None:
                opp.eligibility = eligibility
            if notes is not None:
                opp.notes = notes
            if last_verified is not None:
                opp.last_verified = last_verified
            if link is not None:
                opp.link = link
            opp.updated_at = now_iso
            self._conn.execute(
                """
                UPDATE opportunities
                SET deadline_at = ?, deadline_task_id = ?, location = ?,
                    eligibility = ?, notes = ?, last_verified = ?,
                    link = ?, link_norm = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    opp.deadline_at,
                    opp.deadline_task_id,
                    opp.location,
                    opp.eligibility,
                    opp.notes,
                    opp.last_verified,
                    opp.link,
                    _normalize_url(opp.link),
                    opp.updated_at,
                    opp.id,
                ),
            )
            self._sync_fts_row(opp)
            self._conn.commit()
        return opp

    def add_test_round(
        self,
        opportunity_id: str,
        round_name: str,
        *,
        scheduled_at: Optional[str] = None,
        mode: str = "online",
        sections: Optional[List[str]] = None,
        syllabus_link: str = "",
        result: str = "pending",
        notes: str = "",
    ) -> TestRound:
        """Add an assessment/interview round and auto-create F16 task + reminders."""
        self._ensure_not_killed("add_test_round")
        clean_name = str(round_name or "").strip()
        if not clean_name:
            raise ValueError("round_name cannot be empty")
        clean_mode = str(mode or "online").strip().lower()
        if clean_mode not in VALID_ROUND_MODES:
            raise ValueError(f"Invalid round mode: {mode!r}")
        clean_result = str(result or "pending").strip().lower()
        if clean_result not in VALID_ROUND_RESULTS:
            raise ValueError(f"Invalid round result: {result!r}")
        opp = self.get_opportunity(opportunity_id)
        if opp is None:
            raise KeyError(f"Opportunity not found: {opportunity_id}")

        rnd_id = f"rnd_{uuid.uuid4().hex[:12]}"
        clean_sections = [str(s).strip() for s in (sections or []) if str(s).strip()]
        now_iso = datetime.now(timezone.utc).isoformat()
        task_id = self._sync_deadline_task(
            title=f"{opp.company} ({opp.role}) — {clean_name}",
            due_iso=scheduled_at,
            source_type="test_round",
            source_id=rnd_id,
            priority=4,
            metadata={
                "category": "test_round",
                "is_test": True,
                "opportunity_id": opp.id,
                "test_round_id": rnd_id,
                "company": opp.company,
                "sections": clean_sections,
                "mode": clean_mode,
            },
        )
        rnd = TestRound(
            id=rnd_id,
            opportunity_id=opp.id,
            round_name=clean_name,
            scheduled_at=scheduled_at,
            mode=clean_mode,
            sections=clean_sections,
            syllabus_link=str(syllabus_link or "").strip(),
            result=clean_result,
            notes=str(notes or ""),
            task_id=task_id,
            created_at=now_iso,
            updated_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO test_rounds (
                    id, opportunity_id, round_name, scheduled_at, mode,
                    sections_json, syllabus_link, result, notes, task_id,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rnd.id,
                    rnd.opportunity_id,
                    rnd.round_name,
                    rnd.scheduled_at,
                    rnd.mode,
                    json.dumps(rnd.sections),
                    rnd.syllabus_link,
                    rnd.result,
                    rnd.notes,
                    rnd.task_id,
                    rnd.created_at,
                    rnd.updated_at,
                ),
            )
            self._conn.commit()
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="add_test_round",
            target=rnd.id,
            outcome="created",
            reason=f"opportunity_id={opp.id}",
            params_summary={"round_name": rnd.round_name, "mode": rnd.mode},
        )
        return rnd

    def list_test_rounds(self, opportunity_id: Optional[str] = None) -> List[TestRound]:
        with self._lock:
            if opportunity_id:
                rows = self._conn.execute(
                    "SELECT * FROM test_rounds WHERE opportunity_id = ? "
                    "ORDER BY COALESCE(scheduled_at, '9999-12-31') ASC",
                    (opportunity_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM test_rounds "
                    "ORDER BY COALESCE(scheduled_at, '9999-12-31') ASC"
                ).fetchall()
        return [TestRound.from_row(r) for r in rows]

    def update_test_round(
        self,
        round_id: str,
        *,
        result: Optional[str] = None,
        scheduled_at: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> TestRound:
        """Update round result or reschedule (updates F16 task + reminders)."""
        self._ensure_not_killed("update_test_round")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM test_rounds WHERE id = ?", (round_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"TestRound not found: {round_id}")
            rnd = TestRound.from_row(row)
            if result is not None:
                clean_result = str(result).strip().lower()
                if clean_result not in VALID_ROUND_RESULTS:
                    raise ValueError(f"Invalid round result: {result!r}")
                rnd.result = clean_result
            if notes is not None:
                rnd.notes = notes
            if scheduled_at is not None and scheduled_at != rnd.scheduled_at:
                rnd.scheduled_at = scheduled_at
                opp = self.get_opportunity(rnd.opportunity_id)
                comp = opp.company if opp else rnd.opportunity_id
                role = opp.role if opp else ""
                title = (
                    f"{comp} ({role}) — {rnd.round_name}"
                    if role
                    else f"{comp} — {rnd.round_name}"
                )
                rnd.task_id = self._sync_deadline_task(
                    title=title,
                    due_iso=scheduled_at,
                    source_type="test_round",
                    source_id=rnd.id,
                    existing_task_id=rnd.task_id,
                    priority=4,
                    metadata={
                        "category": "test_round",
                        "is_test": True,
                        "opportunity_id": rnd.opportunity_id,
                        "test_round_id": rnd.id,
                        "sections": rnd.sections,
                        "mode": rnd.mode,
                    },
                )
            rnd.updated_at = now_iso
            self._conn.execute(
                """
                UPDATE test_rounds
                SET result = ?, scheduled_at = ?, notes = ?, task_id = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    rnd.result,
                    rnd.scheduled_at,
                    rnd.notes,
                    rnd.task_id,
                    rnd.updated_at,
                    rnd.id,
                ),
            )
            self._conn.commit()
        return rnd


__all__ = [
    "CareerTrackerStore",
    "DuplicateOpportunityError",
    "DuplicateWarning",
    "Opportunity",
    "PIPELINE_STAGES",
    "TestRound",
    "VALID_ROUND_MODES",
    "VALID_ROUND_RESULTS",
    "normalize_stage",
]
