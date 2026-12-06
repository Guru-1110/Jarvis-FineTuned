"""F18: DSA Revision Engine — problem log, 1/3/7/21 spaced re-solves, drills."""

from __future__ import annotations

import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from openjarvis.core.paths import get_config_dir

REVISION_INTERVAL_DAYS: tuple[int, ...] = (1, 3, 7, 21)

DEFAULT_PATTERNS: tuple[str, ...] = (
    "arrays",
    "linked_lists",
    "stacks",
    "trees",
    "sql",
    "javascript",
    "graphs",
    "dp",
    "binary_search",
)


def _normalize_date(value: date | str | None) -> date:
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


def _normalize_pattern(pattern: str) -> str:
    clean = str(pattern or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not clean:
        raise ValueError("pattern cannot be empty")
    return clean


@dataclass(slots=True)
class DSAProblem:
    """Logged DSA problem with brute-force -> final approach and mistakes."""

    id: str
    name: str
    platform: str
    pattern: str
    brute_force: str
    final_idea: str
    mistakes: str = ""
    time_minutes: int = 30
    solved_without_help: bool = False
    difficulty: str = "medium"
    notes: str = ""
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "platform": self.platform,
            "pattern": self.pattern,
            "brute_force": self.brute_force,
            "final_idea": self.final_idea,
            "mistakes": self.mistakes,
            "time_minutes": self.time_minutes,
            "solved_without_help": self.solved_without_help,
            "difficulty": self.difficulty,
            "notes": self.notes,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class Revision:
    """Spaced re-solve from blank (1, 3, 7, 21 day intervals)."""

    id: str
    problem_id: str
    problem_name: str
    pattern: str
    interval_day: int
    due_date: str
    done_date: Optional[str] = None
    solved_without_help: Optional[bool] = None
    time_minutes: int = 0
    mistakes: str = ""
    status: str = "pending"
    rollover_count: int = 0
    estimated_minutes: int = 25
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "problem_id": self.problem_id,
            "problem_name": self.problem_name,
            "pattern": self.pattern,
            "interval_day": self.interval_day,
            "due_date": self.due_date,
            "done_date": self.done_date,
            "solved_without_help": self.solved_without_help,
            "time_minutes": self.time_minutes,
            "mistakes": self.mistakes,
            "status": self.status,
            "rollover_count": self.rollover_count,
            "estimated_minutes": self.estimated_minutes,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class DebugDrill:
    """Timed debugging drill targeting a problem or weak DSA pattern."""

    id: str
    problem_id: str
    pattern: str
    prompt: str
    target_minutes: int
    elapsed_minutes: Optional[int] = None
    fixed_without_help: Optional[bool] = None
    status: str = "in_progress"
    notes: str = ""
    started_at: str = ""
    finished_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "problem_id": self.problem_id,
            "pattern": self.pattern,
            "prompt": self.prompt,
            "target_minutes": self.target_minutes,
            "elapsed_minutes": self.elapsed_minutes,
            "fixed_without_help": self.fixed_without_help,
            "status": self.status,
            "notes": self.notes,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class DSAEngine:
    """SQLite engine for DSA problems, 1/3/7/21 revisions, drills, and metrics."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = (
            Path(db_path).expanduser()
            if db_path is not None and str(db_path).strip()
            else get_config_dir() / "dsa.db"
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
            CREATE TABLE IF NOT EXISTS dsa_problems (
                id                  TEXT PRIMARY KEY,
                name                TEXT NOT NULL,
                platform            TEXT NOT NULL,
                pattern             TEXT NOT NULL,
                brute_force         TEXT NOT NULL,
                final_idea          TEXT NOT NULL,
                mistakes            TEXT NOT NULL DEFAULT '',
                time_minutes        INTEGER NOT NULL DEFAULT 30,
                solved_without_help INTEGER NOT NULL DEFAULT 0,
                difficulty          TEXT NOT NULL DEFAULT 'medium',
                notes               TEXT NOT NULL DEFAULT '',
                created_at          TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_dsa_pattern
                ON dsa_problems(pattern);

            CREATE TABLE IF NOT EXISTS dsa_revisions (
                id                  TEXT PRIMARY KEY,
                problem_id          TEXT NOT NULL,
                interval_day        INTEGER NOT NULL,
                due_date            TEXT NOT NULL,
                done_date           TEXT,
                solved_without_help INTEGER,
                time_minutes        INTEGER NOT NULL DEFAULT 0,
                mistakes            TEXT NOT NULL DEFAULT '',
                status              TEXT NOT NULL DEFAULT 'pending',
                rollover_count      INTEGER NOT NULL DEFAULT 0,
                estimated_minutes   INTEGER NOT NULL DEFAULT 25,
                created_at          TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_dsa_rev_due
                ON dsa_revisions(status, due_date);

            CREATE TABLE IF NOT EXISTS dsa_drills (
                id                 TEXT PRIMARY KEY,
                problem_id         TEXT NOT NULL,
                pattern            TEXT NOT NULL,
                prompt             TEXT NOT NULL,
                target_minutes     INTEGER NOT NULL,
                elapsed_minutes    INTEGER,
                fixed_without_help INTEGER,
                status             TEXT NOT NULL DEFAULT 'in_progress',
                notes              TEXT NOT NULL DEFAULT '',
                started_at         TEXT NOT NULL,
                finished_at        TEXT
            );
            """
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_problem(r: sqlite3.Row) -> DSAProblem:
        return DSAProblem(
            id=str(r["id"]),
            name=str(r["name"]),
            platform=str(r["platform"]),
            pattern=str(r["pattern"]),
            brute_force=str(r["brute_force"]),
            final_idea=str(r["final_idea"]),
            mistakes=str(r["mistakes"]),
            time_minutes=int(r["time_minutes"]),
            solved_without_help=bool(r["solved_without_help"]),
            difficulty=str(r["difficulty"]),
            notes=str(r["notes"]),
            created_at=str(r["created_at"]),
        )

    @staticmethod
    def _row_to_revision(r: sqlite3.Row) -> Revision:
        swh = r["solved_without_help"]
        return Revision(
            id=str(r["id"]),
            problem_id=str(r["problem_id"]),
            problem_name=str(r["problem_name"]),
            pattern=str(r["pattern"]),
            interval_day=int(r["interval_day"]),
            due_date=str(r["due_date"]),
            done_date=r["done_date"],
            solved_without_help=(None if swh is None else bool(swh)),
            time_minutes=int(r["time_minutes"]),
            mistakes=str(r["mistakes"]),
            status=str(r["status"]),
            rollover_count=int(r["rollover_count"]),
            estimated_minutes=int(r["estimated_minutes"]),
            created_at=str(r["created_at"]),
        )

    # -- Problem logging & Day-1 scheduling ----------------------------------

    def log_problem(
        self,
        name: str,
        *,
        platform: str,
        pattern: str,
        brute_force: str,
        final_idea: str,
        mistakes: str = "",
        time_minutes: int = 30,
        solved_without_help: bool = False,
        difficulty: str = "medium",
        notes: str = "",
        logged_date: date | str | None = None,
    ) -> DSAProblem:
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Problem name cannot be empty")
        clean_pat = _normalize_pattern(pattern)
        anchor = _normalize_date(logged_date)
        now_iso = datetime(
            anchor.year, anchor.month, anchor.day, 9, 0, tzinfo=timezone.utc
        ).isoformat()
        prob = DSAProblem(
            id=f"dsa_{uuid.uuid4().hex[:10]}",
            name=clean_name,
            platform=str(platform or "leetcode").strip() or "leetcode",
            pattern=clean_pat,
            brute_force=str(brute_force or "").strip(),
            final_idea=str(final_idea or "").strip(),
            mistakes=str(mistakes or "").strip(),
            time_minutes=max(1, int(time_minutes)),
            solved_without_help=bool(solved_without_help),
            difficulty=str(difficulty or "medium").strip().lower() or "medium",
            notes=str(notes or ""),
            created_at=now_iso,
        )
        first_due = (anchor + timedelta(days=REVISION_INTERVAL_DAYS[0])).isoformat()
        rev_id = f"rev_{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dsa_problems (
                    id, name, platform, pattern, brute_force, final_idea,
                    mistakes, time_minutes, solved_without_help, difficulty,
                    notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    prob.id,
                    prob.name,
                    prob.platform,
                    prob.pattern,
                    prob.brute_force,
                    prob.final_idea,
                    prob.mistakes,
                    prob.time_minutes,
                    int(prob.solved_without_help),
                    prob.difficulty,
                    prob.notes,
                    prob.created_at,
                ),
            )
            self._conn.execute(
                """
                INSERT INTO dsa_revisions (
                    id, problem_id, interval_day, due_date, done_date,
                    solved_without_help, time_minutes, mistakes, status,
                    rollover_count, estimated_minutes, created_at
                ) VALUES (?, ?, ?, ?, NULL, NULL, 0, '', 'pending', 0, ?, ?)
                """,
                (
                    rev_id,
                    prob.id,
                    REVISION_INTERVAL_DAYS[0],
                    first_due,
                    max(15, min(60, prob.time_minutes)),
                    now_iso,
                ),
            )
            self._conn.commit()
        return prob

    def get_problem(self, problem_id: str) -> Optional[DSAProblem]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dsa_problems WHERE id = ?", (problem_id,)
            ).fetchone()
        return self._row_to_problem(row) if row is not None else None

    def list_problems(self, *, pattern: Optional[str] = None) -> List[DSAProblem]:
        with self._lock:
            if pattern is not None:
                rows = self._conn.execute(
                    "SELECT * FROM dsa_problems WHERE pattern = ? ORDER BY created_at",
                    (_normalize_pattern(pattern),),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM dsa_problems ORDER BY created_at"
                ).fetchall()
        return [self._row_to_problem(r) for r in rows]

    # -- Spaced revisions (1, 3, 7, 21) & overdue roll-forward ---------------

    def roll_forward_overdue(self, *, as_of_date: date | str | None = None) -> int:
        """Roll overdue pending reviews forward to *as_of_date* without piling up."""
        today_iso = _normalize_date(as_of_date).isoformat()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE dsa_revisions SET due_date = ?, "
                "rollover_count = rollover_count + 1 "
                "WHERE status = 'pending' AND due_date < ?",
                (today_iso, today_iso),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def get_due_revisions(
        self, *, as_of_date: date | str | None = None
    ) -> List[Revision]:
        """Roll missed revisions cleanly forward and return revisions due today."""
        target = _normalize_date(as_of_date)
        self.roll_forward_overdue(as_of_date=target)
        target_iso = target.isoformat()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT r.*, p.name AS problem_name, p.pattern AS pattern
                FROM dsa_revisions r
                JOIN dsa_problems p ON p.id = r.problem_id
                WHERE r.status = 'pending' AND r.due_date <= ?
                ORDER BY r.rollover_count DESC, r.interval_day ASC, r.created_at ASC
                """,
                (target_iso,),
            ).fetchall()
        return [self._row_to_revision(r) for r in rows]

    def list_revisions(
        self,
        *,
        problem_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Revision]:
        clauses: List[str] = []
        params: List[Any] = []
        if problem_id is not None:
            clauses.append("r.problem_id = ?")
            params.append(problem_id)
        if status is not None:
            clauses.append("r.status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT r.*, p.name AS problem_name, p.pattern AS pattern
                FROM dsa_revisions r
                JOIN dsa_problems p ON p.id = r.problem_id
                {where}
                ORDER BY r.due_date ASC, r.interval_day ASC
                """,
                params,
            ).fetchall()
        return [self._row_to_revision(r) for r in rows]

    def complete_revision(
        self,
        revision_id: str,
        *,
        solved_without_help: bool,
        time_minutes: int = 20,
        mistakes: str = "",
        done_date: date | str | None = None,
    ) -> tuple[Revision, Optional[Revision]]:
        """Complete a spaced re-solve from blank and schedule the next stage."""
        done_dt = _normalize_date(done_date)
        done_iso = done_dt.isoformat()
        next_rev: Optional[Revision] = None
        with self._lock:
            row = self._conn.execute(
                """
                SELECT r.*, p.name AS problem_name, p.pattern AS pattern
                FROM dsa_revisions r
                JOIN dsa_problems p ON p.id = r.problem_id
                WHERE r.id = ?
                """,
                (revision_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Revision not found: {revision_id}")
            current = self._row_to_revision(row)
            if current.status != "pending":
                raise ValueError(
                    f"Revision {revision_id} already finished (status={current.status})"
                )

            self._conn.execute(
                """
                UPDATE dsa_revisions
                SET status = 'completed', done_date = ?, solved_without_help = ?,
                    time_minutes = ?, mistakes = ?
                WHERE id = ?
                """,
                (
                    done_iso,
                    int(bool(solved_without_help)),
                    max(1, int(time_minutes)),
                    str(mistakes or ""),
                    revision_id,
                ),
            )
            if mistakes:
                self._conn.execute(
                    "UPDATE dsa_problems SET mistakes = ? WHERE id = ?",
                    (str(mistakes).strip(), current.problem_id),
                )

            # Determine next spaced interval: reset to Day 1 if hint needed,
            # otherwise advance 1 -> 3 -> 7 -> 21.
            next_interval: Optional[int] = None
            if not solved_without_help:
                next_interval = REVISION_INTERVAL_DAYS[0]
            else:
                for iv in REVISION_INTERVAL_DAYS:
                    if iv > current.interval_day:
                        next_interval = iv
                        break

            if next_interval is not None:
                # Never pile up duplicate pending revisions for the same problem.
                self._conn.execute(
                    "UPDATE dsa_revisions SET status = 'superseded' "
                    "WHERE problem_id = ? AND status = 'pending'",
                    (current.problem_id,),
                )
                next_id = f"rev_{uuid.uuid4().hex[:10]}"
                next_due = (done_dt + timedelta(days=next_interval)).isoformat()
                now_iso = datetime.now(timezone.utc).isoformat()
                self._conn.execute(
                    """
                    INSERT INTO dsa_revisions (
                        id, problem_id, interval_day, due_date, done_date,
                        solved_without_help, time_minutes, mistakes, status,
                        rollover_count, estimated_minutes, created_at
                    ) VALUES (?, ?, ?, ?, NULL, NULL, 0, '', 'pending', 0, ?, ?)
                    """,
                    (
                        next_id,
                        current.problem_id,
                        next_interval,
                        next_due,
                        current.estimated_minutes,
                        now_iso,
                    ),
                )
                next_row = self._conn.execute(
                    """
                    SELECT r.*, p.name AS problem_name, p.pattern AS pattern
                    FROM dsa_revisions r
                    JOIN dsa_problems p ON p.id = r.problem_id
                    WHERE r.id = ?
                    """,
                    (next_id,),
                ).fetchone()
                if next_row is not None:
                    next_rev = self._row_to_revision(next_row)

            self._conn.commit()
            done_row = self._conn.execute(
                """
                SELECT r.*, p.name AS problem_name, p.pattern AS pattern
                FROM dsa_revisions r
                JOIN dsa_problems p ON p.id = r.problem_id
                WHERE r.id = ?
                """,
                (revision_id,),
            ).fetchone()
            assert done_row is not None
            return self._row_to_revision(done_row), next_rev

    # -- Weak-pattern dashboard & weekly hint-free rate ----------------------

    def weak_patterns(self, *, limit: int = 10) -> List[Dict[str, Any]]:
        """Rank logged DSA patterns from weakest to strongest."""
        with self._lock:
            problems = self._conn.execute("SELECT * FROM dsa_problems").fetchall()
            completed = self._conn.execute(
                """
                SELECT r.*, p.pattern AS pattern
                FROM dsa_revisions r
                JOIN dsa_problems p ON p.id = r.problem_id
                WHERE r.status = 'completed'
                """
            ).fetchall()

        if not problems:
            return []

        stats: Dict[str, Dict[str, Any]] = {}
        for p in problems:
            pat = str(p["pattern"])
            entry = stats.setdefault(
                pat,
                {
                    "pattern": pat,
                    "problems_logged": 0,
                    "revisions_completed": 0,
                    "hint_free_count": 0,
                    "total_attempts": 0,
                    "mistakes_count": 0,
                    "total_time_minutes": 0,
                    "sample_problem_id": str(p["id"]),
                },
            )
            entry["problems_logged"] += 1
            entry["total_attempts"] += 1
            if bool(p["solved_without_help"]):
                entry["hint_free_count"] += 1
            if str(p["mistakes"] or "").strip():
                entry["mistakes_count"] += 1
            entry["total_time_minutes"] += int(p["time_minutes"])

        for r in completed:
            pat = str(r["pattern"])
            entry = stats.get(pat)
            if entry is None:
                continue
            entry["revisions_completed"] += 1
            entry["total_attempts"] += 1
            if bool(r["solved_without_help"]):
                entry["hint_free_count"] += 1
            if str(r["mistakes"] or "").strip():
                entry["mistakes_count"] += 1
            entry["total_time_minutes"] += int(r["time_minutes"])

        ranked: List[Dict[str, Any]] = []
        for entry in stats.values():
            attempts = max(1, entry["total_attempts"])
            rate = entry["hint_free_count"] / attempts
            avg_t = entry["total_time_minutes"] / attempts
            weakness_score = round(
                (1.0 - rate) * 100.0 + entry["mistakes_count"] * 5.0 + avg_t * 0.2,
                2,
            )
            ranked.append(
                {
                    "pattern": entry["pattern"],
                    "problems_logged": entry["problems_logged"],
                    "revisions_completed": entry["revisions_completed"],
                    "hint_free_rate": round(rate, 4),
                    "avg_time_minutes": round(avg_t, 1),
                    "weakness_score": weakness_score,
                    "sample_problem_id": entry["sample_problem_id"],
                }
            )
        ranked.sort(
            key=lambda x: (-x["weakness_score"], x["hint_free_rate"], x["pattern"])
        )
        return ranked[: max(1, int(limit))]

    def weekly_hint_free_rate(
        self, *, as_of_date: date | str | None = None
    ) -> Dict[str, Any]:
        """Compute weekly % of spaced re-solves completed without hints."""
        end_dt = _normalize_date(as_of_date)
        start_dt = end_dt - timedelta(days=6)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT solved_without_help
                FROM dsa_revisions
                WHERE status = 'completed'
                  AND done_date IS NOT NULL
                  AND done_date >= ? AND done_date <= ?
                """,
                (start_dt.isoformat(), end_dt.isoformat()),
            ).fetchall()
        total = len(rows)
        hint_free = sum(1 for r in rows if bool(r["solved_without_help"]))
        pct = round((hint_free / total) * 100.0, 2) if total else 0.0
        return {
            "window_start": start_dt.isoformat(),
            "window_end": end_dt.isoformat(),
            "total_resolves": total,
            "hint_free_resolves": hint_free,
            "hint_free_percent": pct,
        }

    # -- Timed Debugging Drills ----------------------------------------------

    def start_debug_drill(
        self,
        *,
        pattern: Optional[str] = None,
        problem_id: Optional[str] = None,
        target_minutes: int = 15,
    ) -> DebugDrill:
        with self._lock:
            chosen: Optional[DSAProblem] = None
            if problem_id is not None:
                chosen = self.get_problem(problem_id)
                if chosen is None:
                    raise KeyError(f"Problem not found: {problem_id}")
            elif pattern is not None:
                probs = self.list_problems(pattern=pattern)
                if probs:
                    chosen = probs[0]
            else:
                weak = self.weak_patterns(limit=1)
                if weak:
                    chosen = self.get_problem(weak[0]["sample_problem_id"])

            if chosen is not None:
                pat = chosen.pattern
                pid = chosen.id
                bug_hint = chosen.mistakes or "Reproduce failure cases from blank"
                prompt = (
                    f"Timed debug ({target_minutes}m) [{pat}] {chosen.name}: {bug_hint}"
                )
            else:
                pat = _normalize_pattern(pattern or "arrays")
                pid = "drill_general"
                prompt = (
                    f"Timed debug ({target_minutes}m) [{pat}]: "
                    "find off-by-one / edge-case bug from blank"
                )

            drill = DebugDrill(
                id=f"drl_{uuid.uuid4().hex[:10]}",
                problem_id=pid,
                pattern=pat,
                prompt=prompt,
                target_minutes=max(1, int(target_minutes)),
                started_at=datetime.now(timezone.utc).isoformat(),
            )
            self._conn.execute(
                """
                INSERT INTO dsa_drills (
                    id, problem_id, pattern, prompt, target_minutes,
                    elapsed_minutes, fixed_without_help, status, notes,
                    started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, '', ?, NULL)
                """,
                (
                    drill.id,
                    drill.problem_id,
                    drill.pattern,
                    drill.prompt,
                    drill.target_minutes,
                    drill.status,
                    drill.started_at,
                ),
            )
            self._conn.commit()
        return drill

    def finish_debug_drill(
        self,
        drill_id: str,
        *,
        fixed_without_help: bool,
        elapsed_minutes: int,
        notes: str = "",
    ) -> DebugDrill:
        finished_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dsa_drills WHERE id = ?", (drill_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Debug drill not found: {drill_id}")
            elapsed = max(1, int(elapsed_minutes))
            target = int(row["target_minutes"])
            status = (
                "passed" if (fixed_without_help and elapsed <= target) else "completed"
            )
            self._conn.execute(
                """
                UPDATE dsa_drills
                SET elapsed_minutes = ?, fixed_without_help = ?, status = ?,
                    notes = ?, finished_at = ?
                WHERE id = ?
                """,
                (
                    elapsed,
                    int(bool(fixed_without_help)),
                    status,
                    str(notes or ""),
                    finished_at,
                    drill_id,
                ),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM dsa_drills WHERE id = ?", (drill_id,)
            ).fetchone()
            assert updated is not None
            return DebugDrill(
                id=str(updated["id"]),
                problem_id=str(updated["problem_id"]),
                pattern=str(updated["pattern"]),
                prompt=str(updated["prompt"]),
                target_minutes=int(updated["target_minutes"]),
                elapsed_minutes=int(updated["elapsed_minutes"]),
                fixed_without_help=bool(updated["fixed_without_help"]),
                status=str(updated["status"]),
                notes=str(updated["notes"]),
                started_at=str(updated["started_at"]),
                finished_at=updated["finished_at"],
            )


__all__ = [
    "DEFAULT_PATTERNS",
    "DSAEngine",
    "DSAProblem",
    "DebugDrill",
    "REVISION_INTERVAL_DAYS",
    "Revision",
]
