"""F28: Learning paths and Socratic AI tutor grounded in DSA & test rounds."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from openjarvis.career.tracker import CareerTrackerStore
from openjarvis.core.paths import get_config_dir
from openjarvis.learning.dsa_engine import DSAEngine
from openjarvis.security.kill_switch import KillSwitchEngagedError, get_kill_switch

_DEFAULT_CONCEPTS: Dict[str, List[str]] = {
    "sliding_window": ["two pointers", "invariant", "window shrink", "O(n)"],
    "dynamic_programming": ["state", "transition", "base case", "memoization"],
    "graphs": ["visited", "queue", "dfs", "bfs", "complexity"],
    "trees": ["recursion", "base case", "depth", "traversal"],
    "binary_search": ["monotonic", "mid", "lower bound", "upper bound"],
}


@dataclass(slots=True)
class StudyModule:
    """Single prioritized module in a personalized learning path."""

    topic: str
    priority: int
    reason: str
    estimated_minutes: int
    source_type: str
    source_id: str
    target_date: Optional[str] = None
    checklist: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "topic": self.topic,
            "priority": self.priority,
            "reason": self.reason,
            "estimated_minutes": self.estimated_minutes,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "target_date": self.target_date,
            "checklist": list(self.checklist),
        }


@dataclass(slots=True)
class TutorSession:
    """Offline-capable Socratic tutor drill session."""

    id: str
    topic: str
    difficulty: str
    prompt: str
    key_concepts: List[str]
    hints: List[str]
    hints_used: int = 0
    attempts: int = 0
    status: str = "active"
    score: float = 0.0
    last_feedback: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "topic": self.topic,
            "difficulty": self.difficulty,
            "prompt": self.prompt,
            "key_concepts": list(self.key_concepts),
            "hints": list(self.hints),
            "hints_used": self.hints_used,
            "attempts": self.attempts,
            "status": self.status,
            "score": self.score,
            "last_feedback": self.last_feedback,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class LearningTutorStore:
    """Manages study plans and Socratic AI tutor drill sessions."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        dsa_db_path: Optional[Union[str, Path]] = None,
        tracker_db_path: Optional[Union[str, Path]] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        resolved = (
            Path(db_path) if db_path is not None else (get_config_dir() / "tutor.db")
        )
        self._db_path = resolved
        if str(resolved) != ":memory:":
            resolved.parent.mkdir(parents=True, exist_ok=True)
        self._dsa_db_path: Union[str, Path] = (
            Path(dsa_db_path)
            if dsa_db_path is not None
            else (
                ":memory:"
                if str(resolved) == ":memory:"
                else resolved.parent / "dsa.db"
            )
        )
        self._tracker_db_path: Union[str, Path] = (
            Path(tracker_db_path)
            if tracker_db_path is not None
            else (
                ":memory:"
                if str(resolved) == ":memory:"
                else resolved.parent / "career.db"
            )
        )
        self._kill_switch = kill_switch
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(resolved), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if str(resolved) != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tutor_sessions (
                    id            TEXT PRIMARY KEY,
                    topic         TEXT NOT NULL,
                    difficulty    TEXT NOT NULL,
                    prompt        TEXT NOT NULL,
                    key_concepts  TEXT NOT NULL DEFAULT '[]',
                    hints         TEXT NOT NULL DEFAULT '[]',
                    hints_used    INTEGER NOT NULL DEFAULT 0,
                    attempts      INTEGER NOT NULL DEFAULT 0,
                    status        TEXT NOT NULL DEFAULT 'active',
                    score         REAL NOT NULL DEFAULT 0.0,
                    last_feedback TEXT NOT NULL DEFAULT '',
                    created_at    TEXT NOT NULL,
                    updated_at    TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks.is_engaged():
            raise KillSwitchEngagedError(f"Blocked {action}: kill switch is active")

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> TutorSession:
        return TutorSession(
            id=str(row["id"]),
            topic=str(row["topic"]),
            difficulty=str(row["difficulty"]),
            prompt=str(row["prompt"]),
            key_concepts=json.loads(row["key_concepts"] or "[]"),
            hints=json.loads(row["hints"] or "[]"),
            hints_used=int(row["hints_used"]),
            attempts=int(row["attempts"]),
            status=str(row["status"]),
            score=float(row["score"]),
            last_feedback=str(row["last_feedback"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def build_study_path(
        self,
        *,
        limit: int = 8,
        minutes_per_day: int = 90,
    ) -> Dict[str, Any]:
        """Compile a prioritized study path from weak DSA patterns & test rounds."""
        self._ensure_not_killed("build_study_path")
        modules: List[StudyModule] = []

        if self._dsa_db_path == ":memory:" or Path(self._dsa_db_path).exists():
            dsa = DSAEngine(db_path=self._dsa_db_path)
            try:
                weak = dsa.weak_patterns(limit=max(1, int(limit)))
            finally:
                dsa.close()
            for idx, entry in enumerate(weak, start=1):
                rate = float(entry.get("hint_free_rate", 0.0))
                pat = str(entry.get("pattern") or "general")
                modules.append(
                    StudyModule(
                        topic=pat,
                        priority=idx,
                        reason=(
                            f"Weak DSA pattern (hint-free rate {rate:.0%}, "
                            f"score={entry.get('weakness_score', 0.0)})"
                        ),
                        estimated_minutes=max(30, min(int(minutes_per_day), 60)),
                        source_type="dsa_pattern",
                        source_id=str(entry.get("sample_problem_id") or pat),
                        checklist=[
                            f"Review core invariant for {pat}",
                            "Solve 1 due problem without hints",
                            "Log failure modes & complexity",
                        ],
                    )
                )

        if self._tracker_db_path == ":memory:" or Path(self._tracker_db_path).exists():
            tracker = CareerTrackerStore(db_path=self._tracker_db_path)
            try:
                rounds = tracker.list_test_rounds()
            finally:
                tracker.close()
            for rnd in rounds:
                if rnd.result not in {"pending", "scheduled"}:
                    continue
                sec_list = list(rnd.sections or [])
                topic_name = ", ".join(sec_list) if sec_list else rnd.round_name
                modules.append(
                    StudyModule(
                        topic=topic_name or "Assessment prep",
                        priority=1,
                        reason=(
                            f"Upcoming {rnd.mode} round ({rnd.round_name}) on "
                            f"{rnd.scheduled_at or 'TBD'}"
                        ),
                        estimated_minutes=max(30, min(int(minutes_per_day), 60)),
                        source_type="test_round",
                        source_id=rnd.id,
                        target_date=rnd.scheduled_at,
                        checklist=[
                            f"Practice {', '.join(sec_list) or 'core topics'}",
                            "Run timed 25-min mock drill",
                        ],
                    )
                )

        modules.sort(key=lambda m: (m.priority, m.topic.lower()))
        modules = modules[: max(1, int(limit))]
        total_minutes = sum(m.estimated_minutes for m in modules)
        return {
            "modules": [m.to_dict() for m in modules],
            "module_count": len(modules),
            "total_minutes": total_minutes,
        }

    def start_drill_session(
        self,
        topic: str,
        *,
        difficulty: str = "medium",
        prompt: str = "",
        key_concepts: Optional[Sequence[str]] = None,
        hints: Optional[Sequence[str]] = None,
    ) -> TutorSession:
        """Create an interactive Socratic tutor session (no direct answer spoil)."""
        self._ensure_not_killed("start_drill_session")
        clean_topic = str(topic or "").strip()
        if not clean_topic:
            raise ValueError("topic is required")
        key_slug = clean_topic.lower().replace(" ", "_").replace("-", "_")
        concepts = [
            str(c).strip()
            for c in (
                key_concepts
                or _DEFAULT_CONCEPTS.get(
                    key_slug, ["invariant", "edge cases", "complexity"]
                )
            )
            if str(c).strip()
        ]
        hint_list = [
            str(h).strip()
            for h in (
                hints
                or [
                    f"What invariant must hold at each step for {clean_topic}?",
                    f"Which edge cases and trade-offs apply to {clean_topic}?",
                ]
            )
            if str(h).strip()
        ]
        clean_prompt = str(prompt or "").strip() or (
            f"Explain your approach, core invariant, and complexity for solving "
            f"a {difficulty} {clean_topic} problem before coding."
        )
        sid = f"tutor_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tutor_sessions (
                    id, topic, difficulty, prompt, key_concepts, hints,
                    hints_used, attempts, status, score, last_feedback,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 0, 0, 'active', 0.0, '', ?, ?)
                """,
                (
                    sid,
                    clean_topic,
                    str(difficulty or "medium").strip().lower(),
                    clean_prompt,
                    json.dumps(concepts),
                    json.dumps(hint_list),
                    now_iso,
                    now_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM tutor_sessions WHERE id = ?", (sid,)
            ).fetchone()
        return self._row_to_session(row)

    def get_session(self, session_id: str) -> Optional[TutorSession]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tutor_sessions WHERE id = ?",
                (str(session_id or "").strip(),),
            ).fetchone()
        return self._row_to_session(row) if row is not None else None

    def request_hint(self, session_id: str) -> Dict[str, Any]:
        """Reveal one progressive Socratic hint without giving away the answer."""
        self._ensure_not_killed("request_hint")
        session = self.get_session(session_id)
        if session is None:
            raise KeyError(f"Unknown tutor session: {session_id}")
        idx = min(session.hints_used, max(0, len(session.hints) - 1))
        hint = (
            session.hints[idx]
            if session.hints
            else f"Break {session.topic} into base case, transition, and complexity."
        )
        new_count = session.hints_used + 1
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "UPDATE tutor_sessions SET hints_used = ?, updated_at = ? WHERE id = ?",
                (new_count, now_iso, session.id),
            )
            self._conn.commit()
        return {
            "session_id": session.id,
            "hint_number": new_count,
            "hint": hint,
            "hints_remaining": max(0, len(session.hints) - new_count),
        }

    def submit_answer(self, session_id: str, answer: str) -> Dict[str, Any]:
        """Evaluate user explanation against session key concepts (Socratic)."""
        self._ensure_not_killed("submit_answer")
        session = self.get_session(session_id)
        if session is None:
            raise KeyError(f"Unknown tutor session: {session_id}")
        text = str(answer or "").strip()
        if not text:
            raise ValueError("answer must not be empty")

        lowered = text.lower()
        covered = [c for c in session.key_concepts if c.lower() in lowered]
        missing = [c for c in session.key_concepts if c.lower() not in lowered]
        total = max(1, len(session.key_concepts))
        coverage = round(len(covered) / total, 4)
        word_bonus = 1.0 if len(text.split()) >= 12 else 0.0
        passed = coverage >= 0.5 and (len(covered) >= 1 or word_bonus > 0)
        status = "passed" if passed else "needs_revision"
        if missing:
            follow_up = (
                f"Good start on {', '.join(covered) or 'your reasoning'}. "
                f"Next question: how do you handle {', '.join(missing[:2])}?"
            )
        else:
            follow_up = (
                "Solid explanation covering invariant, edge cases, and complexity."
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        attempts = session.attempts + 1
        with self._lock:
            self._conn.execute(
                """
                UPDATE tutor_sessions
                SET attempts = ?, status = ?, score = ?, last_feedback = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (attempts, status, coverage, follow_up, now_iso, session.id),
            )
            self._conn.commit()
        return {
            "session_id": session.id,
            "status": status,
            "score": coverage,
            "covered_concepts": covered,
            "missing_concepts": missing,
            "feedback": follow_up,
            "hints_used": session.hints_used,
            "attempts": attempts,
        }
