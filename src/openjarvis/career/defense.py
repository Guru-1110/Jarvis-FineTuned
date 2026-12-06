"""F22: Interview-Defense Explain-It Mode & N8 Readiness Gate."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from openjarvis.career.master_resume import MasterResumeStore
from openjarvis.core.events import EventType
from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

VALID_SUBJECT_TYPES: Tuple[str, ...] = (
    "project",
    "skill",
    "experience",
    "master_item",
    "bullet",
)

VALID_DEFENSE_STATUSES: Tuple[str, ...] = ("pending", "passed", "failed")


class DefenseRequiredError(SecurityBlockError):
    """Raised when N8 gate blocks marking an undefended project/skill ready."""


def _normalize_subject(subject_type: str, subject_id: str) -> Tuple[str, str]:
    clean_type = str(subject_type or "").strip().lower()
    if clean_type not in VALID_SUBJECT_TYPES:
        raise ValueError(
            f"Invalid subject_type {subject_type!r}. "
            f"Expected one of: {', '.join(VALID_SUBJECT_TYPES)}"
        )
    clean_id = str(subject_id or "").strip()
    if not clean_id:
        raise ValueError("subject_id cannot be empty")
    if clean_type == "skill":
        clean_id = clean_id.lower()
    return clean_type, clean_id


@dataclass(slots=True)
class DefenseQuestion:
    """Single explain-it or adversarial follow-up prompt."""

    question_id: str
    category: str  # "overview" | "design_why" | "failure_mode" | "scaling"
    prompt: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "question_id": self.question_id,
            "category": self.category,
            "prompt": self.prompt,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DefenseQuestion:
        return cls(
            question_id=str(data["question_id"]),
            category=str(data.get("category") or "overview"),
            prompt=str(data["prompt"]),
        )


@dataclass(slots=True)
class DefenseCheck:
    """Persisted interview-defense explain-it evaluation for a project or skill."""

    id: str
    subject_type: str
    subject_id: str
    subject_label: str
    questions: List[DefenseQuestion] = field(default_factory=list)
    explanation: str = ""
    follow_up_answers: Dict[str, str] = field(default_factory=dict)
    status: str = "pending"
    interview_ready: bool = False
    graded_by: str = ""
    feedback: str = ""
    graded_at: Optional[str] = None
    created_at: str = ""
    updated_at: str = ""

    @property
    def defense_flag(self) -> str:
        """Human-readable resume status label (PRD §7)."""
        if self.status == "passed" and self.interview_ready:
            return "defended"
        if self.status == "passed":
            return "defended"
        return "not defended yet"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "subject_label": self.subject_label,
            "questions": [q.to_dict() for q in self.questions],
            "explanation": self.explanation,
            "follow_up_answers": dict(self.follow_up_answers),
            "status": self.status,
            "interview_ready": self.interview_ready,
            "defense_flag": self.defense_flag,
            "graded_by": self.graded_by,
            "feedback": self.feedback,
            "graded_at": self.graded_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> DefenseCheck:
        q_raw = json.loads(row["questions_json"] or "[]")
        ans_raw = json.loads(row["follow_up_answers_json"] or "{}")
        return cls(
            id=str(row["id"]),
            subject_type=str(row["subject_type"]),
            subject_id=str(row["subject_id"]),
            subject_label=str(row["subject_label"] or ""),
            questions=[DefenseQuestion.from_dict(q) for q in q_raw],
            explanation=str(row["explanation"] or ""),
            follow_up_answers=dict(ans_raw) if isinstance(ans_raw, dict) else {},
            status=str(row["status"] or "pending"),
            interview_ready=bool(row["interview_ready"]),
            graded_by=str(row["graded_by"] or ""),
            feedback=str(row["feedback"] or ""),
            graded_at=row["graded_at"],
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


def _generate_questions(
    subject_type: str,
    subject_label: str,
    *,
    skills: Optional[Sequence[str]] = None,
) -> List[DefenseQuestion]:
    lbl = subject_label or "this item"
    stack = ", ".join(list(skills or [])[:4]) or "the chosen technology stack"
    if subject_type == "skill":
        return [
            DefenseQuestion(
                question_id="q_overview",
                category="overview",
                prompt=(
                    f"Explain how you personally applied {lbl} in a real project "
                    "without referring to boilerplate docs."
                ),
            ),
            DefenseQuestion(
                question_id="q_design_why",
                category="design_why",
                prompt=(
                    f"Why did you pick {lbl} over alternatives, and what key "
                    "trade-offs did that introduce?"
                ),
            ),
            DefenseQuestion(
                question_id="q_failure_mode",
                category="failure_mode",
                prompt=(
                    f"What subtle bugs, bottlenecks, or failure modes have you "
                    f"encountered using {lbl}, and how did you debug them?"
                ),
            ),
            DefenseQuestion(
                question_id="q_scaling",
                category="scaling",
                prompt=(
                    f"How would your {lbl} implementation change under 10x scale "
                    "or stricter latency SLAs?"
                ),
            ),
        ]
    return [
        DefenseQuestion(
            question_id="q_overview",
            category="overview",
            prompt=(
                f"Walk through '{lbl}' end-to-end in your own words: problem, "
                "architecture, and exact part you built."
            ),
        ),
        DefenseQuestion(
            question_id="q_design_why",
            category="design_why",
            prompt=(
                f"Why did you design '{lbl}' using {stack} rather than an "
                "alternative approach?"
            ),
        ),
        DefenseQuestion(
            question_id="q_failure_mode",
            category="failure_mode",
            prompt=(
                f"What breaks in '{lbl}' under malformed inputs, dependency "
                "failure, or concurrency, and how do you recover?"
            ),
        ),
        DefenseQuestion(
            question_id="q_scaling",
            category="scaling",
            prompt=(
                f"How would you scale '{lbl}' 10x, and what is the first "
                "bottleneck you would measure?"
            ),
        ),
    ]


class DefenseStore:
    """SQLite store enforcing N8 explain-it checks & resume defense flags."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        audit_logger: Optional[Any] = None,
        event_bus: Optional[Any] = None,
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
        self._event_bus = event_bus
        self._kill_switch = kill_switch
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS defense_checks (
                    id TEXT PRIMARY KEY,
                    subject_type TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    subject_label TEXT NOT NULL DEFAULT '',
                    questions_json TEXT NOT NULL DEFAULT '[]',
                    explanation TEXT NOT NULL DEFAULT '',
                    follow_up_answers_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    interview_ready INTEGER NOT NULL DEFAULT 0,
                    graded_by TEXT NOT NULL DEFAULT '',
                    feedback TEXT NOT NULL DEFAULT '',
                    graded_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_def_subject "
                "ON defense_checks(subject_type, subject_id, updated_at)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks is not None and ks.is_engaged():
            raise SecurityBlockError(
                f"Kill switch engaged: defense action '{action}' blocked."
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
        error_code: str = "",
        alert: bool = False,
    ) -> None:
        if self._audit_logger is not None:
            self._audit_logger.log_audit(
                AuditEvent(
                    event_type=event_type,
                    tool_name="career_defense",
                    action_type=action_type,
                    target=target,
                    outcome=outcome,
                    reason=reason,
                    error_code=error_code,
                    actor=actor,
                )
            )
        if alert and self._event_bus is not None:
            try:
                self._event_bus.publish(
                    EventType.SECURITY_ALERT,
                    {
                        "never_list": "N8",
                        "action_type": action_type,
                        "target": target,
                        "reason": reason,
                    },
                )
            except Exception:
                pass

    def start_check(
        self,
        subject_type: str,
        subject_id: str,
        *,
        subject_label: str = "",
        master_store: Optional[MasterResumeStore] = None,
        skills: Optional[Sequence[str]] = None,
    ) -> DefenseCheck:
        """Start an interactive explain-it defense session for a project or skill."""
        self._ensure_not_killed("start_check")
        norm_type, norm_id = _normalize_subject(subject_type, subject_id)
        label = str(subject_label or "").strip() or str(subject_id).strip()
        resolved_skills: List[str] = list(skills or [])
        if master_store is not None and norm_type in {
            "project",
            "experience",
            "master_item",
        }:
            item = master_store.get_item(norm_id)
            if item is not None:
                label = item.title
                if not resolved_skills:
                    resolved_skills = list(item.skills)

        questions = _generate_questions(norm_type, label, skills=resolved_skills)
        now_iso = datetime.now(timezone.utc).isoformat()
        check = DefenseCheck(
            id=f"def_{uuid.uuid4().hex[:12]}",
            subject_type=norm_type,
            subject_id=norm_id,
            subject_label=label,
            questions=questions,
            explanation="",
            follow_up_answers={},
            status="pending",
            interview_ready=False,
            graded_by="",
            feedback="",
            graded_at=None,
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._save_check(check)
        return check

    def _save_check(self, check: DefenseCheck) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO defense_checks (
                    id, subject_type, subject_id, subject_label, questions_json,
                    explanation, follow_up_answers_json, status, interview_ready,
                    graded_by, feedback, graded_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    check.id,
                    check.subject_type,
                    check.subject_id,
                    check.subject_label,
                    json.dumps([q.to_dict() for q in check.questions]),
                    check.explanation,
                    json.dumps(check.follow_up_answers),
                    check.status,
                    1 if check.interview_ready else 0,
                    check.graded_by,
                    check.feedback,
                    check.graded_at,
                    check.created_at,
                    check.updated_at,
                ),
            )
            self._conn.commit()

    def get_check(self, check_id: str) -> Optional[DefenseCheck]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM defense_checks WHERE id = ?", (check_id,)
            ).fetchone()
        return DefenseCheck.from_row(row) if row is not None else None

    def get_latest_check(
        self, subject_type: str, subject_id: str
    ) -> Optional[DefenseCheck]:
        norm_type, norm_id = _normalize_subject(subject_type, subject_id)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM defense_checks
                WHERE subject_type = ? AND subject_id = ?
                ORDER BY updated_at DESC, created_at DESC LIMIT 1
                """,
                (norm_type, norm_id),
            ).fetchone()
        return DefenseCheck.from_row(row) if row is not None else None

    def list_checks(
        self,
        *,
        status: Optional[str] = None,
        subject_type: Optional[str] = None,
    ) -> List[DefenseCheck]:
        sql = "SELECT * FROM defense_checks WHERE 1=1"
        params: List[Any] = []
        if status:
            clean_st = str(status).strip().lower()
            if clean_st not in VALID_DEFENSE_STATUSES:
                raise ValueError(f"Invalid defense status: {status!r}")
            sql += " AND status = ?"
            params.append(clean_st)
        if subject_type:
            clean_ty = str(subject_type).strip().lower()
            sql += " AND subject_type = ?"
            params.append(clean_ty)
        sql += " ORDER BY updated_at DESC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [DefenseCheck.from_row(r) for r in rows]

    def submit_explanation(
        self,
        check_id: str,
        *,
        explanation: str,
        follow_up_answers: Optional[Dict[str, str]] = None,
    ) -> DefenseCheck:
        """Record the user's explanation & follow-up answers before grading."""
        self._ensure_not_killed("submit_explanation")
        check = self.get_check(check_id)
        if check is None:
            raise KeyError(f"DefenseCheck not found: {check_id}")
        clean_expl = str(explanation or "").strip()
        if not clean_expl:
            raise ValueError("Explanation cannot be empty")
        merged_ans = dict(check.follow_up_answers)
        for qid, ans in (follow_up_answers or {}).items():
            clean_a = str(ans or "").strip()
            if clean_a:
                merged_ans[str(qid)] = clean_a
        check.explanation = clean_expl
        check.follow_up_answers = merged_ans
        check.updated_at = datetime.now(timezone.utc).isoformat()
        self._save_check(check)
        return check

    def grade_check(
        self,
        check_id: str,
        *,
        passed: bool,
        actor: str = "user",
        user_confirmed: bool = False,
        feedback: str = "",
    ) -> DefenseCheck:
        """Persist human pass/fail verdict (N8 forbids autonomous pass)."""
        self._ensure_not_killed("grade_check")
        clean_actor = str(actor or "").strip().lower()
        if clean_actor != "user" or (passed and not bool(user_confirmed)):
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="grade_defense_check",
                target=check_id,
                outcome="blocked",
                reason="N8_USER_DEFENSE_GRADE_REQUIRED",
                actor=actor or "unknown",
                error_code="DefenseRequiredError",
                alert=True,
            )
            raise DefenseRequiredError(
                "Passing a DefenseCheck requires explicit human user confirmation "
                "(actor='user', user_confirmed=True)."
            )

        check = self.get_check(check_id)
        if check is None:
            raise KeyError(f"DefenseCheck not found: {check_id}")

        if passed:
            if not check.explanation.strip() or not check.follow_up_answers:
                self._emit_audit(
                    AuditEventType.TOOL_CALL_DENIED,
                    action_type="grade_defense_check",
                    target=check_id,
                    outcome="blocked",
                    reason="N8_EMPTY_EXPLANATION_CANNOT_PASS",
                    actor=clean_actor,
                    error_code="DefenseRequiredError",
                )
                raise DefenseRequiredError(
                    "Cannot pass a DefenseCheck without a written explanation and "
                    "follow-up answer(s)."
                )

        now_iso = datetime.now(timezone.utc).isoformat()
        check.status = "passed" if passed else "failed"
        if not passed:
            check.interview_ready = False
        check.graded_by = "user"
        check.feedback = str(feedback or "").strip()
        check.graded_at = now_iso
        check.updated_at = now_iso
        self._save_check(check)
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="grade_defense_check",
            target=check.id,
            outcome=check.status,
            reason=f"subject={check.subject_type}:{check.subject_id}",
            actor="user",
        )
        return check

    def mark_interview_ready(
        self,
        subject_type: str,
        subject_id: str,
        *,
        actor: str = "user",
        user_confirmed: bool = False,
    ) -> DefenseCheck:
        """Enforce N8: project/skill cannot become interview-ready unless passed."""
        self._ensure_not_killed("mark_interview_ready")
        norm_type, norm_id = _normalize_subject(subject_type, subject_id)
        target_key = f"{norm_type}:{norm_id}"
        clean_actor = str(actor or "").strip().lower()
        if clean_actor != "user" or not bool(user_confirmed):
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="mark_interview_ready",
                target=target_key,
                outcome="blocked",
                reason="N8_DEFENSE_CHECK_REQUIRED",
                actor=actor or "unknown",
                error_code="DefenseRequiredError",
                alert=True,
            )
            raise DefenseRequiredError(
                "N8 blocked: only an explicit user confirmation after passing an "
                "explain-it DefenseCheck can mark an item interview-ready."
            )

        check = self.get_latest_check(norm_type, norm_id)
        if (
            check is None
            or check.status != "passed"
            or check.graded_by != "user"
            or not check.explanation.strip()
        ):
            cur_status = check.status if check is not None else "missing"
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="mark_interview_ready",
                target=target_key,
                outcome="blocked",
                reason="N8_DEFENSE_CHECK_REQUIRED",
                actor="user",
                error_code="DefenseRequiredError",
                alert=True,
            )
            raise DefenseRequiredError(
                f"N8 blocked: cannot mark {target_key} as interview-ready "
                f"(defense status={cur_status!r}; passed DefenseCheck required)."
            )

        check.interview_ready = True
        check.updated_at = datetime.now(timezone.utc).isoformat()
        self._save_check(check)
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="mark_interview_ready",
            target=target_key,
            outcome="interview_ready",
            reason=f"defense_check={check.id}",
            actor="user",
        )
        return check

    def is_interview_ready(self, subject_type: str, subject_id: str) -> bool:
        """Return True ONLY when a passed & confirmed DefenseCheck exists."""
        latest = self.get_latest_check(subject_type, subject_id)
        return bool(
            latest is not None
            and latest.status == "passed"
            and latest.interview_ready is True
        )

    def get_resume_defense_flag(self, subject_type: str, subject_id: str) -> str:
        """Return 'defended' iff passed check exists, else 'not defended yet'."""
        latest = self.get_latest_check(subject_type, subject_id)
        if latest is not None and latest.status == "passed":
            return "defended"
        return "not defended yet"

    def annotate_resume_sections(
        self,
        sections: Sequence[Dict[str, Any]],
        skills_list: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Flag sections/skills cleanly ('defended' vs 'not defended yet')."""
        item_flags: Dict[str, str] = {}
        skill_flags: Dict[str, str] = {}
        not_defended: List[str] = []
        defended: List[str] = []

        for sec in sections or []:
            src_id = str(sec.get("source_item_id") or "").strip()
            itype = str(sec.get("item_type") or sec.get("section") or "project").lower()
            subj_type = itype if itype in VALID_SUBJECT_TYPES else "master_item"
            label = str(sec.get("title") or src_id)
            if src_id:
                flag = self.get_resume_defense_flag(subj_type, src_id)
                if flag != "defended" and subj_type != "project":
                    # Also check generic master_item key if graded that way.
                    alt = self.get_resume_defense_flag("master_item", src_id)
                    if alt == "defended":
                        flag = alt
                sec["defense_status"] = flag
                item_flags[src_id] = flag
                if flag == "defended":
                    defended.append(label)
                else:
                    not_defended.append(label)

        for sk in skills_list or []:
            clean_sk = str(sk or "").strip()
            if not clean_sk:
                continue
            flag = self.get_resume_defense_flag("skill", clean_sk)
            skill_flags[clean_sk] = flag
            if flag == "defended":
                defended.append(f"skill:{clean_sk}")
            else:
                not_defended.append(f"skill:{clean_sk}")

        return {
            "defended": defended,
            "not_defended_yet": not_defended,
            "item_flags": item_flags,
            "skill_flags": skill_flags,
        }


__all__ = [
    "DefenseCheck",
    "DefenseQuestion",
    "DefenseRequiredError",
    "DefenseStore",
    "VALID_DEFENSE_STATUSES",
    "VALID_SUBJECT_TYPES",
]
