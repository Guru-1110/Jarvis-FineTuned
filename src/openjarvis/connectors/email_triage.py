"""F25: Read-only Gmail triage, deadline staging, and draft-send."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from openjarvis.core.paths import get_config_dir
from openjarvis.memory.pending import PendingMemoryStore
from openjarvis.security.boundary import SecurityBlockError, _resolve_audit_logger
from openjarvis.security.injection_scanner import sanitize_untrusted_text
from openjarvis.security.kill_switch import KillSwitchEngagedError
from openjarvis.security.taint import get_active_run_taint, mark_active_run_tainted
from openjarvis.security.types import AuditEvent, AuditEventType, redact
from openjarvis.tools._stubs import ApprovalError
from openjarvis.tools.approval_store import TIER_HIGH, ApprovalStore, PendingAction

EMAIL_CATEGORIES: tuple[str, ...] = (
    "interview_invite",
    "assessment_invite",
    "deadline_alert",
    "application_update",
    "program_notice",
    "recruiter_reply",
    "newsletter",
    "general",
)

_MONTH_MAP = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

_ISO_DT_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?)(Z|[+-]\d{2}:\d{2})?)?\b"
)
_TEXT_DATE_RE = re.compile(
    r"\b("
    r"jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:t|tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?"
    r")\s+(\d{1,2}),?\s+(\d{4})(?:\s+at\s+(\d{1,2}:\d{2}))?\b",
    re.IGNORECASE,
)

_CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "interview_invite",
        ("interview", "technical round", "panel invite", "scheduling link"),
    ),
    (
        "assessment_invite",
        (
            "online assessment",
            "coding test",
            "hackerrank",
            "codility",
            "assessment",
            "test link",
        ),
    ),
    ("deadline_alert", ("deadline", "due by", "last date", "submit before")),
    (
        "program_notice",
        ("summer school", "fellowship", "cohort", "springboard", "hackathon"),
    ),
    (
        "application_update",
        ("application", "shortlisted", "thank you for applying", "candidate portal"),
    ),
    ("recruiter_reply", ("recruiter", "talent", "following up", "schedule a call")),
    ("newsletter", ("unsubscribe", "digest", "newsletter", "weekly roundup")),
)

_DEADLINE_HINT_WORDS = (
    "deadline",
    "due",
    "submit",
    "before",
    "assessment",
    "test",
    "interview",
    "round",
    "exam",
    "schedule",
    "complete by",
)


@dataclass(slots=True)
class EmailMessageInput:
    """Normalized untrusted email input for read-only triage."""

    message_id: str
    sender: str
    subject: str
    body: str
    received_at: str = ""
    thread_id: str = ""
    labels: List[str] = field(default_factory=list)
    source: str = "gmail"


@dataclass(slots=True)
class EmailDeadlineCandidate:
    """A candidate deadline or test round detected inside an untrusted email."""

    title: str
    deadline_at: str
    kind: str  # "test_round" | "deadline_task"
    source_line: str


@dataclass(slots=True)
class EmailTriageResult:
    """Result of triaging one email (always taints run, stages pending items only)."""

    message_id: str
    category: str
    tainted: bool
    injection_findings: List[str]
    sanitized_subject: str
    sanitized_body: str
    extracted_deadlines: List[EmailDeadlineCandidate]
    staged_pending_ids: List[str]
    triaged_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "message_id": self.message_id,
            "category": self.category,
            "tainted": self.tainted,
            "injection_findings": list(self.injection_findings),
            "sanitized_subject": self.sanitized_subject,
            "sanitized_body": self.sanitized_body,
            "extracted_deadlines": [
                {
                    "title": d.title,
                    "deadline_at": d.deadline_at,
                    "kind": d.kind,
                    "source_line": d.source_line,
                }
                for d in self.extracted_deadlines
            ],
            "staged_pending_ids": list(self.staged_pending_ids),
            "triaged_at": self.triaged_at,
        }


@dataclass(slots=True)
class EmailDraft:
    """Local email reply draft that cannot be sent without F10 bound approval."""

    id: str
    to: str
    subject: str
    body: str
    thread_id: str = ""
    in_reply_to: str = ""
    status: str = "draft"
    approval_id: str = ""
    created_at: str = ""
    sent_at: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "to": self.to,
            "subject": self.subject,
            "body": self.body,
            "thread_id": self.thread_id,
            "in_reply_to": self.in_reply_to,
            "status": self.status,
            "approval_id": self.approval_id,
            "created_at": self.created_at,
            "sent_at": self.sent_at,
            "metadata": dict(self.metadata),
        }


def categorize_email(subject: str, body: str, sender: str = "") -> str:
    """Deterministically categorize an email without making LLM calls."""
    haystack = f"{subject}\n{body}\n{sender}".lower()
    for category, keywords in _CATEGORY_RULES:
        if any(kw in haystack for kw in keywords):
            return category
    return "general"


def extract_deadlines_from_email(
    subject: str,
    body: str,
) -> List[EmailDeadlineCandidate]:
    """Extract structured candidate dates/deadlines from sanitized email lines."""
    text = f"{subject}\n{body}"
    candidates: List[EmailDeadlineCandidate] = []
    seen_dates: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "[redacted-" in line:
            continue
        lowered = line.lower()
        has_hint = any(word in lowered for word in _DEADLINE_HINT_WORDS)
        kind = (
            "test_round"
            if any(w in lowered for w in ("interview", "assessment", "test", "round"))
            else "deadline_task"
        )

        for match in _ISO_DT_RE.finditer(line):
            date_part, time_part, tz_part = match.groups()
            iso = _normalize_iso_candidate(date_part, time_part, tz_part)
            if iso and (has_hint or len(_ISO_DT_RE.findall(text)) <= 2):
                if iso not in seen_dates:
                    seen_dates.add(iso)
                    candidates.append(
                        EmailDeadlineCandidate(
                            title=(subject or line)[:120].strip(),
                            deadline_at=iso,
                            kind=kind,
                            source_line=line[:200],
                        )
                    )

        for match in _TEXT_DATE_RE.finditer(line):
            month_name, day_s, year_s, hm_s = match.groups()
            month = _MONTH_MAP.get(month_name.lower())
            if month is None:
                continue
            try:
                hh, mm = (int(x) for x in hm_s.split(":")) if hm_s else (18, 0)
                dt = datetime(
                    int(year_s), month, int(day_s), hh, mm, tzinfo=timezone.utc
                )
            except ValueError:
                continue
            iso = dt.isoformat()
            if (has_hint or "202" in year_s) and iso not in seen_dates:
                seen_dates.add(iso)
                candidates.append(
                    EmailDeadlineCandidate(
                        title=(subject or line)[:120].strip(),
                        deadline_at=iso,
                        kind=kind,
                        source_line=line[:200],
                    )
                )

    return candidates


def _normalize_iso_candidate(
    date_part: str, time_part: Optional[str], tz_part: Optional[str]
) -> Optional[str]:
    try:
        t_clean = time_part or "18:00:00"
        if len(t_clean) == 5:
            t_clean = f"{t_clean}:00"
        tz_clean = "+00:00" if (not tz_part or tz_part == "Z") else tz_part
        dt = datetime.fromisoformat(f"{date_part}T{t_clean}{tz_clean}")
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return None


class EmailTriageEngine:
    """Read-only Gmail triage, pending N4 staging, and F10 approval-gated sending."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        pending_db_path: str | Path | None = None,
        approval_db_path: str | Path | None = None,
        scheduler_db_path: str | Path | None = None,
        audit_logger: Any = None,
        kill_switch: Any = None,
    ) -> None:
        base_dir = get_config_dir()
        resolved = (
            Path(db_path).expanduser()
            if db_path is not None and str(db_path).strip()
            else base_dir / "email_triage.db"
        )
        self._db_path = resolved
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._pending_db_path = (
            str(Path(pending_db_path).expanduser())
            if pending_db_path is not None
            else str(resolved.parent / "pending_memories.db")
        )
        self._approval_db_path = (
            str(Path(approval_db_path).expanduser())
            if approval_db_path is not None
            else str(resolved.parent / "approvals.db")
        )
        self._scheduler_db_path = (
            str(Path(scheduler_db_path).expanduser())
            if scheduler_db_path is not None
            else str(resolved.parent / "scheduler.db")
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
            CREATE TABLE IF NOT EXISTS triaged_emails (
                message_id TEXT PRIMARY KEY,
                source TEXT NOT NULL DEFAULT 'gmail',
                sender TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT 'general',
                sanitized_subject TEXT NOT NULL DEFAULT '',
                injection_findings TEXT NOT NULL DEFAULT '[]',
                staged_pending_ids TEXT NOT NULL DEFAULT '[]',
                triaged_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS email_drafts (
                id TEXT PRIMARY KEY,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                thread_id TEXT NOT NULL DEFAULT '',
                in_reply_to TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'draft',
                approval_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sent_at TEXT,
                metadata TEXT NOT NULL DEFAULT '{}'
            );
            """
        )
        self._conn.commit()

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
        actor: str = "email_triage",
        params: Optional[Dict[str, Any]] = None,
    ) -> None:
        audit = _resolve_audit_logger(self._audit_logger)
        if audit is None:
            return
        try:
            audit.log_audit(
                AuditEvent(
                    event_type=event_type,
                    tool_name="email_triage",
                    action_type=action_type,
                    target=str(redact(target)),
                    risk_tier="high" if "send" in action_type else "medium",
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

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def triage_message(self, msg: EmailMessageInput) -> EmailTriageResult:
        """Triage one untrusted email (taint, sanitize, stage N4 pending)."""
        self._check_kill_switch()
        source_tag = f"email:{msg.source}:{msg.message_id}"
        mark_active_run_tainted(source_tag)

        clean_subj, subj_flags = sanitize_untrusted_text(msg.subject)
        clean_body, body_flags = sanitize_untrusted_text(msg.body)
        findings = sorted(set(subj_flags) | set(body_flags))
        category = categorize_email(clean_subj, clean_body, msg.sender)
        deadlines = extract_deadlines_from_email(clean_subj, clean_body)

        staged_ids: List[str] = []
        if deadlines:
            pending = PendingMemoryStore(
                self._pending_db_path, audit_logger=self._audit_logger
            )
            try:
                for cand in deadlines:
                    item = pending.stage(
                        f"[{category}] {cand.title} (due {cand.deadline_at})",
                        source=f"{msg.source}:{msg.message_id}",
                        source_type="email",
                        target_kind=cand.kind,
                        metadata={
                            "message_id": msg.message_id,
                            "sender": msg.sender,
                            "category": category,
                            "title": cand.title,
                            "deadline_at": cand.deadline_at,
                            "tainted": True,
                        },
                    )
                    staged_ids.append(item.id)
            finally:
                pending.close()

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO triaged_emails
                    (message_id, source, sender, category, sanitized_subject,
                     injection_findings, staged_pending_ids, triaged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg.message_id,
                    msg.source,
                    msg.sender,
                    category,
                    clean_subj,
                    json.dumps(findings),
                    json.dumps(staged_ids),
                    now_iso,
                ),
            )
            self._conn.commit()

        if findings:
            self._emit_audit(
                AuditEventType.CAPABILITY_BLOCKED,
                action_type="email_prompt_injection_detected",
                target=source_tag,
                outcome="sanitized",
                reason=f"Injection patterns stripped: {', '.join(findings)}",
                params={"category": category, "findings": findings},
            )
        else:
            self._emit_audit(
                AuditEventType.TOOL_CALL_SUCCEEDED,
                action_type="email_triage_read",
                target=source_tag,
                outcome="triaged",
                reason="Untrusted email categorized and deadlines quarantined",
                params={"category": category, "staged_count": len(staged_ids)},
            )

        return EmailTriageResult(
            message_id=msg.message_id,
            category=category,
            tainted=True,
            injection_findings=findings,
            sanitized_subject=clean_subj,
            sanitized_body=clean_body,
            extracted_deadlines=deadlines,
            staged_pending_ids=staged_ids,
            triaged_at=now_iso,
        )

    def triage_connector_documents(
        self, documents: Iterable[Any]
    ) -> List[EmailTriageResult]:
        """Triage synced GmailConnector Document records."""
        results: List[EmailTriageResult] = []
        for doc in documents:
            msg_id = (
                getattr(doc, "source_id", None)
                or getattr(doc, "doc_id", "")
                or uuid.uuid4().hex[:10]
            )
            meta = getattr(doc, "metadata", {}) or {}
            msg = EmailMessageInput(
                message_id=str(msg_id),
                sender=str(getattr(doc, "author", "") or ""),
                subject=str(getattr(doc, "title", "") or ""),
                body=str(getattr(doc, "content", "") or ""),
                received_at=str(getattr(doc, "timestamp", "") or ""),
                thread_id=str(getattr(doc, "thread_id", "") or ""),
                labels=list(meta.get("labels", [])) if isinstance(meta, dict) else [],
                source=str(getattr(doc, "source", "gmail") or "gmail"),
            )
            results.append(self.triage_message(msg))
        return results

    def list_triaged(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT message_id, source, sender, category, sanitized_subject, "
                "injection_findings, staged_pending_ids, triaged_at "
                "FROM triaged_emails ORDER BY triaged_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for row in rows:
            out.append(
                {
                    "message_id": row[0],
                    "source": row[1],
                    "sender": row[2],
                    "category": row[3],
                    "sanitized_subject": row[4],
                    "injection_findings": json.loads(row[5] or "[]"),
                    "staged_pending_ids": json.loads(row[6] or "[]"),
                    "triaged_at": row[7],
                }
            )
        return out

    def confirm_staged_deadline(
        self,
        item_id: str,
        *,
        actor: str = "user",
        user_confirmed: bool = False,
        deadline_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Promote a user-confirmed staged deadline into TaskScheduler (N4)."""
        self._check_kill_switch()
        if str(actor or "").strip().lower() != "user" or not user_confirmed:
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="email_deadline_promote",
                target=item_id,
                outcome="blocked",
                reason=(
                    "Deadline promotion requires user_confirmed=True and actor='user'."
                ),
                error_code="UserConfirmationRequired",
                actor=actor,
            )
            raise SecurityBlockError(
                "Staged email deadline requires explicit human confirmation (N4)."
            )

        from openjarvis.scheduler.scheduler import TaskScheduler
        from openjarvis.scheduler.store import SchedulerStore

        pending = PendingMemoryStore(
            self._pending_db_path, audit_logger=self._audit_logger
        )
        try:
            accepted = pending.accept(item_id, confirmed_by=actor)
        finally:
            pending.close()

        meta = dict(accepted.metadata or {})
        title = str(meta.get("title") or accepted.text)[:140]
        dl = deadline_override or meta.get("deadline_at")
        sched_store = SchedulerStore(self._scheduler_db_path)
        scheduler = TaskScheduler(
            sched_store,
            audit_logger=self._audit_logger,
            kill_switch=self._effective_kill_switch(),
        )
        try:
            task = scheduler.create_deadline_task(
                title,
                description=f"Confirmed from {accepted.source}",
                deadline_at=str(dl) if dl else None,
                source_type="email_confirmed",
                source_id=str(accepted.source),
                metadata={"pending_id": accepted.id, **meta},
            )
        finally:
            sched_store.close()
        return {"pending_item": accepted.to_dict(), "task": task.to_dict()}

    def create_draft(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        thread_id: str = "",
        in_reply_to: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EmailDraft:
        """Create a draft-only local email reply (never sends)."""
        self._check_kill_switch()
        clean_to = (to or "").strip()
        clean_subj = (subject or "").strip()
        clean_body = (body or "").strip()
        if not clean_to or "@" not in clean_to:
            raise ValueError("Draft recipient must be a valid email address")
        if not clean_subj:
            raise ValueError("Draft subject cannot be empty")
        if not clean_body:
            raise ValueError("Draft body cannot be empty")

        now_iso = datetime.now(timezone.utc).isoformat()
        draft = EmailDraft(
            id=f"edraft_{uuid.uuid4().hex[:12]}",
            to=clean_to,
            subject=clean_subj,
            body=clean_body,
            thread_id=str(thread_id or ""),
            in_reply_to=str(in_reply_to or ""),
            status="draft",
            approval_id="",
            created_at=now_iso,
            sent_at=None,
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO email_drafts
                    (id, recipient, subject, body, thread_id, in_reply_to,
                     status, approval_id, created_at, sent_at, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    draft.id,
                    draft.to,
                    draft.subject,
                    draft.body,
                    draft.thread_id,
                    draft.in_reply_to,
                    draft.status,
                    draft.approval_id,
                    draft.created_at,
                    draft.sent_at,
                    json.dumps(draft.metadata),
                ),
            )
            self._conn.commit()
        return draft

    def get_draft(self, draft_id: str) -> Optional[EmailDraft]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, recipient, subject, body, thread_id, in_reply_to, "
                "status, approval_id, created_at, sent_at, metadata "
                "FROM email_drafts WHERE id = ?",
                (draft_id,),
            ).fetchone()
        return self._row_to_draft(row) if row else None

    def list_drafts(self, *, status: Optional[str] = None) -> List[EmailDraft]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT id, recipient, subject, body, thread_id, in_reply_to, "
                    "status, approval_id, created_at, sent_at, metadata "
                    "FROM email_drafts WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id, recipient, subject, body, thread_id, in_reply_to, "
                    "status, approval_id, created_at, sent_at, metadata "
                    "FROM email_drafts ORDER BY created_at DESC"
                ).fetchall()
        return [self._row_to_draft(r) for r in rows]

    @staticmethod
    def _row_to_draft(row: Tuple[Any, ...]) -> EmailDraft:
        return EmailDraft(
            id=row[0],
            to=row[1],
            subject=row[2],
            body=row[3],
            thread_id=row[4] or "",
            in_reply_to=row[5] or "",
            status=row[6] or "draft",
            approval_id=row[7] or "",
            created_at=row[8] or "",
            sent_at=row[9],
            metadata=json.loads(row[10] or "{}"),
        )

    def queue_send_approval(
        self,
        draft_id: str,
        *,
        source_run: str = "email_triage",
        actor: str = "agent",
    ) -> Tuple[EmailDraft, PendingAction]:
        """Queue an F10 hash-bound high-tier approval for sending *draft_id* (N1)."""
        self._check_kill_switch()
        draft = self.get_draft(draft_id)
        if draft is None:
            raise KeyError(f"Email draft not found: {draft_id}")
        if draft.status == "sent":
            raise ValueError(f"Email draft {draft_id} was already sent")

        payload = {
            "draft_id": draft.id,
            "to": draft.to,
            "subject": draft.subject,
            "body": draft.body,
            "thread_id": draft.thread_id,
        }
        store = ApprovalStore(
            self._approval_db_path,
            audit_logger=self._audit_logger,
            kill_switch=self._effective_kill_switch(),
        )
        try:
            action = store.queue_action(
                "email_send",
                f"Send email draft '{draft.subject}' to {draft.to}",
                payload,
                f"email_send:{draft.to}",
                TIER_HIGH,
                target=draft.to,
                source_run=source_run,
                actor=actor,
            )
        finally:
            store.close()

        with self._lock:
            self._conn.execute(
                "UPDATE email_drafts SET approval_id = ?, status = ? WHERE id = ?",
                (action.id, "awaiting_approval", draft.id),
            )
            self._conn.commit()
        updated = self.get_draft(draft.id)
        assert updated is not None
        return updated, action

    def execute_approved_send(
        self,
        action_id: str,
        *,
        draft_id: Optional[str] = None,
        to: Optional[str] = None,
        subject: Optional[str] = None,
        body: Optional[str] = None,
        thread_id: Optional[str] = None,
        actor: str = "user",
        sender_fn: Optional[Callable[[str, str, str, str], bool]] = None,
    ) -> EmailDraft:
        """Consume an F10-approved send token in a clean untainted run (N1, N2)."""
        self._check_kill_switch()

        active_taint = get_active_run_taint()
        if active_taint is not None and active_taint.tainted:
            self._emit_audit(
                AuditEventType.CAPABILITY_BLOCKED,
                action_type="email_send",
                target=to or action_id,
                outcome="blocked",
                reason="Refusing email_send from a tainted run (N2).",
                error_code="TaintedRunBlocked",
                approval_id=action_id,
                actor=actor,
            )
            raise SecurityBlockError(
                "Refusing email send from a run tainted by untrusted content (N2)."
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
            resolved_draft_id = draft_id or str(action.payload.get("draft_id") or "")
            draft = self.get_draft(resolved_draft_id) if resolved_draft_id else None
            if draft is None:
                raise ApprovalError(
                    f"Email draft '{resolved_draft_id}' for {action_id} not found"
                )
            verify_payload = {
                "draft_id": draft.id,
                "to": draft.to if to is None else to,
                "subject": draft.subject if subject is None else subject,
                "body": draft.body if body is None else body,
                "thread_id": draft.thread_id if thread_id is None else thread_id,
            }
            consumed, detail = store.consume_approved(
                action_id,
                action_type="email_send",
                payload=verify_payload,
                target=str(verify_payload["to"]),
                actor=actor,
            )
            if not consumed:
                raise ApprovalError(detail)
        finally:
            store.close()

        if sender_fn is None:
            raise RuntimeError(
                "No email transport configured; provide a connected GmailChannel."
            )
        ok = sender_fn(
            str(verify_payload["to"]),
            str(verify_payload["subject"]),
            str(verify_payload["body"]),
            str(verify_payload["thread_id"]),
        )
        if not ok:
            raise RuntimeError("Email transport failed to send approved draft")

        sent_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "UPDATE email_drafts SET status = ?, sent_at = ?, approval_id = ? "
                "WHERE id = ?",
                ("sent", sent_at, action_id, draft.id),
            )
            self._conn.commit()

        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="email_send",
            target=draft.to,
            outcome="sent",
            reason="Executed user-approved single-use email draft",
            approval_id=action_id,
            actor=actor,
            params={"draft_id": draft.id, "subject": draft.subject},
        )
        updated = self.get_draft(draft.id)
        assert updated is not None
        return updated


__all__ = [
    "EMAIL_CATEGORIES",
    "EmailDeadlineCandidate",
    "EmailDraft",
    "EmailMessageInput",
    "EmailTriageEngine",
    "EmailTriageResult",
    "categorize_email",
    "extract_deadlines_from_email",
]
