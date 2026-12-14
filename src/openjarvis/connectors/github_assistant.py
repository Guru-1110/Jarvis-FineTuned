"""F27: GitHub Assistant — N2 tainted read/triage & F10-gated comment writes."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.injection_scanner import sanitize_untrusted_text
from openjarvis.security.kill_switch import KillSwitchEngagedError, get_kill_switch
from openjarvis.security.path_guard import check_path_allowed
from openjarvis.security.taint import get_active_run_taint, mark_active_run_tainted
from openjarvis.security.types import AuditEvent, AuditEventType
from openjarvis.tools._paths import resolve_path_policy
from openjarvis.tools._stubs import ApprovalError
from openjarvis.tools.approval_store import ApprovalStore, PendingAction

CommentPoster = Callable[[str, str, int, str], Dict[str, Any]]


def _categorize_github_item(reason: str, kind: str, title: str, body: str) -> str:
    combined = f"{reason} {kind} {title} {body}".lower()
    if "review_requested" in combined or "review" in reason.lower():
        return "review_requested"
    if "ci" in combined or "workflow" in combined or "failed" in combined:
        return "ci_failure"
    if "mention" in combined or "@" in title:
        return "mention"
    if "pull" in kind.lower() or "pr" == kind.lower():
        return "pull_request"
    if "release" in kind.lower():
        return "release"
    return "issue"


@dataclass(slots=True)
class GitHubItemSummary:
    """Sanitized summary of an untrusted GitHub issue, PR, or notification."""

    id: str
    repo: str
    kind: str
    number: int
    title: str
    body_sanitized: str
    category: str
    author: str = ""
    url: str = ""
    tainted: bool = True
    injection_detected: bool = False
    injection_patterns: List[str] = field(default_factory=list)
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "repo": self.repo,
            "kind": self.kind,
            "number": self.number,
            "title": self.title,
            "body_sanitized": self.body_sanitized,
            "category": self.category,
            "author": self.author,
            "url": self.url,
            "tainted": self.tainted,
            "injection_detected": self.injection_detected,
            "injection_patterns": list(self.injection_patterns),
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class GitHubCommentDraft:
    """Local GitHub reply draft staged before F10 single-use approval."""

    id: str
    repo: str
    target_type: str
    target_number: int
    body: str
    status: str = "draft"
    approval_id: str = ""
    created_at: str = ""
    posted_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "repo": self.repo,
            "target_type": self.target_type,
            "target_number": self.target_number,
            "body": self.body,
            "status": self.status,
            "approval_id": self.approval_id,
            "created_at": self.created_at,
            "posted_at": self.posted_at,
        }


class GitHubAssistant:
    """Read-first GitHub triage, workspace git status & F10-gated comment assistant."""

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
            else (get_config_dir() / "github_assistant.db")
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
                CREATE TABLE IF NOT EXISTS github_items (
                    id                 TEXT PRIMARY KEY,
                    repo               TEXT NOT NULL,
                    kind               TEXT NOT NULL,
                    number             INTEGER NOT NULL DEFAULT 0,
                    title              TEXT NOT NULL,
                    body_sanitized     TEXT NOT NULL,
                    category           TEXT NOT NULL,
                    author             TEXT NOT NULL DEFAULT '',
                    url                TEXT NOT NULL DEFAULT '',
                    tainted            INTEGER NOT NULL DEFAULT 1,
                    injection_detected INTEGER NOT NULL DEFAULT 0,
                    injection_patterns TEXT NOT NULL DEFAULT '[]',
                    created_at         TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS github_drafts (
                    id            TEXT PRIMARY KEY,
                    repo          TEXT NOT NULL,
                    target_type   TEXT NOT NULL,
                    target_number INTEGER NOT NULL,
                    body          TEXT NOT NULL,
                    status        TEXT NOT NULL DEFAULT 'draft',
                    approval_id   TEXT NOT NULL DEFAULT '',
                    created_at    TEXT NOT NULL,
                    posted_at     TEXT
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
        if self._owns_approval_store:
            self._approval_store.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks.is_engaged():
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
                    tool_name="github_assistant",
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
    def _row_to_item(row: sqlite3.Row) -> GitHubItemSummary:
        return GitHubItemSummary(
            id=str(row["id"]),
            repo=str(row["repo"]),
            kind=str(row["kind"]),
            number=int(row["number"]),
            title=str(row["title"]),
            body_sanitized=str(row["body_sanitized"]),
            category=str(row["category"]),
            author=str(row["author"]),
            url=str(row["url"]),
            tainted=bool(row["tainted"]),
            injection_detected=bool(row["injection_detected"]),
            injection_patterns=json.loads(row["injection_patterns"] or "[]"),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _row_to_draft(row: sqlite3.Row) -> GitHubCommentDraft:
        return GitHubCommentDraft(
            id=str(row["id"]),
            repo=str(row["repo"]),
            target_type=str(row["target_type"]),
            target_number=int(row["target_number"]),
            body=str(row["body"]),
            status=str(row["status"]),
            approval_id=str(row["approval_id"]),
            created_at=str(row["created_at"]),
            posted_at=row["posted_at"],
        )

    def summarize_items(
        self,
        items: Sequence[Dict[str, Any]],
        *,
        default_repo: str = "",
    ) -> List[GitHubItemSummary]:
        """Sanitize & categorize untrusted GitHub notifications, issues, or PRs (N2)."""
        self._ensure_not_killed("github_summarize")
        # N2: ingesting untrusted GitHub comments/issues taints the active run.
        mark_active_run_tainted(f"github:{default_repo or 'feed'}")

        results: List[GitHubItemSummary] = []
        now_iso = datetime.now(timezone.utc).isoformat()
        for raw in items:
            repo = str(raw.get("repo") or default_repo or "unknown/repo").strip()
            kind = str(raw.get("kind") or "notification").strip().lower()
            number = int(raw.get("number") or 0)
            clean_title, f1 = sanitize_untrusted_text(str(raw.get("title") or ""))
            clean_body, f2 = sanitize_untrusted_text(str(raw.get("body") or ""))
            patterns = list(dict.fromkeys([*f1, *f2]))
            reason = str(raw.get("reason") or "")
            category = _categorize_github_item(reason, kind, clean_title, clean_body)
            item_id = str(raw.get("id") or f"gh_{uuid.uuid4().hex[:12]}")
            with self._lock:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO github_items (
                        id, repo, kind, number, title, body_sanitized,
                        category, author, url, tainted,
                        injection_detected, injection_patterns, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        item_id,
                        repo,
                        kind,
                        number,
                        clean_title,
                        clean_body,
                        category,
                        str(raw.get("author") or ""),
                        str(raw.get("url") or ""),
                        int(bool(patterns)),
                        json.dumps(patterns),
                        now_iso,
                    ),
                )
                self._conn.commit()
                row = self._conn.execute(
                    "SELECT * FROM github_items WHERE id = ?", (item_id,)
                ).fetchone()
            results.append(self._row_to_item(row))
        return results

    def list_items(self, *, limit: int = 50) -> List[GitHubItemSummary]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM github_items ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [self._row_to_item(r) for r in rows]

    def create_comment_draft(
        self,
        repo: str,
        target_number: int,
        body: str,
        *,
        target_type: str = "issue",
    ) -> GitHubCommentDraft:
        """Save a GitHub comment draft locally without posting (N1)."""
        self._ensure_not_killed("github_draft")
        clean_repo = str(repo or "").strip()
        clean_body = str(body or "").strip()
        if not clean_repo or not clean_body or int(target_number) <= 0:
            raise ValueError("repo, positive target_number, and body are required")
        draft_id = f"ghdraft_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO github_drafts (
                    id, repo, target_type, target_number, body,
                    status, approval_id, created_at, posted_at
                )
                VALUES (?, ?, ?, ?, ?, 'draft', '', ?, NULL)
                """,
                (
                    draft_id,
                    clean_repo,
                    str(target_type or "issue").strip().lower(),
                    int(target_number),
                    clean_body,
                    now_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM github_drafts WHERE id = ?", (draft_id,)
            ).fetchone()
        return self._row_to_draft(row)

    def list_drafts(self) -> List[GitHubCommentDraft]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM github_drafts ORDER BY created_at DESC"
            ).fetchall()
        return [self._row_to_draft(r) for r in rows]

    @staticmethod
    def _approval_payload(draft: GitHubCommentDraft) -> Dict[str, Any]:
        return {
            "draft_id": draft.id,
            "repo": draft.repo,
            "target_type": draft.target_type,
            "target_number": draft.target_number,
            "body": draft.body,
        }

    def queue_comment_approval(
        self,
        draft_id: str,
        *,
        source_run: str = "",
        expires_in_seconds: float = 900.0,
        actor: str = "user",
    ) -> Tuple[GitHubCommentDraft, PendingAction]:
        """Queue an F10 SHA-256 bound approval request for posting a comment."""
        self._ensure_not_killed("github_queue_comment")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM github_drafts WHERE id = ?",
                (str(draft_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown GitHub draft id: {draft_id}")
            draft = self._row_to_draft(row)

        target = f"{draft.repo}#{draft.target_number}"
        action = self._approval_store.queue_action(
            action_type="github_comment",
            description=f"Post GitHub comment on {target}",
            payload=self._approval_payload(draft),
            permission_key="external:github_comment",
            tier="high",
            target=target,
            source_run=source_run,
            ttl_seconds=int(expires_in_seconds),
            actor=actor,
        )
        with self._lock:
            self._conn.execute(
                "UPDATE github_drafts SET status = 'pending_approval', "
                "approval_id = ? WHERE id = ?",
                (action.id, draft.id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM github_drafts WHERE id = ?", (draft.id,)
            ).fetchone()
        return self._row_to_draft(updated), action

    def execute_approved_comment(
        self,
        draft_id: str,
        approval_id: str,
        *,
        body_override: Optional[str] = None,
        actor: str = "user",
        poster: Optional[CommentPoster] = None,
    ) -> Dict[str, Any]:
        """Post an approved GitHub comment after N2, F12, and F10 checks."""
        self._ensure_not_killed("github_execute_comment")
        taint = get_active_run_taint()
        if taint is not None and taint.tainted:
            self._emit_audit(
                event_type=AuditEventType.CAPABILITY_BLOCKED,
                action_type="github_comment",
                target=str(draft_id),
                outcome="blocked",
                reason="tainted_run_cannot_execute_github_write",
                actor=actor,
            )
            raise SecurityBlockError("Blocked github_comment during tainted run (N2).")

        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM github_drafts WHERE id = ?",
                (str(draft_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown GitHub draft id: {draft_id}")
            draft = self._row_to_draft(row)

        payload = self._approval_payload(draft)
        if body_override is not None:
            payload["body"] = str(body_override)
        target = f"{draft.repo}#{draft.target_number}"
        ok, msg = self._approval_store.consume_approved(
            approval_id,
            action_type="github_comment",
            payload=payload,
            target=target,
            actor=actor,
        )
        if not ok:
            raise ApprovalError(msg)

        delivery: Dict[str, Any] = {"mode": "local_stub"}
        if poster is not None:
            delivery = dict(
                poster(draft.repo, draft.target_type, draft.target_number, draft.body)
                or {"mode": "poster"}
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "UPDATE github_drafts SET status = 'posted', "
                "posted_at = ? WHERE id = ?",
                (now_iso, draft.id),
            )
            self._conn.commit()

        self._emit_audit(
            event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="github_comment",
            target=target,
            outcome="allowed",
            actor=actor,
        )
        return {
            "status": "posted",
            "draft_id": draft.id,
            "approval_id": approval_id,
            "target": target,
            "posted_at": now_iso,
            "delivery": delivery,
        }

    def inspect_workspace_repo(
        self,
        repo_path: Union[str, Path],
        *,
        allowed_dirs: Optional[List[str]] = None,
        allow_unrestricted_paths: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Read-only git status for an allowlisted workspace repository (FIX-3)."""
        self._ensure_not_killed("github_repo_status")
        dirs, unrestricted = resolve_path_policy(allowed_dirs, allow_unrestricted_paths)
        if err := check_path_allowed(repo_path, dirs, allow_unrestricted=unrestricted):
            raise SecurityBlockError(err)

        target_dir = Path(repo_path).expanduser().resolve()
        if not target_dir.is_dir():
            raise FileNotFoundError(f"Repository path not found: {target_dir}")

        branch_proc = subprocess.run(
            ["git", "-C", str(target_dir), "branch", "--show-current"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        status_proc = subprocess.run(
            ["git", "-C", str(target_dir), "status", "--short"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return {
            "repo_path": str(target_dir),
            "is_git_repo": branch_proc.returncode == 0 and status_proc.returncode == 0,
            "branch": branch_proc.stdout.strip(),
            "dirty_files": [
                line for line in status_proc.stdout.splitlines() if line.strip()
            ],
        }
