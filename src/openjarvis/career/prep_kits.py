"""F23: One-page Company Assessment Prep Kits reusing TestRound & DSA stats."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union
from urllib.parse import urlparse

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.ssrf import is_private_ip
from openjarvis.security.types import AuditEvent, AuditEventType

_BLOCKED_LINK_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.google.com",
    }
)


def _validate_reference_url(url: str) -> str:
    """Validate safe HTTP(S) reference URLs (blocks javascript/file/loopback)."""
    clean = str(url or "").strip()
    if not clean:
        raise ValueError("URL cannot be empty")
    parsed = urlparse(clean)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SecurityBlockError(
            f"Unsupported URL scheme {parsed.scheme!r}: only http/https allowed."
        )
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SecurityBlockError("Invalid URL: missing host.")
    if host in _BLOCKED_LINK_HOSTS or is_private_ip(host):
        raise SecurityBlockError(f"Blocked local/private/metadata URL host: {host!r}.")
    return clean


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts or not str(ts).strip():
        return None
    dt = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def compute_countdown(
    scheduled_at: Optional[str], *, now: Optional[datetime] = None
) -> tuple[Optional[float], str]:
    """Return ``(hours_remaining, human_label)`` for an assessment timestamp."""
    target = _parse_iso(scheduled_at)
    if target is None:
        return None, "unscheduled"
    now_dt = now if now is not None else datetime.now(timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    diff_hours = (target - now_dt).total_seconds() / 3600.0
    rounded_h = round(diff_hours, 1)
    if diff_hours < 0:
        abs_h = abs(rounded_h)
        return rounded_h, f"elapsed {abs_h}h ago"
    total_mins = int((target - now_dt).total_seconds() // 60)
    days, rem_mins = divmod(total_mins, 1440)
    hours = rem_mins // 60
    if days > 0:
        return rounded_h, f"{days}d {hours}h remaining"
    return rounded_h, f"{hours}h {rem_mins % 60}m remaining"


@dataclass(slots=True)
class PrepKit:
    """One-page per-company assessment prep sheet reusing TestRound & DSA."""

    id: str
    company: str
    opportunity_id: str = ""
    round_id: str = ""
    round_name: str = ""
    test_format: str = "online"
    sections: List[str] = field(default_factory=list)
    timing_minutes: int = 90
    scheduled_at: Optional[str] = None
    countdown_hours: Optional[float] = None
    countdown_label: str = "unscheduled"
    past_question_links: List[str] = field(default_factory=list)
    weak_dsa_patterns: List[Dict[str, Any]] = field(default_factory=list)
    checklist_notes: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "company": self.company,
            "opportunity_id": self.opportunity_id,
            "round_id": self.round_id,
            "round_name": self.round_name,
            "test_format": self.test_format,
            "sections": list(self.sections),
            "timing_minutes": self.timing_minutes,
            "scheduled_at": self.scheduled_at,
            "countdown_hours": self.countdown_hours,
            "countdown_label": self.countdown_label,
            "past_question_links": list(self.past_question_links),
            "weak_dsa_patterns": list(self.weak_dsa_patterns),
            "checklist_notes": self.checklist_notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> PrepKit:
        p = json.loads(row["payload_json"] or "{}")
        return cls(
            id=str(row["id"]),
            company=str(row["company"]),
            opportunity_id=str(p.get("opportunity_id") or ""),
            round_id=str(p.get("round_id") or ""),
            round_name=str(p.get("round_name") or ""),
            test_format=str(p.get("test_format") or "online"),
            sections=[str(s) for s in p.get("sections") or []],
            timing_minutes=int(p.get("timing_minutes") or 90),
            scheduled_at=p.get("scheduled_at"),
            countdown_hours=p.get("countdown_hours"),
            countdown_label=str(p.get("countdown_label") or "unscheduled"),
            past_question_links=[str(u) for u in p.get("past_question_links") or []],
            weak_dsa_patterns=list(p.get("weak_dsa_patterns") or []),
            checklist_notes=str(p.get("checklist_notes") or ""),
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


def render_one_page_markdown(kit: PrepKit, *, now: Optional[datetime] = None) -> str:
    """Render a compact one-page company prep kit in clean Markdown."""
    _, label = compute_countdown(kit.scheduled_at, now=now)
    sec_str = ", ".join(kit.sections) if kit.sections else "TBD"
    lines = [
        f"# Prep Kit: {kit.company}",
        f"- **Round:** {kit.round_name or 'Assessment'} ({kit.test_format})",
        f"- **Timing:** {kit.timing_minutes} minutes | "
        f"**Scheduled:** {kit.scheduled_at or 'TBD'} ({label})",
        f"- **Sections:** {sec_str}",
        "",
        "## Weak DSA Patterns to Drill",
    ]
    if kit.weak_dsa_patterns:
        for pat in kit.weak_dsa_patterns:
            rate = pat.get("hint_free_rate")
            rate_str = f" (hint-free {rate}%)" if rate is not None else ""
            lines.append(
                f"- **{pat.get('pattern', 'unknown')}**{rate_str}: "
                f"{pat.get('attempts', pat.get('total', 0))} attempt(s)"
            )
    else:
        lines.append("- No weak patterns logged yet.")
    lines.append("")
    lines.append("## Syllabus & Past-Question Links")
    if kit.past_question_links:
        for url in kit.past_question_links:
            lines.append(f"- {url}")
    else:
        lines.append("- None attached yet.")
    if kit.checklist_notes:
        lines.extend(["", "## Notes", kit.checklist_notes])
    return "\n".join(lines).strip()


class PrepKitStore:
    """SQLite store building one-page company assessment prep kits."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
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
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS prep_kits (
                    id TEXT PRIMARY KEY,
                    company_key TEXT NOT NULL,
                    company TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_prep_company ON prep_kits(company_key)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks is not None and ks.is_engaged():
            raise SecurityBlockError(
                f"Kill switch engaged: prep kit action '{action}' blocked."
            )

    def build_kit(
        self,
        company: str,
        *,
        opportunity_id: str = "",
        round_id: str = "",
        tracker: Optional[Any] = None,
        dsa_engine: Optional[Any] = None,
        test_format: str = "",
        sections: Optional[Sequence[str]] = None,
        timing_minutes: int = 90,
        scheduled_at: Optional[str] = None,
        past_question_links: Optional[Sequence[str]] = None,
        checklist_notes: str = "",
        now: Optional[datetime] = None,
    ) -> PrepKit:
        """Build/persist a 1-page company prep kit reusing TestRound & DSA stats."""
        self._ensure_not_killed("build_kit")
        clean_co = str(company or "").strip()
        if not clean_co:
            raise ValueError("company cannot be empty")

        opp_id = str(opportunity_id or "").strip()
        rnd_id = str(round_id or "").strip()
        rnd_name = ""
        resolved_fmt = str(test_format or "").strip()
        resolved_secs = [str(s).strip() for s in (sections or []) if str(s).strip()]
        resolved_at = scheduled_at
        raw_links = list(past_question_links or [])

        if tracker is not None:
            opps = [
                o
                for o in tracker.list_opportunities(limit=200)
                if (not opp_id and o.company.strip().lower() == clean_co.lower())
                or o.id == opp_id
            ]
            if opps:
                opp = opps[0]
                opp_id = opp.id
                if not resolved_at and opp.deadline_at:
                    resolved_at = opp.deadline_at
                rounds = tracker.list_test_rounds(opp.id)
                picked = None
                if rnd_id:
                    picked = next((r for r in rounds if r.id == rnd_id), None)
                elif rounds:
                    picked = next(
                        (r for r in rounds if r.result not in {"cancelled", "failed"}),
                        rounds[0],
                    )
                if picked is not None:
                    rnd_id = picked.id
                    rnd_name = picked.round_name
                    if not resolved_fmt:
                        resolved_fmt = picked.mode
                    if not resolved_secs and picked.sections:
                        resolved_secs = list(picked.sections)
                    if picked.scheduled_at:
                        resolved_at = picked.scheduled_at
                    if picked.syllabus_link:
                        raw_links.insert(0, picked.syllabus_link)

        validated_links: List[str] = []
        for u in raw_links:
            clean_u = _validate_reference_url(u)
            if clean_u not in validated_links:
                validated_links.append(clean_u)

        weak_patterns: List[Dict[str, Any]] = []
        if dsa_engine is not None and hasattr(dsa_engine, "weak_patterns"):
            weak_patterns = list(dsa_engine.weak_patterns(limit=5))

        hours_rem, countdown_lbl = compute_countdown(resolved_at, now=now)
        now_dt = now if now is not None else datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        kit = PrepKit(
            id=f"kit_{uuid.uuid4().hex[:12]}",
            company=clean_co,
            opportunity_id=opp_id,
            round_id=rnd_id,
            round_name=rnd_name,
            test_format=resolved_fmt or "online",
            sections=resolved_secs,
            timing_minutes=max(10, int(timing_minutes)),
            scheduled_at=resolved_at,
            countdown_hours=hours_rem,
            countdown_label=countdown_lbl,
            past_question_links=validated_links,
            weak_dsa_patterns=weak_patterns,
            checklist_notes=str(checklist_notes or "").strip(),
            created_at=now_iso,
            updated_at=now_iso,
        )
        self._save_kit(kit)
        if self._audit_logger is not None:
            self._audit_logger.log_audit(
                AuditEvent(
                    event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                    tool_name="prep_kits",
                    action_type="build_kit",
                    target=kit.id,
                    outcome="created",
                    reason=f"company={kit.company}",
                    actor="user",
                )
            )
        return kit

    def _save_kit(self, kit: PrepKit) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO prep_kits (
                    id, company_key, company, payload_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    kit.id,
                    kit.company.strip().lower(),
                    kit.company,
                    json.dumps(kit.to_dict()),
                    kit.created_at,
                    kit.updated_at,
                ),
            )
            self._conn.commit()

    def get_kit(self, kit_id: str) -> Optional[PrepKit]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM prep_kits WHERE id = ?", (kit_id,)
            ).fetchone()
        return PrepKit.from_row(row) if row is not None else None

    def list_kits(self, *, company: Optional[str] = None) -> List[PrepKit]:
        with self._lock:
            if company:
                rows = self._conn.execute(
                    "SELECT * FROM prep_kits WHERE company_key = ? "
                    "ORDER BY updated_at DESC",
                    (company.strip().lower(),),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM prep_kits ORDER BY updated_at DESC"
                ).fetchall()
        return [PrepKit.from_row(r) for r in rows]

    def add_past_question_link(self, kit_id: str, url: str) -> PrepKit:
        self._ensure_not_killed("add_past_question_link")
        clean_u = _validate_reference_url(url)
        kit = self.get_kit(kit_id)
        if kit is None:
            raise KeyError(f"PrepKit not found: {kit_id}")
        if clean_u not in kit.past_question_links:
            kit.past_question_links.append(clean_u)
        kit.updated_at = datetime.now(timezone.utc).isoformat()
        self._save_kit(kit)
        return kit


__all__ = [
    "PrepKit",
    "PrepKitStore",
    "compute_countdown",
    "render_one_page_markdown",
]
