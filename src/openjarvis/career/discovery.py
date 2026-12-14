"""F27: Sanctioned job/opportunity discovery with SSRF, robots.txt & N2 tainting."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from openjarvis.career.tracker import CareerTrackerStore
from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.injection_scanner import sanitize_untrusted_text
from openjarvis.security.kill_switch import KillSwitchEngagedError, get_kill_switch
from openjarvis.security.ssrf import check_ssrf
from openjarvis.security.taint import mark_active_run_tainted
from openjarvis.security.types import AuditEvent, AuditEventType

VALID_SOURCE_TYPES: Tuple[str, ...] = ("rss", "json", "html", "github_jobs", "manual")
VALID_DISCOVERY_STATUSES: Tuple[str, ...] = (
    "pending_review",
    "promoted",
    "dismissed",
)

RobotsFetcher = Callable[[str], str]
FeedFetcher = Callable[[str], List[Dict[str, Any]]]


def validate_source_url(url: str) -> str:
    """Validate URL scheme (http/https) and SSRF boundary (fail closed)."""
    clean = str(url or "").strip()
    if not clean:
        raise ValueError("Source URL must not be empty")
    parsed = urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        raise SecurityBlockError(f"Blocked unsafe URL scheme or host: {clean!r}")
    ssrf_err = check_ssrf(clean)
    if ssrf_err:
        raise SecurityBlockError(f"SSRF check blocked URL {clean!r}: {ssrf_err}")
    return clean


def parse_robots_rules(
    robots_text: str, user_agent: str = "OpenJarvis"
) -> Tuple[List[str], List[str]]:
    """Parse matching ``Allow`` and ``Disallow`` path prefixes from robots.txt."""
    ua_lower = str(user_agent or "OpenJarvis").strip().lower()
    groups: List[Tuple[List[str], List[str], List[str]]] = []
    cur_agents: List[str] = []
    cur_allows: List[str] = []
    cur_disallows: List[str] = []
    saw_rule = False

    for raw_line in str(robots_text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, val = line.partition(":")
        k = key.strip().lower()
        v = val.strip()
        if k == "user-agent":
            if saw_rule and cur_agents:
                groups.append((cur_agents, cur_allows, cur_disallows))
                cur_agents, cur_allows, cur_disallows = [], [], []
                saw_rule = False
            if v:
                cur_agents.append(v.lower())
        elif k == "allow":
            saw_rule = True
            if v:
                cur_allows.append(v)
        elif k == "disallow":
            saw_rule = True
            if v:
                cur_disallows.append(v)

    if cur_agents:
        groups.append((cur_agents, cur_allows, cur_disallows))

    specific_allows: List[str] = []
    specific_disallows: List[str] = []
    wildcard_allows: List[str] = []
    wildcard_disallows: List[str] = []

    for agents, allows, disallows in groups:
        if any(ua_lower.startswith(a) or a == ua_lower for a in agents if a != "*"):
            specific_allows.extend(allows)
            specific_disallows.extend(disallows)
        elif "*" in agents:
            wildcard_allows.extend(allows)
            wildcard_disallows.extend(disallows)

    if specific_allows or specific_disallows:
        return specific_allows, specific_disallows
    return wildcard_allows, wildcard_disallows


def is_url_allowed_by_robots(
    url: str,
    robots_text: str,
    *,
    user_agent: str = "OpenJarvis",
) -> bool:
    """Return True if *url* path is permitted by *robots_text* rules."""
    if not str(robots_text or "").strip():
        return True
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    allows, disallows = parse_robots_rules(robots_text, user_agent=user_agent)

    def _longest_match(patterns: Sequence[str]) -> int:
        best = -1
        for pat in patterns:
            clean = pat.strip()
            if not clean:
                continue
            anchored_end = clean.endswith("$")
            prefix = clean[:-1] if anchored_end else clean
            prefix_no_star = prefix.rstrip("*")
            matched = (
                path == prefix_no_star
                if anchored_end
                else path.startswith(prefix_no_star)
            )
            if matched and len(clean) > best:
                best = len(clean)
        return best

    best_allow = _longest_match(allows)
    best_disallow = _longest_match(disallows)
    if best_disallow < 0:
        return True
    if best_allow >= best_disallow:
        return True
    return False


@dataclass(slots=True)
class SanctionedSource:
    """Explicitly allowlisted and terms-acknowledged discovery source."""

    source_id: str
    name: str
    base_url: str
    source_type: str = "rss"
    enabled: bool = True
    terms_acknowledged: bool = False
    robots_txt: str = ""
    rules_notes: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "name": self.name,
            "base_url": self.base_url,
            "source_type": self.source_type,
            "enabled": self.enabled,
            "terms_acknowledged": self.terms_acknowledged,
            "robots_txt": self.robots_txt,
            "rules_notes": self.rules_notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(slots=True)
class DiscoveredOpportunity:
    """Sanitized candidate opportunity quarantined until user review."""

    id: str
    source_id: str
    company: str
    role: str
    link: str = ""
    location: str = ""
    deadline_at: Optional[str] = None
    summary: str = ""
    status: str = "pending_review"
    tainted: bool = True
    injection_detected: bool = False
    injection_patterns: List[str] = field(default_factory=list)
    duplicate_matches: List[str] = field(default_factory=list)
    tracker_opp_id: str = ""
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source_id": self.source_id,
            "company": self.company,
            "role": self.role,
            "link": self.link,
            "location": self.location,
            "deadline_at": self.deadline_at,
            "summary": self.summary,
            "status": self.status,
            "tainted": self.tainted,
            "injection_detected": self.injection_detected,
            "injection_patterns": list(self.injection_patterns),
            "duplicate_matches": list(self.duplicate_matches),
            "tracker_opp_id": self.tracker_opp_id,
            "created_at": self.created_at,
        }


class DiscoveryStore:
    """Allowlisted job/fellowship discovery store (SSRF + robots + N2/N4 gated)."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        tracker_db_path: Optional[Union[str, Path]] = None,
        audit_logger: Optional[Any] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        resolved = (
            Path(db_path)
            if db_path is not None
            else (get_config_dir() / "discovery.db")
        )
        self._db_path = resolved
        if str(resolved) != ":memory:":
            resolved.parent.mkdir(parents=True, exist_ok=True)
        if tracker_db_path is not None:
            self._tracker_db_path: Union[str, Path] = Path(tracker_db_path)
        elif str(resolved) == ":memory:":
            self._tracker_db_path = ":memory:"
        else:
            self._tracker_db_path = resolved.parent / "career.db"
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
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS job_sources (
                    source_id          TEXT PRIMARY KEY,
                    name               TEXT NOT NULL,
                    base_url           TEXT NOT NULL,
                    source_type        TEXT NOT NULL DEFAULT 'rss',
                    enabled            INTEGER NOT NULL DEFAULT 1,
                    terms_acknowledged INTEGER NOT NULL DEFAULT 0,
                    robots_txt         TEXT NOT NULL DEFAULT '',
                    rules_notes        TEXT NOT NULL DEFAULT '',
                    created_at         TEXT NOT NULL,
                    updated_at         TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS discovered_opportunities (
                    id                 TEXT PRIMARY KEY,
                    source_id          TEXT NOT NULL,
                    company            TEXT NOT NULL,
                    role               TEXT NOT NULL,
                    link               TEXT NOT NULL DEFAULT '',
                    location           TEXT NOT NULL DEFAULT '',
                    deadline_at        TEXT,
                    summary            TEXT NOT NULL DEFAULT '',
                    status             TEXT NOT NULL DEFAULT 'pending_review',
                    tainted            INTEGER NOT NULL DEFAULT 1,
                    injection_detected INTEGER NOT NULL DEFAULT 0,
                    injection_patterns TEXT NOT NULL DEFAULT '[]',
                    duplicate_matches  TEXT NOT NULL DEFAULT '[]',
                    tracker_opp_id     TEXT NOT NULL DEFAULT '',
                    created_at         TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_disc_status
                    ON discovered_opportunities(status, created_at);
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
                    tool_name="job_discover",
                    action_type=action_type,
                    target=target,
                    risk_tier="medium",
                    outcome=outcome,
                    reason=reason,
                    actor=actor,
                )
            )
        except Exception:
            pass

    @staticmethod
    def _row_to_source(row: sqlite3.Row) -> SanctionedSource:
        return SanctionedSource(
            source_id=str(row["source_id"]),
            name=str(row["name"]),
            base_url=str(row["base_url"]),
            source_type=str(row["source_type"]),
            enabled=bool(row["enabled"]),
            terms_acknowledged=bool(row["terms_acknowledged"]),
            robots_txt=str(row["robots_txt"]),
            rules_notes=str(row["rules_notes"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_discovery(row: sqlite3.Row) -> DiscoveredOpportunity:
        return DiscoveredOpportunity(
            id=str(row["id"]),
            source_id=str(row["source_id"]),
            company=str(row["company"]),
            role=str(row["role"]),
            link=str(row["link"]),
            location=str(row["location"]),
            deadline_at=row["deadline_at"],
            summary=str(row["summary"]),
            status=str(row["status"]),
            tainted=bool(row["tainted"]),
            injection_detected=bool(row["injection_detected"]),
            injection_patterns=json.loads(row["injection_patterns"] or "[]"),
            duplicate_matches=json.loads(row["duplicate_matches"] or "[]"),
            tracker_opp_id=str(row["tracker_opp_id"]),
            created_at=str(row["created_at"]),
        )

    def register_source(
        self,
        source_id: str,
        name: str,
        base_url: str,
        *,
        source_type: str = "rss",
        terms_acknowledged: bool = False,
        enabled: bool = True,
        robots_txt: str = "",
        rules_notes: str = "",
        actor: str = "user",
    ) -> SanctionedSource:
        """Register an explicitly allowlisted, SSRF-checked job source."""
        self._ensure_not_killed("register_source")
        clean_id = str(source_id or "").strip().lower()
        clean_name = str(name or "").strip()
        if not clean_id or not clean_name:
            raise ValueError("source_id and name are required")
        clean_type = str(source_type or "rss").strip().lower()
        if clean_type not in VALID_SOURCE_TYPES:
            raise ValueError(
                f"Invalid source_type {source_type!r}. "
                f"Expected one of {VALID_SOURCE_TYPES}"
            )
        if not terms_acknowledged:
            raise SecurityBlockError(
                "Refusing unsanctioned discovery source without explicit "
                "terms_acknowledged=True confirmation."
            )
        validated_url = validate_source_url(base_url)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO job_sources (
                    source_id, name, base_url, source_type, enabled,
                    terms_acknowledged, robots_txt, rules_notes,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    name = excluded.name,
                    base_url = excluded.base_url,
                    source_type = excluded.source_type,
                    enabled = excluded.enabled,
                    terms_acknowledged = excluded.terms_acknowledged,
                    robots_txt = excluded.robots_txt,
                    rules_notes = excluded.rules_notes,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_id,
                    clean_name,
                    validated_url,
                    clean_type,
                    int(bool(enabled)),
                    int(bool(terms_acknowledged)),
                    str(robots_txt or ""),
                    str(rules_notes or ""),
                    now_iso,
                    now_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM job_sources WHERE source_id = ?", (clean_id,)
            ).fetchone()
        self._emit_audit(
            event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="register_source",
            target=clean_id,
            outcome="allowed",
            actor=actor,
        )
        return self._row_to_source(row)

    def get_source(self, source_id: str) -> Optional[SanctionedSource]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM job_sources WHERE source_id = ?",
                (str(source_id or "").strip().lower(),),
            ).fetchone()
        return self._row_to_source(row) if row is not None else None

    def list_sources(self, *, enabled_only: bool = False) -> List[SanctionedSource]:
        with self._lock:
            sql = "SELECT * FROM job_sources"
            if enabled_only:
                sql += " WHERE enabled = 1"
            sql += " ORDER BY source_id ASC"
            rows = self._conn.execute(sql).fetchall()
        return [self._row_to_source(r) for r in rows]

    def set_source_enabled(self, source_id: str, enabled: bool) -> SanctionedSource:
        self._ensure_not_killed("set_source_enabled")
        clean_id = str(source_id or "").strip().lower()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE job_sources SET enabled = ?, updated_at = ? "
                "WHERE source_id = ?",
                (int(bool(enabled)), now_iso, clean_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                raise KeyError(f"Unknown source: {clean_id}")
            row = self._conn.execute(
                "SELECT * FROM job_sources WHERE source_id = ?", (clean_id,)
            ).fetchone()
        return self._row_to_source(row)

    def update_robots_txt(self, source_id: str, robots_txt: str) -> SanctionedSource:
        clean_id = str(source_id or "").strip().lower()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE job_sources SET robots_txt = ?, updated_at = ? "
                "WHERE source_id = ?",
                (str(robots_txt or ""), now_iso, clean_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                raise KeyError(f"Unknown source: {clean_id}")
            row = self._conn.execute(
                "SELECT * FROM job_sources WHERE source_id = ?", (clean_id,)
            ).fetchone()
        return self._row_to_source(row)

    def _validate_target_against_source(
        self,
        source: SanctionedSource,
        target_url: str,
        *,
        robots_fetcher: Optional[RobotsFetcher],
        actor: str,
    ) -> str:
        validated = validate_source_url(target_url)
        src_parsed = urlparse(source.base_url)
        tgt_parsed = urlparse(validated)
        if (src_parsed.scheme or "").lower() != (
            tgt_parsed.scheme or ""
        ).lower() or src_parsed.netloc.lower() != tgt_parsed.netloc.lower():
            self._emit_audit(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                action_type="discover_fetch",
                target=validated,
                outcome="blocked",
                reason="host_mismatch_with_allowlisted_source",
                actor=actor,
            )
            raise SecurityBlockError(
                f"Target URL {validated!r} host escapes allowlisted source "
                f"{source.source_id!r} ({src_parsed.netloc})."
            )
        robots_text = source.robots_txt
        if not robots_text and robots_fetcher is not None:
            robots_url = f"{src_parsed.scheme}://{src_parsed.netloc}/robots.txt"
            validate_source_url(robots_url)
            robots_text = str(robots_fetcher(robots_url) or "")
            if robots_text:
                self.update_robots_txt(source.source_id, robots_text)
        if not is_url_allowed_by_robots(validated, robots_text):
            self._emit_audit(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                action_type="discover_fetch",
                target=validated,
                outcome="blocked",
                reason="robots_txt_disallow",
                actor=actor,
            )
            raise SecurityBlockError(
                f"robots.txt disallows fetching {validated!r} "
                f"from {source.source_id!r}."
            )
        return validated

    def fetch_and_ingest(
        self,
        source_id: str,
        *,
        url: Optional[str] = None,
        fetcher: Optional[FeedFetcher] = None,
        robots_fetcher: Optional[RobotsFetcher] = None,
        items: Optional[Sequence[Dict[str, Any]]] = None,
        actor: str = "agent",
    ) -> List[DiscoveredOpportunity]:
        """Fetch/ingest items from an allowlisted source, tainting the run (N2)."""
        self._ensure_not_killed("discovery_fetch")
        source = self.get_source(source_id)
        if source is None:
            self._emit_audit(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                action_type="discover_fetch",
                target=str(source_id),
                outcome="blocked",
                reason="source_not_allowlisted",
                actor=actor,
            )
            raise SecurityBlockError(
                f"Discovery source {source_id!r} is not registered in the allowlist."
            )
        if not source.enabled or not source.terms_acknowledged:
            self._emit_audit(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                action_type="discover_fetch",
                target=source.source_id,
                outcome="blocked",
                reason="source_disabled_or_unacknowledged",
                actor=actor,
            )
            raise SecurityBlockError(
                f"Discovery source {source.source_id!r} is disabled or "
                "lacks terms approval."
            )

        target_url = str(url or source.base_url).strip()
        validated_url = self._validate_target_against_source(
            source, target_url, robots_fetcher=robots_fetcher, actor=actor
        )

        # N2: every fetched/ingested external feed marks the active run TAINTED.
        mark_active_run_tainted(f"discovery:{source.source_id}")

        raw_items: Sequence[Dict[str, Any]]
        if items is not None:
            raw_items = list(items)
        elif fetcher is not None:
            raw_items = list(fetcher(validated_url) or [])
        else:
            raw_items = []

        tracker = CareerTrackerStore(db_path=self._tracker_db_path)
        stored: List[DiscoveredOpportunity] = []
        try:
            for item in raw_items:
                raw_company = str(item.get("company") or "").strip()
                raw_role = str(item.get("role") or item.get("title") or "").strip()
                if not raw_company or not raw_role:
                    continue
                item_link = str(item.get("link") or item.get("url") or "").strip()
                if item_link:
                    validate_source_url(item_link)

                clean_company, f1 = sanitize_untrusted_text(raw_company)
                clean_role, f2 = sanitize_untrusted_text(raw_role)
                clean_loc, f3 = sanitize_untrusted_text(str(item.get("location") or ""))
                clean_summary, f4 = sanitize_untrusted_text(
                    str(item.get("summary") or item.get("description") or "")
                )
                patterns = list(dict.fromkeys([*f1, *f2, *f3, *f4]))
                dups = tracker.find_duplicates(
                    company=clean_company, role=clean_role, link=item_link
                )
                dup_ids = [d.existing_id for d in dups]

                disc_id = f"disc_{uuid.uuid4().hex[:12]}"
                now_iso = datetime.now(timezone.utc).isoformat()
                deadline_val = (
                    str(item["deadline_at"]).strip()
                    if item.get("deadline_at")
                    else None
                )
                with self._lock:
                    self._conn.execute(
                        """
                        INSERT INTO discovered_opportunities (
                            id, source_id, company, role, link, location,
                            deadline_at, summary, status, tainted,
                            injection_detected, injection_patterns,
                            duplicate_matches, tracker_opp_id, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, '', ?)
                        """,
                        (
                            disc_id,
                            source.source_id,
                            clean_company,
                            clean_role,
                            item_link,
                            clean_loc,
                            deadline_val,
                            clean_summary,
                            "pending_review",
                            int(bool(patterns)),
                            json.dumps(patterns),
                            json.dumps(dup_ids),
                            now_iso,
                        ),
                    )
                    self._conn.commit()
                    row = self._conn.execute(
                        "SELECT * FROM discovered_opportunities WHERE id = ?",
                        (disc_id,),
                    ).fetchone()
                stored.append(self._row_to_discovery(row))
        finally:
            tracker.close()

        self._emit_audit(
            event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="discover_fetch",
            target=validated_url,
            outcome="allowed",
            reason=f"ingested={len(stored)}",
            actor=actor,
        )
        return stored

    def list_discoveries(
        self, *, status: Optional[str] = None, limit: int = 50
    ) -> List[DiscoveredOpportunity]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM discovered_opportunities WHERE status = ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (status, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM discovered_opportunities "
                    "ORDER BY created_at DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
        return [self._row_to_discovery(r) for r in rows]

    def promote_to_tracker(
        self,
        discovery_id: str,
        *,
        status: str = "Discovered",
        actor: str = "user",
        user_confirmed: bool = False,
    ) -> Tuple[DiscoveredOpportunity, str]:
        """Promote a quarantined discovery into CareerTrackerStore on user confirm."""
        self._ensure_not_killed("promote_discovery")
        if not user_confirmed:
            raise SecurityBlockError(
                "Promoting discovered opportunities requires user_confirmed=True."
            )
        if str(status or "").strip().lower() == "applied":
            raise SecurityBlockError(
                "Discovery promotion cannot set status='Applied' automatically."
            )
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM discovered_opportunities WHERE id = ?",
                (str(discovery_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown discovery id: {discovery_id}")
            disc = self._row_to_discovery(row)

        tracker = CareerTrackerStore(
            db_path=self._tracker_db_path,
            audit_logger=self._audit_logger,
            kill_switch=self._kill_switch,
        )
        try:
            opp = tracker.create_opportunity(
                company=disc.company,
                role=disc.role,
                location=disc.location,
                deadline_at=disc.deadline_at,
                link=disc.link,
                source=f"discovery:{disc.source_id}",
                status=status,
                notes=disc.summary,
                actor=actor,
                user_confirmed=False,
            )
        finally:
            tracker.close()

        with self._lock:
            self._conn.execute(
                "UPDATE discovered_opportunities SET status = 'promoted', "
                "tracker_opp_id = ? WHERE id = ?",
                (opp.id, disc.id),
            )
            self._conn.commit()
            updated_row = self._conn.execute(
                "SELECT * FROM discovered_opportunities WHERE id = ?", (disc.id,)
            ).fetchone()
        return self._row_to_discovery(updated_row), opp.id

    def dismiss_discovery(self, discovery_id: str) -> DiscoveredOpportunity:
        self._ensure_not_killed("dismiss_discovery")
        with self._lock:
            cur = self._conn.execute(
                "UPDATE discovered_opportunities SET status = 'dismissed' WHERE id = ?",
                (str(discovery_id or "").strip(),),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                raise KeyError(f"Unknown discovery id: {discovery_id}")
            row = self._conn.execute(
                "SELECT * FROM discovered_opportunities WHERE id = ?",
                (str(discovery_id or "").strip(),),
            ).fetchone()
        return self._row_to_discovery(row)
