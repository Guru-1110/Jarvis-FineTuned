"""F20: Verified Master Resume Store, 3 Base Variants & PII Cloud Stripping."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.credential_stripper import CredentialStripper
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

BASE_VARIANTS: Tuple[str, ...] = ("sde_fullstack", "ai_ml", "java_backend")

_VARIANT_ALIASES: Dict[str, str] = {
    "sde": "sde_fullstack",
    "fullstack": "sde_fullstack",
    "sde_fullstack": "sde_fullstack",
    "sde/full-stack": "sde_fullstack",
    "sde_full_stack": "sde_fullstack",
    "ai": "ai_ml",
    "ml": "ai_ml",
    "ai_ml": "ai_ml",
    "ai/ml": "ai_ml",
    "java": "java_backend",
    "java_backend": "java_backend",
    "backend": "java_backend",
}

VALID_ITEM_TYPES: Tuple[str, ...] = (
    "education",
    "experience",
    "project",
    "skill",
    "achievement",
    "certification",
)

_METRIC_TOKEN_RE = re.compile(
    r"(?:\$\s?\d+(?:[.,]\d+)?(?:\s?[KMBkmb+])?|"
    r"\d+(?:[.,]\d+)?\s*(?:%|x|ms|s|hrs?|hours?|days?|k|K|M|B|\+))",
)

_PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}"
    r"|\d{5}[\s.-]?\d{5})(?!\w)"
)

_ADDRESS_PATTERN = re.compile(
    r"(?im)(?:^|\b)(?:address\s*:\s*[^\n]+|"
    r"\d{1,5}\s+[A-Za-z0-9.,'\-\s]{2,45}\s+"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd|"
    r"Nagar|Colony|Layout|Main|Cross|Sector|Phase|Block|Apt|Suite)\b[^\n]*)"
)


def normalize_base_variant(variant: str) -> str:
    """Normalize a base variant identifier to one of the 3 canonical variants."""
    key = str(variant or "").strip().lower().replace(" ", "_")
    if key in _VARIANT_ALIASES:
        return _VARIANT_ALIASES[key]
    raise ValueError(
        f"Invalid base variant {variant!r}. Expected one of: {', '.join(BASE_VARIANTS)}"
    )


def extract_metric_tokens(text: str) -> List[str]:
    """Extract numeric/metric claims from verified text."""
    seen: List[str] = []
    for m in _METRIC_TOKEN_RE.finditer(text or ""):
        tok = " ".join(m.group(0).split())
        if tok not in seen:
            seen.append(tok)
    return seen


@dataclass(slots=True)
class CandidateProfile:
    """Candidate contact & academic profile (phone/address stripped before cloud)."""

    id: str = "primary"
    full_name: str = ""
    email: str = ""
    phone: str = ""
    address: str = ""
    linkedin: str = ""
    github: str = ""
    portfolio: str = ""
    graduation_year: Optional[int] = None
    cgpa: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "full_name": self.full_name,
            "email": self.email,
            "phone": self.phone,
            "address": self.address,
            "linkedin": self.linkedin,
            "github": self.github,
            "portfolio": self.portfolio,
            "graduation_year": self.graduation_year,
            "cgpa": self.cgpa,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> CandidateProfile:
        return cls(
            id=str(row["id"]),
            full_name=str(row["full_name"] or ""),
            email=str(row["email"] or ""),
            phone=str(row["phone"] or ""),
            address=str(row["address"] or ""),
            linkedin=str(row["linkedin"] or ""),
            github=str(row["github"] or ""),
            portfolio=str(row["portfolio"] or ""),
            graduation_year=(
                int(row["graduation_year"])
                if row["graduation_year"] is not None
                else None
            ),
            cgpa=str(row["cgpa"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


def strip_pii_for_cloud(
    text: str, profile: Optional[CandidateProfile] = None
) -> Tuple[str, Dict[str, str]]:
    """Strip phone, street/city address, and credential tokens before cloud calls.

    Returns ``(stripped_text, token_map)`` so local callers can restore exact
    personal contact details via :func:`restore_pii_locally`.
    """
    out = CredentialStripper().strip(str(text or ""))
    token_map: Dict[str, str] = {}
    phone_idx = 1
    addr_idx = 1

    if profile is not None:
        if profile.phone and profile.phone.strip():
            raw_phone = profile.phone.strip()
            digits_only = re.sub(r"\D", "", raw_phone)
            candidates = {raw_phone}
            if len(digits_only) >= 7:
                candidates.add(digits_only)
                candidates.add(digits_only[-10:])
            for cand in sorted(candidates, key=len, reverse=True):
                if cand and cand in out:
                    placeholder = f"[REDACTED_PHONE_{phone_idx}]"
                    token_map[placeholder] = cand
                    out = out.replace(cand, placeholder)
                    phone_idx += 1
        if profile.address and profile.address.strip():
            raw_addr = profile.address.strip()
            if raw_addr in out:
                placeholder = f"[REDACTED_ADDRESS_{addr_idx}]"
                token_map[placeholder] = raw_addr
                out = out.replace(raw_addr, placeholder)
                addr_idx += 1

    def _replace_phone(match: re.Match[str]) -> str:
        nonlocal phone_idx
        val = match.group(0)
        placeholder = f"[REDACTED_PHONE_{phone_idx}]"
        token_map[placeholder] = val
        phone_idx += 1
        return placeholder

    def _replace_addr(match: re.Match[str]) -> str:
        nonlocal addr_idx
        val = match.group(0).strip()
        placeholder = f"[REDACTED_ADDRESS_{addr_idx}]"
        token_map[placeholder] = val
        addr_idx += 1
        return placeholder

    out = _PHONE_PATTERN.sub(_replace_phone, out)
    out = _ADDRESS_PATTERN.sub(_replace_addr, out)
    return out, token_map


def restore_pii_locally(text: str, token_map: Dict[str, str]) -> str:
    """Restore stripped phone and address values locally on the user device."""
    out = str(text or "")
    for placeholder, original in (token_map or {}).items():
        out = out.replace(placeholder, original)
    return out


@dataclass(slots=True)
class BulletVariant:
    """Single verified resume bullet variant anchored to a MasterResumeItem."""

    variant_id: str
    text: str
    tags: List[str] = field(default_factory=list)
    metrics: List[str] = field(default_factory=list)
    skills: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "variant_id": self.variant_id,
            "text": self.text,
            "tags": list(self.tags),
            "metrics": list(self.metrics),
            "skills": list(self.skills),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> BulletVariant:
        txt = str(data.get("text") or "").strip()
        raw_metrics = data.get("metrics") or []
        explicit_metrics = [str(m) for m in raw_metrics if str(m).strip()]
        extracted = extract_metric_tokens(txt)
        merged_metrics = list(dict.fromkeys([*explicit_metrics, *extracted]))
        raw_tags = data.get("tags") or []
        raw_skills = data.get("skills") or []
        return cls(
            variant_id=str(data.get("variant_id") or f"bul_{uuid.uuid4().hex[:8]}"),
            text=txt,
            tags=[str(t).strip() for t in raw_tags if str(t).strip()],
            metrics=merged_metrics,
            skills=[str(s).strip() for s in raw_skills if str(s).strip()],
        )


@dataclass(slots=True)
class MasterResumeItem:
    """Verified master resume entry (N3 single source of truth)."""

    id: str
    item_type: str
    title: str
    organization: str = ""
    start_date: str = ""
    end_date: str = ""
    location: str = ""
    skills: List[str] = field(default_factory=list)
    base_variants: List[str] = field(default_factory=list)
    bullets: List[BulletVariant] = field(default_factory=list)
    verified: bool = False
    verified_by: str = ""
    verified_at: Optional[str] = None
    source: str = "user_manual"
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "item_type": self.item_type,
            "title": self.title,
            "organization": self.organization,
            "start_date": self.start_date,
            "end_date": self.end_date,
            "location": self.location,
            "skills": list(self.skills),
            "base_variants": list(self.base_variants),
            "bullets": [b.to_dict() for b in self.bullets],
            "verified": self.verified,
            "verified_by": self.verified_by,
            "verified_at": self.verified_at,
            "source": self.source,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> MasterResumeItem:
        skills = json.loads(row["skills_json"] or "[]")
        variants = json.loads(row["base_variants_json"] or "[]")
        bullets_raw = json.loads(row["bullets_json"] or "[]")
        return cls(
            id=str(row["id"]),
            item_type=str(row["item_type"]),
            title=str(row["title"]),
            organization=str(row["organization"] or ""),
            start_date=str(row["start_date"] or ""),
            end_date=str(row["end_date"] or ""),
            location=str(row["location"] or ""),
            skills=[str(s) for s in skills],
            base_variants=[str(v) for v in variants],
            bullets=[
                BulletVariant.from_dict(b) for b in bullets_raw if isinstance(b, dict)
            ],
            verified=bool(row["verified"]),
            verified_by=str(row["verified_by"] or ""),
            verified_at=row["verified_at"],
            source=str(row["source"] or "user_manual"),
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


@dataclass(slots=True)
class CompanyFormatNote:
    """Company-specific single-column layout/order notes (e.g., Honeywell)."""

    company: str
    layout_style: str = "single_column_ats"
    section_order: List[str] = field(
        default_factory=lambda: [
            "education",
            "skills",
            "experience",
            "projects",
            "achievements",
        ]
    )
    max_bullets_per_item: int = 3
    font_family: str = "Helvetica"
    max_pages: int = 1
    notes: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "company": self.company,
            "layout_style": self.layout_style,
            "section_order": list(self.section_order),
            "max_bullets_per_item": self.max_bullets_per_item,
            "font_family": self.font_family,
            "max_pages": self.max_pages,
            "notes": self.notes,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> CompanyFormatNote:
        order = json.loads(row["section_order_json"] or "[]")
        return cls(
            company=str(row["company"]),
            layout_style=str(row["layout_style"] or "single_column_ats"),
            section_order=[str(s) for s in order],
            max_bullets_per_item=int(row["max_bullets_per_item"] or 3),
            font_family=str(row["font_family"] or "Helvetica"),
            max_pages=int(row["max_pages"] or 1),
            notes=str(row["notes"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


class MasterResumeStore:
    """SQLite repository for verified master resume items, variants & format notes."""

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
                CREATE TABLE IF NOT EXISTS candidate_profile (
                    id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    phone TEXT NOT NULL DEFAULT '',
                    address TEXT NOT NULL DEFAULT '',
                    linkedin TEXT NOT NULL DEFAULT '',
                    github TEXT NOT NULL DEFAULT '',
                    portfolio TEXT NOT NULL DEFAULT '',
                    graduation_year INTEGER,
                    cgpa TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS master_resume_items (
                    id TEXT PRIMARY KEY,
                    item_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    organization TEXT NOT NULL DEFAULT '',
                    start_date TEXT NOT NULL DEFAULT '',
                    end_date TEXT NOT NULL DEFAULT '',
                    location TEXT NOT NULL DEFAULT '',
                    skills_json TEXT NOT NULL DEFAULT '[]',
                    base_variants_json TEXT NOT NULL DEFAULT '[]',
                    bullets_json TEXT NOT NULL DEFAULT '[]',
                    verified INTEGER NOT NULL DEFAULT 0,
                    verified_by TEXT NOT NULL DEFAULT '',
                    verified_at TEXT,
                    source TEXT NOT NULL DEFAULT 'user_manual',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS company_format_notes (
                    company_key TEXT PRIMARY KEY,
                    company TEXT NOT NULL,
                    layout_style TEXT NOT NULL DEFAULT 'single_column_ats',
                    section_order_json TEXT NOT NULL DEFAULT '[]',
                    max_bullets_per_item INTEGER NOT NULL DEFAULT 3,
                    font_family TEXT NOT NULL DEFAULT 'Helvetica',
                    max_pages INTEGER NOT NULL DEFAULT 1,
                    notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks is not None and ks.is_engaged():
            raise SecurityBlockError(
                f"Kill switch engaged: master resume action '{action}' blocked."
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
    ) -> None:
        if self._audit_logger is None:
            return
        self._audit_logger.log_audit(
            AuditEvent(
                event_type=event_type,
                tool_name="master_resume",
                action_type=action_type,
                target=target,
                outcome=outcome,
                reason=reason,
                actor=actor,
            )
        )

    def set_profile(
        self,
        *,
        full_name: str,
        email: str = "",
        phone: str = "",
        address: str = "",
        linkedin: str = "",
        github: str = "",
        portfolio: str = "",
        graduation_year: Optional[int] = None,
        cgpa: str = "",
    ) -> CandidateProfile:
        self._ensure_not_killed("set_profile")
        now_iso = datetime.now(timezone.utc).isoformat()
        prof = CandidateProfile(
            id="primary",
            full_name=str(full_name or "").strip(),
            email=str(email or "").strip(),
            phone=str(phone or "").strip(),
            address=str(address or "").strip(),
            linkedin=str(linkedin or "").strip(),
            github=str(github or "").strip(),
            portfolio=str(portfolio or "").strip(),
            graduation_year=graduation_year,
            cgpa=str(cgpa or "").strip(),
            updated_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO candidate_profile (
                    id, full_name, email, phone, address, linkedin,
                    github, portfolio, graduation_year, cgpa, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    prof.id,
                    prof.full_name,
                    prof.email,
                    prof.phone,
                    prof.address,
                    prof.linkedin,
                    prof.github,
                    prof.portfolio,
                    prof.graduation_year,
                    prof.cgpa,
                    prof.updated_at,
                ),
            )
            self._conn.commit()
        return prof

    def get_profile(self) -> Optional[CandidateProfile]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM candidate_profile WHERE id = 'primary'"
            ).fetchone()
        return CandidateProfile.from_row(row) if row is not None else None

    def add_item(
        self,
        item_type: str,
        title: str,
        *,
        organization: str = "",
        start_date: str = "",
        end_date: str = "",
        location: str = "",
        skills: Optional[List[str]] = None,
        base_variants: Optional[List[str]] = None,
        bullets: Optional[List[Union[str, Dict[str, Any], BulletVariant]]] = None,
        user_confirmed: bool = False,
        actor: str = "user",
        source: str = "user_manual",
    ) -> MasterResumeItem:
        """Persist a master resume item.

        Only explicit user writes (``actor == 'user'`` and ``user_confirmed=True``)
        produce ``verified=True`` records. Autonomous/external writes fail closed.
        """
        self._ensure_not_killed("add_item")
        clean_type = str(item_type or "").strip().lower()
        if clean_type not in VALID_ITEM_TYPES:
            raise ValueError(
                f"Invalid item_type {item_type!r}. "
                f"Expected one of: {', '.join(VALID_ITEM_TYPES)}"
            )
        clean_title = str(title or "").strip()
        if not clean_title:
            raise ValueError("title cannot be empty")
        clean_actor = str(actor or "").strip().lower()
        if clean_actor != "user" and user_confirmed:
            self._emit_audit(
                AuditEventType.TOOL_CALL_DENIED,
                action_type="add_master_item",
                target=clean_title,
                outcome="blocked",
                reason="untrusted_master_resume_verify",
                actor=actor,
            )
            raise SecurityBlockError(
                "Only explicit user actions can mark MasterResumeItem verified."
            )
        is_verified = clean_actor == "user" and bool(user_confirmed)
        norm_variants = [
            normalize_base_variant(v) for v in (base_variants or list(BASE_VARIANTS))
        ]
        norm_variants = list(dict.fromkeys(norm_variants))

        parsed_bullets: List[BulletVariant] = []
        for idx, b in enumerate(bullets or []):
            if isinstance(b, BulletVariant):
                parsed_bullets.append(b)
            elif isinstance(b, dict):
                parsed_bullets.append(BulletVariant.from_dict(b))
            else:
                parsed_bullets.append(
                    BulletVariant.from_dict(
                        {
                            "variant_id": f"bul_{idx + 1}_{uuid.uuid4().hex[:6]}",
                            "text": str(b),
                            "tags": list(norm_variants),
                        }
                    )
                )

        now_iso = datetime.now(timezone.utc).isoformat()
        item = MasterResumeItem(
            id=f"mri_{uuid.uuid4().hex[:12]}",
            item_type=clean_type,
            title=clean_title,
            organization=str(organization or "").strip(),
            start_date=str(start_date or "").strip(),
            end_date=str(end_date or "").strip(),
            location=str(location or "").strip(),
            skills=list(
                dict.fromkeys(
                    [str(s).strip() for s in (skills or []) if str(s).strip()]
                )
            ),
            base_variants=norm_variants,
            bullets=parsed_bullets,
            verified=is_verified,
            verified_by="user" if is_verified else "",
            verified_at=now_iso if is_verified else None,
            source=str(source or "user_manual").strip(),
            created_at=now_iso,
            updated_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO master_resume_items (
                    id, item_type, title, organization, start_date, end_date,
                    location, skills_json, base_variants_json, bullets_json,
                    verified, verified_by, verified_at, source, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.id,
                    item.item_type,
                    item.title,
                    item.organization,
                    item.start_date,
                    item.end_date,
                    item.location,
                    json.dumps(item.skills),
                    json.dumps(item.base_variants),
                    json.dumps([b.to_dict() for b in item.bullets]),
                    1 if item.verified else 0,
                    item.verified_by,
                    item.verified_at,
                    item.source,
                    item.created_at,
                    item.updated_at,
                ),
            )
            self._conn.commit()
        self._emit_audit(
            AuditEventType.TOOL_CALL_SUCCEEDED,
            action_type="add_master_item",
            target=item.id,
            outcome="verified" if item.verified else "unverified_staged",
            reason=f"item_type={item.item_type}",
            actor=actor,
        )
        return item

    def verify_item(
        self, item_id: str, *, actor: str = "user", user_confirmed: bool = False
    ) -> MasterResumeItem:
        """Promote an item to verified ONLY under explicit user confirmation."""
        self._ensure_not_killed("verify_item")
        if str(actor or "").strip().lower() != "user" or not bool(user_confirmed):
            raise SecurityBlockError(
                "Verifying a master resume item requires explicit user confirmation."
            )
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM master_resume_items WHERE id = ?", (item_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"MasterResumeItem not found: {item_id}")
            self._conn.execute(
                """
                UPDATE master_resume_items
                SET verified = 1, verified_by = 'user', verified_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (now_iso, now_iso, item_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM master_resume_items WHERE id = ?", (item_id,)
            ).fetchone()
        return MasterResumeItem.from_row(updated)

    def get_item(self, item_id: str) -> Optional[MasterResumeItem]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM master_resume_items WHERE id = ?", (item_id,)
            ).fetchone()
        return MasterResumeItem.from_row(row) if row is not None else None

    def list_items(
        self,
        *,
        verified_only: bool = True,
        item_type: Optional[str] = None,
        variant: Optional[str] = None,
    ) -> List[MasterResumeItem]:
        sql = "SELECT * FROM master_resume_items WHERE 1=1"
        params: List[Any] = []
        if verified_only:
            sql += " AND verified = 1"
        if item_type:
            sql += " AND item_type = ?"
            params.append(str(item_type).strip().lower())
        sql += " ORDER BY created_at ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        items = [MasterResumeItem.from_row(r) for r in rows]
        if variant:
            norm_v = normalize_base_variant(variant)
            items = [
                i for i in items if not i.base_variants or norm_v in i.base_variants
            ]
        return items

    def list_verified_items(
        self, *, variant: Optional[str] = None, item_type: Optional[str] = None
    ) -> List[MasterResumeItem]:
        return self.list_items(verified_only=True, item_type=item_type, variant=variant)

    def get_base_variants_summary(self) -> Dict[str, List[MasterResumeItem]]:
        return {v: self.list_verified_items(variant=v) for v in BASE_VARIANTS}

    def upsert_company_format_note(
        self,
        company: str,
        *,
        layout_style: str = "single_column_ats",
        section_order: Optional[List[str]] = None,
        max_bullets_per_item: int = 3,
        font_family: str = "Helvetica",
        max_pages: int = 1,
        notes: str = "",
    ) -> CompanyFormatNote:
        self._ensure_not_killed("upsert_company_format_note")
        clean_co = str(company or "").strip()
        if not clean_co:
            raise ValueError("company cannot be empty")
        now_iso = datetime.now(timezone.utc).isoformat()
        note = CompanyFormatNote(
            company=clean_co,
            layout_style=layout_style,
            section_order=list(
                section_order
                or ["education", "skills", "experience", "projects", "achievements"]
            ),
            max_bullets_per_item=max(1, int(max_bullets_per_item)),
            font_family=font_family,
            max_pages=max(1, int(max_pages)),
            notes=str(notes or ""),
            updated_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO company_format_notes (
                    company_key, company, layout_style, section_order_json,
                    max_bullets_per_item, font_family, max_pages, notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_co.lower(),
                    note.company,
                    note.layout_style,
                    json.dumps(note.section_order),
                    note.max_bullets_per_item,
                    note.font_family,
                    note.max_pages,
                    note.notes,
                    note.updated_at,
                ),
            )
            self._conn.commit()
        return note

    def get_company_format_note(self, company: str) -> Optional[CompanyFormatNote]:
        key = str(company or "").strip().lower()
        if not key:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM company_format_notes WHERE company_key = ?", (key,)
            ).fetchone()
        return CompanyFormatNote.from_row(row) if row is not None else None


__all__ = [
    "BASE_VARIANTS",
    "BulletVariant",
    "CandidateProfile",
    "CompanyFormatNote",
    "MasterResumeItem",
    "MasterResumeStore",
    "VALID_ITEM_TYPES",
    "extract_metric_tokens",
    "normalize_base_variant",
    "restore_pii_locally",
    "strip_pii_for_cloud",
]
