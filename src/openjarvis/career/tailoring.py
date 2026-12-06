"""F21: Truthful Resume Tailoring, Diff Review & Grounded Companion Drafts."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from openjarvis.career.faithfulness import verify_faithfulness
from openjarvis.career.jd_analyzer import JobDescriptionRecord
from openjarvis.career.master_resume import (
    MasterResumeItem,
    MasterResumeStore,
    normalize_base_variant,
    restore_pii_locally,
    strip_pii_for_cloud,
)
from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

VALID_DIFF_DECISIONS: Tuple[str, ...] = ("pending", "accepted", "rejected")
VALID_COMPANION_KINDS: Tuple[str, ...] = (
    "cover_letter",
    "recruiter_message",
    "follow_up",
)

_LEAD_VERB_UPGRADES: Dict[str, str] = {
    "built": "Engineered",
    "developed": "Engineered",
    "created": "Designed",
    "made": "Implemented",
    "worked on": "Delivered",
}


@dataclass(slots=True)
class TailoredDiffEntry:
    """Single traceable select/reorder/rephrase diff anchored to master source."""

    diff_id: str
    section: str
    change_type: str  # "select" | "reorder" | "rephrase"
    source_item_id: str
    source_bullet_id: str
    before_text: str
    after_text: str
    reason: str
    decision: str = "pending"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "diff_id": self.diff_id,
            "section": self.section,
            "change_type": self.change_type,
            "source_item_id": self.source_item_id,
            "source_bullet_id": self.source_bullet_id,
            "before_text": self.before_text,
            "after_text": self.after_text,
            "reason": self.reason,
            "decision": self.decision,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> TailoredDiffEntry:
        return cls(
            diff_id=str(data["diff_id"]),
            section=str(data.get("section") or ""),
            change_type=str(data.get("change_type") or "select"),
            source_item_id=str(data["source_item_id"]),
            source_bullet_id=str(data.get("source_bullet_id") or ""),
            before_text=str(data.get("before_text") or ""),
            after_text=str(data.get("after_text") or ""),
            reason=str(data.get("reason") or ""),
            decision=str(data.get("decision") or "pending"),
        )


@dataclass(slots=True)
class TailoredResumeDraft:
    """Traceable tailored resume draft ready for user diff review & N3 check."""

    id: str
    jd_id: str
    opportunity_id: str = ""
    base_variant: str = "sde_fullstack"
    company_note_company: str = ""
    selected_skills: List[str] = field(default_factory=list)
    sections: List[Dict[str, Any]] = field(default_factory=list)
    diffs: List[TailoredDiffEntry] = field(default_factory=list)
    companion_drafts: Dict[str, str] = field(default_factory=dict)
    defense_summary: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "jd_id": self.jd_id,
            "opportunity_id": self.opportunity_id,
            "base_variant": self.base_variant,
            "company_note_company": self.company_note_company,
            "selected_skills": list(self.selected_skills),
            "sections": list(self.sections),
            "diffs": [d.to_dict() for d in self.diffs],
            "companion_drafts": dict(self.companion_drafts),
            "defense_summary": dict(self.defense_summary),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> TailoredResumeDraft:
        payload = json.loads(row["payload_json"] or "{}")
        return cls(
            id=str(row["id"]),
            jd_id=str(row["jd_id"]),
            opportunity_id=str(row["opportunity_id"] or ""),
            base_variant=str(row["base_variant"]),
            company_note_company=str(payload.get("company_note_company") or ""),
            selected_skills=[str(s) for s in payload.get("selected_skills") or []],
            sections=list(payload.get("sections") or []),
            diffs=[TailoredDiffEntry.from_dict(d) for d in payload.get("diffs") or []],
            companion_drafts=dict(payload.get("companion_drafts") or {}),
            defense_summary=dict(payload.get("defense_summary") or {}),
            created_at=str(row["created_at"] or ""),
            updated_at=str(row["updated_at"] or ""),
        )


def _conservative_rephrase(text: str, jd_keywords: List[str]) -> Tuple[str, str]:
    """Conservatively align wording without altering claims, numbers, or skills."""
    stripped = (text or "").strip()
    if not stripped:
        return stripped, ""
    lower = stripped.lower()
    for src_verb, repl_verb in _LEAD_VERB_UPGRADES.items():
        if lower.startswith(f"{src_verb} "):
            updated = repl_verb + stripped[len(src_verb) :]
            matched_kw = next(
                (kw for kw in jd_keywords if kw.lower() in lower),
                "",
            )
            reason = (
                f"Sharpened action verb for '{matched_kw}' alignment; "
                "all verified facts and metrics preserved."
                if matched_kw
                else "Sharpened leading action verb; verified claims preserved."
            )
            return updated, reason
    return stripped, ""


def _relevance_score(
    item: MasterResumeItem, jd: JobDescriptionRecord
) -> Tuple[int, int]:
    reqs_l = {r.lower() for r in jd.requirements}
    kws_l = {k.lower() for k in jd.keywords}
    skills_l = {s.lower() for s in item.skills}
    blob = " ".join([item.title, *(b.text for b in item.bullets)]).lower()
    req_hits = sum(1 for r in reqs_l if r in skills_l or r in blob)
    kw_hits = sum(1 for k in kws_l if k in blob)
    return (req_hits, kw_hits)


class TailoringEngine:
    """Produces truthful select/reorder/rephrase drafts & companion letters."""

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
                CREATE TABLE IF NOT EXISTS tailored_drafts (
                    id TEXT PRIMARY KEY,
                    jd_id TEXT NOT NULL,
                    opportunity_id TEXT NOT NULL DEFAULT '',
                    base_variant TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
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
                f"Kill switch engaged: tailoring action '{action}' blocked."
            )

    def create_tailored_draft(
        self,
        master_store: MasterResumeStore,
        jd: JobDescriptionRecord,
        *,
        base_variant: str = "sde_fullstack",
        opportunity_id: str = "",
        company_name: Optional[str] = None,
        defense_store: Optional[Any] = None,
    ) -> TailoredResumeDraft:
        """Select, reorder, and conservatively rephrase ONLY verified items."""
        self._ensure_not_killed("create_tailored_draft")
        norm_variant = normalize_base_variant(base_variant)
        verified_items = master_store.list_verified_items(variant=norm_variant)
        if not verified_items:
            verified_items = master_store.list_verified_items()
        if not verified_items:
            raise ValueError("Cannot tailor without verified MasterResumeItem records")

        target_company = str(company_name or jd.company or "").strip()
        co_note = (
            master_store.get_company_format_note(target_company)
            if target_company
            else None
        )
        section_order = (
            co_note.section_order
            if co_note is not None
            else ["education", "skills", "experience", "projects", "achievements"]
        )
        max_bullets = co_note.max_bullets_per_item if co_note is not None else 3

        # Gather verified skills ordered by JD match first.
        reqs_l = {r.lower() for r in jd.requirements}
        all_skills = list(
            dict.fromkeys(s for it in verified_items for s in it.skills if s.strip())
        )
        all_skills.sort(key=lambda s: (0 if s.lower() in reqs_l else 1, s.lower()))

        sections: List[Dict[str, Any]] = []
        diffs: List[TailoredDiffEntry] = []

        # Order items per section type by JD relevance.
        by_type: Dict[str, List[MasterResumeItem]] = {}
        for it in verified_items:
            by_type.setdefault(it.item_type, []).append(it)

        sec_aliases = {
            "projects": "project",
            "achievements": "achievement",
            "certifications": "certification",
            "experiences": "experience",
        }
        ordered_keys: List[str] = []
        for raw_sec in section_order:
            mapped = sec_aliases.get(raw_sec.lower(), raw_sec.lower())
            if mapped not in ordered_keys:
                ordered_keys.append(mapped)
        for k in by_type:
            if k not in ordered_keys:
                ordered_keys.append(k)

        rank_index = 0
        for sec_type in ordered_keys:
            group = list(by_type.get(sec_type, []))
            if not group:
                continue
            orig_order = [it.id for it in group]
            group.sort(key=lambda it: _relevance_score(it, jd), reverse=True)
            new_order = [it.id for it in group]
            if len(group) > 1 and new_order != orig_order:
                diffs.append(
                    TailoredDiffEntry(
                        diff_id=f"dif_{uuid.uuid4().hex[:8]}",
                        section=sec_type,
                        change_type="reorder",
                        source_item_id=group[0].id,
                        source_bullet_id="",
                        before_text=", ".join(orig_order),
                        after_text=", ".join(new_order),
                        reason=(
                            f"Prioritized '{group[0].title}' first based on "
                            "JD requirement overlap."
                        ),
                        decision="accepted",
                    )
                )

            for item in group:
                rank_index += 1
                chosen_bullets: List[Dict[str, Any]] = []
                # Rank item bullet variants by JD keyword/requirement hits.
                scored_bullets = []
                for bv in item.bullets:
                    bl = bv.text.lower()
                    hit_score = sum(1 for r in reqs_l if r in bl) + sum(
                        1 for k in jd.keywords if k.lower() in bl
                    )
                    tag_bonus = 1 if norm_variant in bv.tags else 0
                    scored_bullets.append((hit_score + tag_bonus, bv))
                scored_bullets.sort(key=lambda x: x[0], reverse=True)

                for _sc, bv in scored_bullets[:max_bullets]:
                    rephrased, reason = _conservative_rephrase(bv.text, jd.keywords)
                    final_txt = rephrased if rephrased != bv.text else bv.text
                    change_kind = "rephrase" if final_txt != bv.text else "select"
                    diff_id = f"dif_{uuid.uuid4().hex[:8]}"
                    diffs.append(
                        TailoredDiffEntry(
                            diff_id=diff_id,
                            section=sec_type,
                            change_type=change_kind,
                            source_item_id=item.id,
                            source_bullet_id=bv.variant_id,
                            before_text=bv.text,
                            after_text=final_txt,
                            reason=reason
                            or (
                                f"Selected verified bullet matching '{norm_variant}' "
                                f"profile requirements."
                            ),
                            decision="accepted",
                        )
                    )
                    chosen_bullets.append(
                        {
                            "diff_id": diff_id,
                            "variant_id": bv.variant_id,
                            "original_text": bv.text,
                            "text": final_txt,
                        }
                    )

                sections.append(
                    {
                        "section": sec_type,
                        "item_type": item.item_type,
                        "source_item_id": item.id,
                        "title": item.title,
                        "organization": item.organization,
                        "start_date": item.start_date,
                        "end_date": item.end_date,
                        "location": item.location,
                        "skills": list(item.skills),
                        "bullets": chosen_bullets,
                        "order_rank": rank_index,
                    }
                )

        draft_id = f"drf_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        def_summary: Dict[str, Any] = {}
        if defense_store is not None and hasattr(
            defense_store, "annotate_resume_sections"
        ):
            def_summary = defense_store.annotate_resume_sections(sections, all_skills)
        draft = TailoredResumeDraft(
            id=draft_id,
            jd_id=jd.id,
            opportunity_id=str(opportunity_id or ""),
            base_variant=norm_variant,
            company_note_company=target_company,
            selected_skills=all_skills,
            sections=sections,
            diffs=diffs,
            companion_drafts={},
            defense_summary=def_summary,
            created_at=now_iso,
            updated_at=now_iso,
        )
        # Validate draft via independent N3 gate immediately.
        verify_faithfulness(
            draft.sections,
            master_store,
            skills_list=draft.selected_skills,
            audit_logger=self._audit_logger,
            raise_on_failure=True,
        )
        self._save_draft(draft)
        return draft

    def _save_draft(self, draft: TailoredResumeDraft) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO tailored_drafts (
                    id, jd_id, opportunity_id, base_variant,
                    payload_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    draft.id,
                    draft.jd_id,
                    draft.opportunity_id,
                    draft.base_variant,
                    json.dumps(draft.to_dict()),
                    draft.created_at,
                    draft.updated_at,
                ),
            )
            self._conn.commit()

    def get_draft(self, draft_id: str) -> Optional[TailoredResumeDraft]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tailored_drafts WHERE id = ?", (draft_id,)
            ).fetchone()
        return TailoredResumeDraft.from_row(row) if row is not None else None

    def review_diffs(
        self,
        draft_id: str,
        decisions: Dict[str, str],
    ) -> TailoredResumeDraft:
        """Accept or reject individual tailoring diffs and update rendered text."""
        self._ensure_not_killed("review_diffs")
        draft = self.get_draft(draft_id)
        if draft is None:
            raise KeyError(f"TailoredResumeDraft not found: {draft_id}")

        by_diff: Dict[str, TailoredDiffEntry] = {d.diff_id: d for d in draft.diffs}
        for did, dec in (decisions or {}).items():
            clean_dec = str(dec or "").strip().lower()
            if clean_dec not in VALID_DIFF_DECISIONS:
                raise ValueError(f"Invalid diff decision {dec!r} for {did}")
            if did not in by_diff:
                raise KeyError(f"Diff entry not found: {did}")
            by_diff[did].decision = clean_dec

        # Re-apply accepted/rejected states to section bullets cleanly.
        for sec in draft.sections:
            kept: List[Dict[str, Any]] = []
            for bul in sec.get("bullets") or []:
                did = str(bul.get("diff_id") or "")
                d_entry = by_diff.get(did)
                if d_entry is None:
                    kept.append(bul)
                    continue
                if d_entry.decision == "rejected":
                    if d_entry.change_type == "select":
                        continue
                    # Rejecting a rephrase falls back to exact verified master text.
                    bul["text"] = d_entry.before_text
                else:
                    bul["text"] = d_entry.after_text
                kept.append(bul)
            sec["bullets"] = kept

        draft.updated_at = datetime.now(timezone.utc).isoformat()
        self._save_draft(draft)
        if self._audit_logger is not None:
            self._audit_logger.log_audit(
                AuditEvent(
                    event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                    tool_name="tailoring",
                    action_type="review_diffs",
                    target=draft.id,
                    outcome="reviewed",
                    reason=f"updates={len(decisions)}",
                    actor="user",
                )
            )
        return draft

    def generate_companion_draft(
        self,
        draft_id: str,
        kind: str,
        master_store: MasterResumeStore,
        *,
        jd: Optional[JobDescriptionRecord] = None,
        target_company: str = "",
        target_role: str = "",
        recipient_name: str = "Hiring Team",
    ) -> str:
        """Generate cover letter, recruiter msg, or follow-up obeying N3/PII."""
        self._ensure_not_killed("generate_companion_draft")
        clean_kind = str(kind or "").strip().lower()
        if clean_kind not in VALID_COMPANION_KINDS:
            raise ValueError(
                f"Invalid companion kind {kind!r}. "
                f"Expected: {', '.join(VALID_COMPANION_KINDS)}"
            )
        draft = self.get_draft(draft_id)
        if draft is None:
            raise KeyError(f"TailoredResumeDraft not found: {draft_id}")

        profile = master_store.get_profile()
        cand_name = profile.full_name if profile and profile.full_name else "Candidate"
        co = str(
            target_company
            or (jd.company if jd else "")
            or draft.company_note_company
            or "the team"
        ).strip()
        role = str(
            target_role or (jd.role if jd else "") or "the engineering role"
        ).strip()

        top_skills = ", ".join(draft.selected_skills[:5]) or "software engineering"
        top_bullets = [
            b["text"]
            for sec in draft.sections
            for b in (sec.get("bullets") or [])
            if b.get("text")
        ][:2]
        evidence_line = " ".join(top_bullets) if top_bullets else ""

        if clean_kind == "cover_letter":
            raw_body = (
                f"Dear {recipient_name},\n\n"
                f"I am applying for the {role} role at {co}. "
                f"My verified background includes {top_skills}. "
                f"{evidence_line}\n\n"
                f"Thank you for considering my application.\n{cand_name}"
            )
        elif clean_kind == "recruiter_message":
            raw_body = (
                f"Hi {recipient_name}, I recently applied for the {role} role at "
                f"{co} with experience in {top_skills}. "
                f"{evidence_line} Happy to share any details."
            )
        else:
            raw_body = (
                f"Hi {recipient_name}, following up on my {role} application at "
                f"{co}. I remain excited to discuss my work in {top_skills}."
            )

        # Strip phone/address before any cloud pass and restore locally after check.
        stripped_body, token_map = strip_pii_for_cloud(raw_body, profile=profile)
        verify_faithfulness(
            draft.sections,
            master_store,
            skills_list=draft.selected_skills,
            companion_texts=[{"kind": clean_kind, "text": stripped_body}],
            audit_logger=self._audit_logger,
            raise_on_failure=True,
        )
        final_body = restore_pii_locally(stripped_body, token_map)
        draft.companion_drafts[clean_kind] = final_body
        draft.updated_at = datetime.now(timezone.utc).isoformat()
        self._save_draft(draft)
        return final_body


__all__ = [
    "TailoredDiffEntry",
    "TailoredResumeDraft",
    "TailoringEngine",
    "VALID_COMPANION_KINDS",
    "VALID_DIFF_DECISIONS",
]
