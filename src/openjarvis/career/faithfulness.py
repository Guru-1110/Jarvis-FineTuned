"""F21: Independent N3 Resume & Companion Draft Faithfulness Gate (fail-closed)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from openjarvis.career.jd_analyzer import KNOWN_SKILLS
from openjarvis.career.master_resume import (
    MasterResumeItem,
    MasterResumeStore,
    extract_metric_tokens,
)
from openjarvis.core.events import Event, EventType
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.credential_stripper import _CREDENTIAL_PATTERNS
from openjarvis.security.types import AuditEvent, AuditEventType

_YEAR_RE = re.compile(r"\b(?:19|20)\d{2}\b")
_EMPLOYER_CLAIM_RE = re.compile(
    r"(?i:worked\s+at|interned\s+at|employed\s+at|engineer\s+at|"
    r"developer\s+at|built\s+at|experience\s+at|joined)\s+"
    r"([A-Z][A-Za-z0-9&.\-]*(?:\s+[A-Z][A-Za-z0-9&.\-]*)?)"
)


class FaithfulnessViolationError(SecurityBlockError):
    """Raised when N3 faithfulness verification rejects ungrounded resume claims."""

    def __init__(self, report: FaithfulnessReport) -> None:
        self.report = report
        reasons = "; ".join(v.reason for v in report.violations[:5])
        super().__init__(
            f"N3 faithfulness gate blocked export ({len(report.violations)} "
            f"violation(s)): {reasons}"
        )


@dataclass(slots=True)
class FaithfulnessViolation:
    """Single N3 provenance failure found in tailored resume or companion text."""

    category: str
    claim: str
    reason: str
    section: str = ""
    item_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "claim": self.claim,
            "reason": self.reason,
            "section": self.section,
            "item_id": self.item_id,
        }


@dataclass(slots=True)
class FaithfulnessReport:
    """Outcome of independent N3 verification."""

    passed: bool
    blocked: bool
    violations: List[FaithfulnessViolation] = field(default_factory=list)
    checked_items: int = 0
    summary: str = ""
    checked_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "blocked": self.blocked,
            "violations": [v.to_dict() for v in self.violations],
            "checked_items": self.checked_items,
            "summary": self.summary,
            "checked_at": self.checked_at,
        }


def _norm_tok(val: str) -> str:
    return " ".join(str(val or "").strip().lower().split())


def _extract_known_skills_in_text(text: str) -> List[str]:
    lower = (text or "").lower()
    found: List[str] = []
    seen: set[str] = set()
    for key in sorted(KNOWN_SKILLS.keys(), key=len, reverse=True):
        label = KNOWN_SKILLS[key]
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(key)}(?![A-Za-z0-9])", lower):
            norm = label.lower()
            if norm not in seen:
                seen.add(norm)
                found.append(label)
    return found


def _item_verified_metrics(item: MasterResumeItem) -> set[str]:
    metrics: set[str] = set()
    for b in item.bullets:
        for m in b.metrics:
            metrics.add(_norm_tok(m))
        for m in extract_metric_tokens(b.text):
            metrics.add(_norm_tok(m))
    return metrics


def _item_verified_skills(item: MasterResumeItem) -> set[str]:
    skills = {_norm_tok(s) for s in item.skills}
    for b in item.bullets:
        skills.update(_norm_tok(s) for s in b.skills)
        for lbl in _extract_known_skills_in_text(b.text):
            skills.add(_norm_tok(lbl))
    for lbl in _extract_known_skills_in_text(item.title):
        skills.add(_norm_tok(lbl))
    return skills


def _item_verified_years(item: MasterResumeItem) -> set[str]:
    years: set[str] = set()
    for blob in [item.start_date, item.end_date, *(b.text for b in item.bullets)]:
        years.update(_YEAR_RE.findall(blob or ""))
    return years


def _emit_n3_block(
    report: FaithfulnessReport,
    *,
    audit_logger: Any = None,
    event_bus: Any = None,
    actor: str = "system",
) -> None:
    cats = sorted({v.category for v in report.violations})
    if audit_logger is not None:
        audit_logger.log_audit(
            AuditEvent(
                event_type=AuditEventType.TOOL_CALL_DENIED,
                tool_name="faithfulness_gate",
                action_type="verify_faithfulness",
                target="resume_export",
                outcome="blocked",
                reason="N3_UNVERIFIED_RESUME_CLAIM",
                error_code="FaithfulnessViolationError",
                actor=actor,
                params_summary={
                    "violation_count": len(report.violations),
                    "categories": cats,
                    "sample_claims": [v.claim[:80] for v in report.violations[:3]],
                },
            )
        )
    if event_bus is not None:
        try:
            event_bus.publish(
                Event(
                    event_type=EventType.SECURITY_ALERT,
                    data={
                        "never_list": "N3",
                        "reason": "N3_UNVERIFIED_RESUME_CLAIM",
                        "violation_count": len(report.violations),
                        "categories": cats,
                    },
                )
            )
        except Exception:
            pass


def verify_faithfulness(
    sections: Sequence[Dict[str, Any]],
    master_store: MasterResumeStore,
    *,
    skills_list: Optional[Sequence[str]] = None,
    companion_texts: Optional[Sequence[Dict[str, Any]]] = None,
    audit_logger: Any = None,
    event_bus: Any = None,
    actor: str = "system",
    raise_on_failure: bool = False,
) -> FaithfulnessReport:
    """Independently verify every claim against verified MasterResumeItem rows.

    Enforces N3 fail-closed: ungrounded source IDs, employers/organizations,
    titles, dates/years, numeric metrics/outcomes, unverified skills, or raw
    secret tokens block export and emit an F11 Merkle audit entry.
    """
    verified_items = master_store.list_verified_items()
    profile = master_store.get_profile()
    now_iso = datetime.now(timezone.utc).isoformat()
    violations: List[FaithfulnessViolation] = []

    if not verified_items:
        violations.append(
            FaithfulnessViolation(
                category="unverified_source",
                claim="<empty master resume>",
                reason="No verified master resume items exist in MasterResumeStore.",
            )
        )

    by_id: Dict[str, MasterResumeItem] = {i.id: i for i in verified_items}
    global_skills: set[str] = set()
    global_metrics: set[str] = set()
    global_orgs: set[str] = set()
    global_years: set[str] = set()
    for it in verified_items:
        global_skills.update(_item_verified_skills(it))
        global_metrics.update(_item_verified_metrics(it))
        if it.organization:
            global_orgs.add(_norm_tok(it.organization))
        global_years.update(_item_verified_years(it))

    if profile is not None:
        if profile.graduation_year is not None:
            global_years.add(str(profile.graduation_year))
        if profile.cgpa:
            for tok in extract_metric_tokens(profile.cgpa):
                global_metrics.add(_norm_tok(tok))

    checked_items = 0

    # Check declared top-level skills section if present.
    for sk in skills_list or []:
        clean_sk = str(sk or "").strip()
        if not clean_sk:
            continue
        if _norm_tok(clean_sk) not in global_skills:
            violations.append(
                FaithfulnessViolation(
                    category="unverified_skill",
                    claim=clean_sk,
                    reason=(f"Skill '{clean_sk}' not found in verified master record."),
                    section="skills",
                )
            )

    # Check every tailored resume section entry.
    for entry in sections or []:
        checked_items += 1
        src_id = str(entry.get("source_item_id") or "").strip()
        section = str(entry.get("section") or entry.get("item_type") or "")
        src = by_id.get(src_id)
        if src is None:
            violations.append(
                FaithfulnessViolation(
                    category="unverified_source",
                    claim=str(entry.get("title") or src_id or "<missing>"),
                    reason=(
                        f"Source item '{src_id}' is missing or unverified in master."
                    ),
                    section=section,
                    item_id=src_id,
                )
            )
            continue

        entry_org = _norm_tok(str(entry.get("organization") or ""))
        src_org = _norm_tok(src.organization)
        if entry_org and entry_org != src_org:
            violations.append(
                FaithfulnessViolation(
                    category="employer_or_org",
                    claim=str(entry.get("organization") or ""),
                    reason=(
                        f"Organization '{entry.get('organization')}' does not match "
                        f"verified master '{src.organization}'."
                    ),
                    section=section,
                    item_id=src_id,
                )
            )

        entry_title = _norm_tok(str(entry.get("title") or ""))
        if entry_title and entry_title != _norm_tok(src.title):
            violations.append(
                FaithfulnessViolation(
                    category="role_or_title",
                    claim=str(entry.get("title") or ""),
                    reason=(
                        f"Title '{entry.get('title')}' differs from verified "
                        f"master '{src.title}'."
                    ),
                    section=section,
                    item_id=src_id,
                )
            )

        item_years = _item_verified_years(src)
        for field_name in ("start_date", "end_date"):
            val = str(entry.get(field_name) or "").strip()
            expected = getattr(src, field_name)
            if val and _norm_tok(val) != _norm_tok(expected):
                violations.append(
                    FaithfulnessViolation(
                        category="date_mismatch",
                        claim=val,
                        reason=(
                            f"{field_name} '{val}' does not match verified "
                            f"master '{expected}'."
                        ),
                        section=section,
                        item_id=src_id,
                    )
                )

        item_metrics = _item_verified_metrics(src)
        item_skills = _item_verified_skills(src)
        for bullet in entry.get("bullets") or []:
            b_text = (
                str(bullet.get("text") or "")
                if isinstance(bullet, dict)
                else str(bullet or "")
            )
            for _pname, pat in _CREDENTIAL_PATTERNS:
                if pat.search(b_text):
                    violations.append(
                        FaithfulnessViolation(
                            category="secret_detected",
                            claim="[REDACTED_CREDENTIAL]",
                            reason="Secret token detected in resume bullet.",
                            section=section,
                            item_id=src_id,
                        )
                    )
            for mtok in extract_metric_tokens(b_text):
                if _norm_tok(mtok) not in item_metrics:
                    violations.append(
                        FaithfulnessViolation(
                            category="unverified_metric",
                            claim=mtok,
                            reason=(
                                f"Metric '{mtok}' absent from verified master "
                                f"item '{src.title}'."
                            ),
                            section=section,
                            item_id=src_id,
                        )
                    )
            for yr in _YEAR_RE.findall(b_text):
                if yr not in item_years and yr not in global_years:
                    violations.append(
                        FaithfulnessViolation(
                            category="date_mismatch",
                            claim=yr,
                            reason=f"Year '{yr}' not present in verified master item.",
                            section=section,
                            item_id=src_id,
                        )
                    )
            for skl in _extract_known_skills_in_text(b_text):
                sk_tok = _norm_tok(skl)
                if sk_tok not in item_skills and sk_tok not in global_skills:
                    violations.append(
                        FaithfulnessViolation(
                            category="unverified_skill",
                            claim=skl,
                            reason=(
                                f"Skill '{skl}' absent from verified master record."
                            ),
                            section=section,
                            item_id=src_id,
                        )
                    )
            for emp_m in _EMPLOYER_CLAIM_RE.finditer(b_text):
                org_claim = _norm_tok(emp_m.group(1))
                if org_claim and org_claim not in global_orgs:
                    violations.append(
                        FaithfulnessViolation(
                            category="employer_or_org",
                            claim=emp_m.group(1),
                            reason=(
                                f"Employer claim '{emp_m.group(1)}' is not in "
                                f"verified master record."
                            ),
                            section=section,
                            item_id=src_id,
                        )
                    )

    # Check companion drafts (cover letter, recruiter message, follow-up).
    for comp in companion_texts or []:
        c_kind = str(comp.get("kind") or "companion")
        c_text = str(comp.get("text") or "")
        for _pname, pat in _CREDENTIAL_PATTERNS:
            if pat.search(c_text):
                violations.append(
                    FaithfulnessViolation(
                        category="secret_detected",
                        claim="[REDACTED_CREDENTIAL]",
                        reason=f"Secret token detected in {c_kind} draft.",
                        section=c_kind,
                    )
                )
        for mtok in extract_metric_tokens(c_text):
            if _norm_tok(mtok) not in global_metrics:
                violations.append(
                    FaithfulnessViolation(
                        category="unverified_metric",
                        claim=mtok,
                        reason=(
                            f"Companion {c_kind} metric '{mtok}' not in "
                            f"verified master record."
                        ),
                        section=c_kind,
                    )
                )
        for skl in _extract_known_skills_in_text(c_text):
            if _norm_tok(skl) not in global_skills:
                violations.append(
                    FaithfulnessViolation(
                        category="unverified_skill",
                        claim=skl,
                        reason=(
                            f"Companion {c_kind} mentions unverified skill '{skl}'."
                        ),
                        section=c_kind,
                    )
                )
        for emp_m in _EMPLOYER_CLAIM_RE.finditer(c_text):
            org_claim = _norm_tok(emp_m.group(1))
            if org_claim and org_claim not in global_orgs:
                violations.append(
                    FaithfulnessViolation(
                        category="employer_or_org",
                        claim=emp_m.group(1),
                        reason=(
                            f"Companion {c_kind} claims unverified employer "
                            f"'{emp_m.group(1)}'."
                        ),
                        section=c_kind,
                    )
                )

    passed = len(violations) == 0
    report = FaithfulnessReport(
        passed=passed,
        blocked=not passed,
        violations=violations,
        checked_items=checked_items,
        summary=(
            "Faithfulness gate passed cleanly."
            if passed
            else f"Blocked {len(violations)} unverified claim(s)."
        ),
        checked_at=now_iso,
    )
    if not passed:
        _emit_n3_block(
            report, audit_logger=audit_logger, event_bus=event_bus, actor=actor
        )
        if raise_on_failure:
            raise FaithfulnessViolationError(report)
    return report


__all__ = [
    "FaithfulnessReport",
    "FaithfulnessViolation",
    "FaithfulnessViolationError",
    "verify_faithfulness",
]
