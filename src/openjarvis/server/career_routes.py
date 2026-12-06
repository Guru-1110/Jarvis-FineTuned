"""FastAPI routes for F19–F21 Career Core (Tracker, Master Resume, Tailoring)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from openjarvis.career.defense import DefenseRequiredError, DefenseStore
from openjarvis.career.exporter import ATSExporter, PageLimitExceededError
from openjarvis.career.faithfulness import FaithfulnessViolationError
from openjarvis.career.jd_analyzer import JDAnalyzer
from openjarvis.career.master_resume import BASE_VARIANTS, MasterResumeStore
from openjarvis.career.prep_kits import PrepKitStore, render_one_page_markdown
from openjarvis.career.programs import ProgramTrackerStore, build_weekly_review
from openjarvis.career.tailoring import TailoringEngine
from openjarvis.career.tracker import PIPELINE_STAGES, CareerTrackerStore
from openjarvis.learning.dsa_engine import DSAEngine
from openjarvis.security.boundary import SecurityBlockError

career_router = APIRouter(prefix="/v1/career", tags=["career"])


class OpportunityCreateRequest(BaseModel):
    company: str
    role: str
    location: str = ""
    eligibility: str = ""
    graduation_year: Optional[int] = None
    deadline_at: Optional[str] = None
    link: str = ""
    source: str = "manual"
    status: str = "Discovered"
    notes: str = ""
    actor: str = "user"
    user_confirmed: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)


class OpportunityStatusRequest(BaseModel):
    status: str
    actor: str = "user"
    user_confirmed: bool = False
    notes: Optional[str] = None


class TestRoundCreateRequest(BaseModel):
    round_name: str
    scheduled_at: Optional[str] = None
    mode: str = "online"
    sections: List[str] = Field(default_factory=list)
    syllabus_link: str = ""
    result: str = "pending"
    notes: str = ""


class TestRoundUpdateRequest(BaseModel):
    result: Optional[str] = None
    scheduled_at: Optional[str] = None
    notes: Optional[str] = None


class CandidateProfileRequest(BaseModel):
    full_name: str
    email: str = ""
    phone: str = ""
    address: str = ""
    linkedin: str = ""
    github: str = ""
    portfolio: str = ""
    graduation_year: Optional[int] = None
    cgpa: str = ""


class MasterResumeItemRequest(BaseModel):
    item_type: str
    title: str
    organization: str = ""
    start_date: str = ""
    end_date: str = ""
    location: str = ""
    skills: List[str] = Field(default_factory=list)
    base_variants: List[str] = Field(default_factory=list)
    bullets: List[Any] = Field(default_factory=list)
    user_confirmed: bool = True
    actor: str = "user"
    source: str = "user_manual"


class CompanyFormatNoteRequest(BaseModel):
    layout_style: str = "single_column_ats"
    section_order: List[str] = Field(default_factory=list)
    max_bullets_per_item: int = 3
    font_family: str = "Helvetica"
    max_pages: int = 1
    notes: str = ""


class JDIngestAnalyzeRequest(BaseModel):
    source_kind: str = "paste"
    raw_text: str = ""
    url: str = ""
    pdf_path: Optional[str] = None
    company: str = ""
    role: str = ""
    base_variant: str = "sde_fullstack"


class TailorCreateRequest(BaseModel):
    jd_id: str
    base_variant: str = "sde_fullstack"
    opportunity_id: str = ""
    company_name: Optional[str] = None


class DiffReviewRequest(BaseModel):
    decisions: Dict[str, str] = Field(default_factory=dict)


class CompanionDraftRequest(BaseModel):
    kind: str = "cover_letter"
    target_company: str = ""
    target_role: str = ""
    recipient_name: str = "Hiring Team"


class ResumeExportRequest(BaseModel):
    output_dir: Optional[str] = None
    formats: List[str] = Field(default_factory=lambda: ["docx", "pdf"])
    opportunity_id: str = ""
    extra_sections: Optional[List[Dict[str, Any]]] = None
    companion_texts: Optional[List[Dict[str, Any]]] = None


class DefenseStartRequest(BaseModel):
    subject_type: str
    subject_id: str
    subject_label: str = ""
    skills: List[str] = Field(default_factory=list)


class DefenseSubmitRequest(BaseModel):
    explanation: str
    follow_up_answers: Dict[str, str] = Field(default_factory=dict)


class DefenseGradeRequest(BaseModel):
    passed: bool
    actor: str = "user"
    user_confirmed: bool = False
    feedback: str = ""


class InterviewReadyRequest(BaseModel):
    subject_type: str
    subject_id: str
    actor: str = "user"
    user_confirmed: bool = False


class PrepKitCreateRequest(BaseModel):
    company: str
    opportunity_id: str = ""
    round_id: str = ""
    test_format: str = ""
    sections: List[str] = Field(default_factory=list)
    timing_minutes: int = 90
    scheduled_at: Optional[str] = None
    past_question_links: List[str] = Field(default_factory=list)
    checklist_notes: str = ""


class PrepKitLinkRequest(BaseModel):
    url: str


class ProgramCreateRequest(BaseModel):
    name: str
    provider: str = ""
    category: str = "program"
    status: str = "active"
    deadline_at: Optional[str] = None
    next_step: str = ""
    pause_reason: str = ""
    resume_at: Optional[str] = None
    link: str = ""
    notes: str = ""


class ProgramPauseRequest(BaseModel):
    pause_reason: str
    resume_at: str


class ProgramResumeRequest(BaseModel):
    next_step: Optional[str] = None
    status: str = "active"


def _open_tracker(request: Request) -> CareerTrackerStore:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    sched_db = getattr(request.app.state, "scheduler_db_path", None)
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return CareerTrackerStore(
        db_path=db_path,
        scheduler_db_path=sched_db,
        audit_logger=audit,
        kill_switch=ks,
    )


def _open_prep_kits(request: Request) -> PrepKitStore:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return PrepKitStore(db_path=db_path, audit_logger=audit, kill_switch=ks)


def _open_dsa(request: Request) -> DSAEngine:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "dsa_db_path", None) or str(
        get_config_dir() / "dsa.db"
    )
    return DSAEngine(db_path=db_path)


def _open_programs(request: Request) -> ProgramTrackerStore:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    sched_db = getattr(request.app.state, "scheduler_db_path", None)
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return ProgramTrackerStore(
        db_path=db_path,
        scheduler_db_path=sched_db,
        audit_logger=audit,
        kill_switch=ks,
    )


def _open_master(request: Request) -> MasterResumeStore:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return MasterResumeStore(db_path=db_path, audit_logger=audit, kill_switch=ks)


def _open_defense(request: Request) -> DefenseStore:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    bus = getattr(request.app.state, "event_bus", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return DefenseStore(
        db_path=db_path, audit_logger=audit, event_bus=bus, kill_switch=ks
    )


def _open_jd_analyzer(request: Request) -> JDAnalyzer:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return JDAnalyzer(db_path=db_path, audit_logger=audit, kill_switch=ks)


def _open_tailoring(request: Request) -> TailoringEngine:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return TailoringEngine(db_path=db_path, audit_logger=audit, kill_switch=ks)


def _open_exporter(request: Request) -> ATSExporter:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return ATSExporter(db_path=db_path, audit_logger=audit, kill_switch=ks)


def _ensure_not_killed(request: Request) -> None:
    from openjarvis.security.kill_switch import get_kill_switch

    ks = getattr(request.app.state, "kill_switch", None) or get_kill_switch()
    if ks.is_engaged():
        raise HTTPException(
            status_code=423,
            detail="Kill switch engaged: career mutation blocked.",
        )


@career_router.get("/stages")
def list_pipeline_stages():
    return {"stages": list(PIPELINE_STAGES)}


@career_router.get("/opportunities")
def list_opportunities(
    request: Request,
    status: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = 50,
):
    store = _open_tracker(request)
    try:
        if q:
            items = store.search_opportunities(q, limit=limit)
        else:
            items = store.list_opportunities(status=status, limit=limit)
        return {"opportunities": [o.to_dict() for o in items]}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        store.close()


@career_router.post("/opportunities")
def create_opportunity(req: OpportunityCreateRequest, request: Request):
    _ensure_not_killed(request)
    store = _open_tracker(request)
    try:
        opp = store.create_opportunity(
            req.company,
            req.role,
            location=req.location,
            eligibility=req.eligibility,
            graduation_year=req.graduation_year,
            deadline_at=req.deadline_at,
            link=req.link,
            source=req.source,
            status=req.status,
            notes=req.notes,
            metadata=req.metadata,
            actor=req.actor,
            user_confirmed=req.user_confirmed,
        )
        return {"opportunity": opp.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        store.close()


@career_router.get("/opportunities/{opp_id}")
def get_opportunity(opp_id: str, request: Request):
    store = _open_tracker(request)
    try:
        opp = store.get_opportunity(opp_id)
        if opp is None:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        rounds = [r.to_dict() for r in store.list_test_rounds(opp_id)]
        return {"opportunity": opp.to_dict(), "rounds": rounds}
    finally:
        store.close()


@career_router.patch("/opportunities/{opp_id}/status")
def transition_opportunity_status(
    opp_id: str, req: OpportunityStatusRequest, request: Request
):
    _ensure_not_killed(request)
    store = _open_tracker(request)
    try:
        opp = store.transition_status(
            opp_id,
            req.status,
            actor=req.actor,
            user_confirmed=req.user_confirmed,
            notes=req.notes,
        )
        return {"opportunity": opp.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        store.close()


@career_router.post("/opportunities/{opp_id}/rounds")
def add_test_round(opp_id: str, req: TestRoundCreateRequest, request: Request):
    _ensure_not_killed(request)
    store = _open_tracker(request)
    try:
        rnd = store.add_test_round(
            opp_id,
            req.round_name,
            scheduled_at=req.scheduled_at,
            mode=req.mode,
            sections=req.sections,
            syllabus_link=req.syllabus_link,
            result=req.result,
            notes=req.notes,
        )
        return {"round": rnd.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        store.close()


@career_router.get("/opportunities/{opp_id}/rounds")
def list_opportunity_rounds(opp_id: str, request: Request):
    store = _open_tracker(request)
    try:
        if store.get_opportunity(opp_id) is None:
            raise HTTPException(status_code=404, detail="Opportunity not found")
        return {"rounds": [r.to_dict() for r in store.list_test_rounds(opp_id)]}
    finally:
        store.close()


@career_router.patch("/rounds/{round_id}")
def update_round(round_id: str, req: TestRoundUpdateRequest, request: Request):
    _ensure_not_killed(request)
    store = _open_tracker(request)
    try:
        rnd = store.update_test_round(
            round_id,
            result=req.result,
            scheduled_at=req.scheduled_at,
            notes=req.notes,
        )
        return {"round": rnd.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        store.close()


@career_router.get("/master/variants")
def list_base_variants(request: Request):
    master = _open_master(request)
    try:
        summary = master.get_base_variants_summary()
        return {
            "base_variants": list(BASE_VARIANTS),
            "counts": {k: len(v) for k, v in summary.items()},
        }
    finally:
        master.close()


@career_router.put("/master/profile")
def set_candidate_profile(req: CandidateProfileRequest, request: Request):
    _ensure_not_killed(request)
    master = _open_master(request)
    try:
        prof = master.set_profile(**req.model_dump())
        return {"profile": prof.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    finally:
        master.close()


@career_router.get("/master/profile")
def get_candidate_profile(request: Request):
    master = _open_master(request)
    try:
        prof = master.get_profile()
        return {"profile": prof.to_dict() if prof else None}
    finally:
        master.close()


@career_router.post("/master/items")
def add_master_item(req: MasterResumeItemRequest, request: Request):
    _ensure_not_killed(request)
    master = _open_master(request)
    try:
        item = master.add_item(**req.model_dump())
        return {"item": item.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        master.close()


@career_router.get("/master/items")
def list_master_items(
    request: Request,
    verified_only: bool = True,
    item_type: Optional[str] = None,
    variant: Optional[str] = None,
):
    master = _open_master(request)
    try:
        items = master.list_items(
            verified_only=verified_only, item_type=item_type, variant=variant
        )
        return {"items": [i.to_dict() for i in items]}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        master.close()


@career_router.put("/master/company-notes/{company}")
def upsert_company_note(company: str, req: CompanyFormatNoteRequest, request: Request):
    _ensure_not_killed(request)
    master = _open_master(request)
    try:
        note = master.upsert_company_format_note(
            company,
            layout_style=req.layout_style,
            section_order=req.section_order or None,
            max_bullets_per_item=req.max_bullets_per_item,
            font_family=req.font_family,
            max_pages=req.max_pages,
            notes=req.notes,
        )
        return {"company_note": note.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        master.close()


@career_router.post("/jd/analyze")
def ingest_and_analyze_jd(req: JDIngestAnalyzeRequest, request: Request):
    _ensure_not_killed(request)
    analyzer = _open_jd_analyzer(request)
    master = _open_master(request)
    try:
        jd = analyzer.ingest_jd(
            source_kind=req.source_kind,
            raw_text=req.raw_text,
            url=req.url,
            pdf_path=req.pdf_path,
            company=req.company,
            role=req.role,
        )
        report = analyzer.analyze_match_gap(jd, master, base_variant=req.base_variant)
        return {"jd": jd.to_dict(), "report": report.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        analyzer.close()
        master.close()


@career_router.post("/tailor")
def create_tailored_draft(req: TailorCreateRequest, request: Request):
    _ensure_not_killed(request)
    analyzer = _open_jd_analyzer(request)
    master = _open_master(request)
    engine = _open_tailoring(request)
    defense = _open_defense(request)
    try:
        jd = analyzer.get_jd(req.jd_id)
        if jd is None:
            raise HTTPException(status_code=404, detail="JD not found")
        draft = engine.create_tailored_draft(
            master,
            jd,
            base_variant=req.base_variant,
            opportunity_id=req.opportunity_id,
            company_name=req.company_name,
            defense_store=defense,
        )
        return {"draft": draft.to_dict()}
    except FaithfulnessViolationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "report": exc.report.to_dict()},
        ) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        analyzer.close()
        master.close()
        engine.close()
        defense.close()


@career_router.post("/drafts/{draft_id}/review")
def review_draft_diffs(draft_id: str, req: DiffReviewRequest, request: Request):
    _ensure_not_killed(request)
    engine = _open_tailoring(request)
    try:
        draft = engine.review_diffs(draft_id, req.decisions)
        return {"draft": draft.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()


@career_router.post("/drafts/{draft_id}/companion")
def create_companion_draft(draft_id: str, req: CompanionDraftRequest, request: Request):
    _ensure_not_killed(request)
    engine = _open_tailoring(request)
    master = _open_master(request)
    analyzer = _open_jd_analyzer(request)
    try:
        draft = engine.get_draft(draft_id)
        if draft is None:
            raise HTTPException(status_code=404, detail="Draft not found")
        jd = analyzer.get_jd(draft.jd_id)
        text = engine.generate_companion_draft(
            draft_id,
            req.kind,
            master,
            jd=jd,
            target_company=req.target_company,
            target_role=req.target_role,
            recipient_name=req.recipient_name,
        )
        return {"kind": req.kind, "text": text}
    except FaithfulnessViolationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "report": exc.report.to_dict()},
        ) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()
        master.close()
        analyzer.close()


@career_router.post("/drafts/{draft_id}/export")
def export_tailored_draft(draft_id: str, req: ResumeExportRequest, request: Request):
    _ensure_not_killed(request)
    from openjarvis.core.paths import get_config_dir

    engine = _open_tailoring(request)
    master = _open_master(request)
    exporter = _open_exporter(request)
    try:
        draft = engine.get_draft(draft_id)
        if draft is None:
            raise HTTPException(status_code=404, detail="Draft not found")
        payload_or_draft: Any = draft
        if req.extra_sections is not None:
            payload_or_draft = {
                **draft.to_dict(),
                "sections": req.extra_sections,
            }
        out_dir = (
            req.output_dir
            or getattr(request.app.state, "career_export_dir", None)
            or str(get_config_dir() / "resume_exports")
        )
        res = exporter.export_resume(
            payload_or_draft,
            master,
            out_dir,
            formats=tuple(req.formats or ["docx", "pdf"]),
            opportunity_id=req.opportunity_id,
            companion_texts=req.companion_texts,
        )
        return res.to_dict()
    except FaithfulnessViolationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc), "report": exc.report.to_dict()},
        ) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except PageLimitExceededError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()
        master.close()
        exporter.close()


@career_router.get("/versions")
def list_resume_versions(
    request: Request,
    opportunity_id: Optional[str] = None,
    draft_id: Optional[str] = None,
):
    exporter = _open_exporter(request)
    try:
        vers = exporter.list_versions(opportunity_id=opportunity_id, draft_id=draft_id)
        return {"versions": [v.to_dict() for v in vers]}
    finally:
        exporter.close()


@career_router.post("/defense/start")
def start_defense_check(req: DefenseStartRequest, request: Request):
    _ensure_not_killed(request)
    defense = _open_defense(request)
    master = _open_master(request)
    try:
        chk = defense.start_check(
            req.subject_type,
            req.subject_id,
            subject_label=req.subject_label,
            master_store=master,
            skills=req.skills or None,
        )
        return {"check": chk.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        defense.close()
        master.close()


@career_router.post("/defense/{check_id}/submit")
def submit_defense_explanation(
    check_id: str, req: DefenseSubmitRequest, request: Request
):
    _ensure_not_killed(request)
    defense = _open_defense(request)
    try:
        chk = defense.submit_explanation(
            check_id,
            explanation=req.explanation,
            follow_up_answers=req.follow_up_answers,
        )
        return {"check": chk.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        defense.close()


@career_router.post("/defense/{check_id}/grade")
def grade_defense_check(check_id: str, req: DefenseGradeRequest, request: Request):
    _ensure_not_killed(request)
    defense = _open_defense(request)
    try:
        chk = defense.grade_check(
            check_id,
            passed=req.passed,
            actor=req.actor,
            user_confirmed=req.user_confirmed,
            feedback=req.feedback,
        )
        return {"check": chk.to_dict()}
    except DefenseRequiredError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        defense.close()


@career_router.post("/defense/interview-ready")
def mark_item_interview_ready(req: InterviewReadyRequest, request: Request):
    _ensure_not_killed(request)
    defense = _open_defense(request)
    try:
        chk = defense.mark_interview_ready(
            req.subject_type,
            req.subject_id,
            actor=req.actor,
            user_confirmed=req.user_confirmed,
        )
        return {"check": chk.to_dict()}
    except (DefenseRequiredError, SecurityBlockError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        defense.close()


@career_router.get("/defense/status")
def list_defense_status(
    request: Request,
    status: Optional[str] = None,
    subject_type: Optional[str] = None,
):
    defense = _open_defense(request)
    try:
        items = defense.list_checks(status=status, subject_type=subject_type)
        return {"checks": [c.to_dict() for c in items]}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        defense.close()


@career_router.post("/prep-kits")
def create_prep_kit(req: PrepKitCreateRequest, request: Request):
    _ensure_not_killed(request)
    kits = _open_prep_kits(request)
    tracker = _open_tracker(request)
    dsa = _open_dsa(request)
    try:
        kit = kits.build_kit(
            req.company,
            opportunity_id=req.opportunity_id,
            round_id=req.round_id,
            tracker=tracker,
            dsa_engine=dsa,
            test_format=req.test_format,
            sections=req.sections or None,
            timing_minutes=req.timing_minutes,
            scheduled_at=req.scheduled_at,
            past_question_links=req.past_question_links,
            checklist_notes=req.checklist_notes,
        )
        return {"prep_kit": kit.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        kits.close()
        tracker.close()
        dsa.close()


@career_router.get("/prep-kits")
def list_prep_kits(request: Request, company: Optional[str] = None):
    kits = _open_prep_kits(request)
    try:
        return {"prep_kits": [k.to_dict() for k in kits.list_kits(company=company)]}
    finally:
        kits.close()


@career_router.get("/prep-kits/{kit_id}")
def get_prep_kit(kit_id: str, request: Request):
    kits = _open_prep_kits(request)
    try:
        kit = kits.get_kit(kit_id)
        if kit is None:
            raise HTTPException(status_code=404, detail="PrepKit not found")
        return {"prep_kit": kit.to_dict()}
    finally:
        kits.close()


@career_router.post("/prep-kits/{kit_id}/links")
def add_prep_kit_link(kit_id: str, req: PrepKitLinkRequest, request: Request):
    _ensure_not_killed(request)
    kits = _open_prep_kits(request)
    try:
        kit = kits.add_past_question_link(kit_id, req.url)
        return {"prep_kit": kit.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        kits.close()


@career_router.get("/prep-kits/{kit_id}/markdown")
def get_prep_kit_markdown(kit_id: str, request: Request):
    kits = _open_prep_kits(request)
    try:
        kit = kits.get_kit(kit_id)
        if kit is None:
            raise HTTPException(status_code=404, detail="PrepKit not found")
        return {"markdown": render_one_page_markdown(kit)}
    finally:
        kits.close()


@career_router.post("/programs")
def add_program(req: ProgramCreateRequest, request: Request):
    _ensure_not_killed(request)
    progs = _open_programs(request)
    try:
        prog = progs.add_program(**req.model_dump())
        return {"program": prog.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        progs.close()


@career_router.get("/programs")
def list_programs(request: Request, status: Optional[str] = None):
    progs = _open_programs(request)
    try:
        items = progs.list_programs(status=status)
        return {"programs": [p.to_dict() for p in items]}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        progs.close()


@career_router.post("/programs/{prog_id}/pause")
def pause_program(prog_id: str, req: ProgramPauseRequest, request: Request):
    _ensure_not_killed(request)
    progs = _open_programs(request)
    try:
        prog = progs.pause_program(
            prog_id, pause_reason=req.pause_reason, resume_at=req.resume_at
        )
        return {"program": prog.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        progs.close()


@career_router.post("/programs/{prog_id}/resume")
def resume_program(prog_id: str, req: ProgramResumeRequest, request: Request):
    _ensure_not_killed(request)
    progs = _open_programs(request)
    try:
        prog = progs.resume_program(prog_id, next_step=req.next_step, status=req.status)
        return {"program": prog.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        progs.close()


@career_router.get("/weekly-review")
def get_weekly_review(
    request: Request, as_of: Optional[str] = None, window_days: int = 7
):
    tracker = _open_tracker(request)
    dsa = _open_dsa(request)
    defense = _open_defense(request)
    progs = _open_programs(request)
    try:
        rev = build_weekly_review(
            as_of=as_of,
            tracker=tracker,
            dsa_engine=dsa,
            defense_store=defense,
            program_store=progs,
            window_days=window_days,
        )
        return {"weekly_review": rev.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        tracker.close()
        dsa.close()
        defense.close()
        progs.close()
