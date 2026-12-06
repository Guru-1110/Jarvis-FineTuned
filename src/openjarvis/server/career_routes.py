"""FastAPI routes for F19–F21 Career Core (Tracker, Master Resume, Tailoring)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from openjarvis.career.jd_analyzer import JDAnalyzer
from openjarvis.career.master_resume import BASE_VARIANTS, MasterResumeStore
from openjarvis.career.tracker import PIPELINE_STAGES, CareerTrackerStore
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


def _open_master(request: Request) -> MasterResumeStore:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return MasterResumeStore(db_path=db_path, audit_logger=audit, kill_switch=ks)


def _open_jd_analyzer(request: Request) -> JDAnalyzer:
    from openjarvis.core.paths import get_config_dir

    db_path = getattr(request.app.state, "career_db_path", None) or str(
        get_config_dir() / "career.db"
    )
    audit = getattr(request.app.state, "audit_logger", None)
    ks = getattr(request.app.state, "kill_switch", None)
    return JDAnalyzer(db_path=db_path, audit_logger=audit, kill_switch=ks)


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
