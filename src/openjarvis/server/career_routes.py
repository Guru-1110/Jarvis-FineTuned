"""FastAPI routes for F19–F21 Career Core (Tracker, Master Resume, Tailoring)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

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
