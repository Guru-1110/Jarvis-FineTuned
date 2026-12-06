"""FastAPI routes for F18 DSA Revision Engine."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

dsa_router = APIRouter(prefix="/v1/dsa", tags=["dsa"])


class DSAProblemCreateRequest(BaseModel):
    name: str
    platform: str = "leetcode"
    pattern: str
    brute_force: str
    final_idea: str
    mistakes: str = ""
    time_minutes: int = 30
    solved_without_help: bool = False
    difficulty: str = "medium"
    notes: str = ""
    logged_date: Optional[str] = None


class DSARevisionCompleteRequest(BaseModel):
    solved_without_help: bool
    time_minutes: int = 20
    mistakes: str = ""
    done_date: Optional[str] = None


class DSADrillStartRequest(BaseModel):
    pattern: Optional[str] = None
    problem_id: Optional[str] = None
    target_minutes: int = 15


class DSADrillFinishRequest(BaseModel):
    fixed_without_help: bool
    elapsed_minutes: int
    notes: str = ""


def _open_dsa_engine(request: Request):
    from openjarvis.core.paths import get_config_dir
    from openjarvis.learning.dsa_engine import DSAEngine

    db_path = getattr(request.app.state, "dsa_db_path", None) or str(
        get_config_dir() / "dsa.db"
    )
    return DSAEngine(db_path=db_path)


def _ensure_not_killed(request: Request) -> None:
    from openjarvis.security.kill_switch import get_kill_switch

    ks = getattr(request.app.state, "kill_switch", None) or get_kill_switch()
    if ks.is_engaged():
        raise HTTPException(
            status_code=423,
            detail="Kill switch engaged: DSA engine mutation blocked.",
        )


@dsa_router.get("/problems")
def list_problems(request: Request, pattern: Optional[str] = None):
    eng = _open_dsa_engine(request)
    try:
        return {"problems": [p.to_dict() for p in eng.list_problems(pattern=pattern)]}
    finally:
        eng.close()


@dsa_router.post("/problems")
def log_problem(req: DSAProblemCreateRequest, request: Request):
    _ensure_not_killed(request)
    eng = _open_dsa_engine(request)
    try:
        prob = eng.log_problem(
            req.name,
            platform=req.platform,
            pattern=req.pattern,
            brute_force=req.brute_force,
            final_idea=req.final_idea,
            mistakes=req.mistakes,
            time_minutes=req.time_minutes,
            solved_without_help=req.solved_without_help,
            difficulty=req.difficulty,
            notes=req.notes,
            logged_date=req.logged_date,
        )
        revs = eng.list_revisions(problem_id=prob.id)
        return {
            "problem": prob.to_dict(),
            "revisions": [r.to_dict() for r in revs],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        eng.close()


@dsa_router.get("/due")
def list_due(request: Request, date: Optional[str] = None):
    eng = _open_dsa_engine(request)
    try:
        revs = eng.get_due_revisions(as_of_date=date)
        return {"due_revisions": [r.to_dict() for r in revs]}
    finally:
        eng.close()


@dsa_router.post("/revisions/{revision_id}/complete")
def complete_revision(
    revision_id: str,
    req: DSARevisionCompleteRequest,
    request: Request,
):
    _ensure_not_killed(request)
    eng = _open_dsa_engine(request)
    try:
        done_rev, next_rev = eng.complete_revision(
            revision_id,
            solved_without_help=req.solved_without_help,
            time_minutes=req.time_minutes,
            mistakes=req.mistakes,
            done_date=req.done_date,
        )
        return {
            "completed": done_rev.to_dict(),
            "next_revision": next_rev.to_dict() if next_rev else None,
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        eng.close()


@dsa_router.get("/dashboard")
def dashboard(request: Request, date: Optional[str] = None):
    eng = _open_dsa_engine(request)
    try:
        return {
            "weekly_hint_free": eng.weekly_hint_free_rate(as_of_date=date),
            "weak_patterns": eng.weak_patterns(),
        }
    finally:
        eng.close()


@dsa_router.post("/drills/start")
def start_drill(req: DSADrillStartRequest, request: Request):
    _ensure_not_killed(request)
    eng = _open_dsa_engine(request)
    try:
        drill = eng.start_debug_drill(
            pattern=req.pattern,
            problem_id=req.problem_id,
            target_minutes=req.target_minutes,
        )
        return {"drill": drill.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    finally:
        eng.close()


@dsa_router.post("/drills/{drill_id}/finish")
def finish_drill(drill_id: str, req: DSADrillFinishRequest, request: Request):
    _ensure_not_killed(request)
    eng = _open_dsa_engine(request)
    try:
        drill = eng.finish_debug_drill(
            drill_id,
            fixed_without_help=req.fixed_without_help,
            elapsed_minutes=req.elapsed_minutes,
            notes=req.notes,
        )
        return {"drill": drill.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    finally:
        eng.close()


__all__ = ["dsa_router"]
