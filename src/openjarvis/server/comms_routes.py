"""FastAPI routes for Phase 5 read-only Email Triage & Calendar Conflicts."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from openjarvis.connectors.calendar_sync import CalendarManager
from openjarvis.connectors.email_triage import EmailMessageInput, EmailTriageEngine
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.tools._stubs import ApprovalError

comms_router = APIRouter(prefix="/v1/comms", tags=["comms"])


class EmailTriageRequest(BaseModel):
    message_id: str
    sender: str = ""
    subject: str
    body: str
    received_at: str = ""
    thread_id: str = ""
    labels: List[str] = Field(default_factory=list)
    source: str = "gmail"


class ConfirmDeadlineRequest(BaseModel):
    actor: str = "user"
    user_confirmed: bool = False
    deadline_override: Optional[str] = None


class EmailDraftRequest(BaseModel):
    to: str
    subject: str
    body: str
    thread_id: str = ""
    in_reply_to: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)


class EmailSendExecuteRequest(BaseModel):
    approval_id: str
    draft_id: Optional[str] = None
    to: Optional[str] = None
    subject: Optional[str] = None
    body: Optional[str] = None
    thread_id: Optional[str] = None
    actor: str = "user"


class CalendarEventUpsertRequest(BaseModel):
    event_id: Optional[str] = None
    calendar_id: str = "primary"
    title: str
    start_at: str
    end_at: Optional[str] = None
    source: str = "gcalendar"
    location: str = ""
    description: str = ""
    response_status: str = ""
    attendees: List[str] = Field(default_factory=list)
    untrusted: bool = False


class CalendarWriteQueueRequest(BaseModel):
    action_type: str
    calendar_id: str = "primary"
    event_id: str = ""
    title: str = ""
    start_at: str = ""
    end_at: str = ""
    description: str = ""
    attendees: List[str] = Field(default_factory=list)


class CalendarWriteExecuteRequest(BaseModel):
    actor: str = "user"
    payload_override: Optional[Dict[str, Any]] = None


def _ensure_not_killed(request: Request) -> None:
    from openjarvis.security.kill_switch import get_kill_switch

    ks = getattr(request.app.state, "kill_switch", None) or get_kill_switch()
    if ks.is_engaged():
        raise HTTPException(
            status_code=423,
            detail="Kill switch engaged: communication mutation blocked.",
        )


def _open_email_engine(request: Request) -> EmailTriageEngine:
    from openjarvis.core.paths import get_config_dir

    base = get_config_dir()
    db_path = getattr(request.app.state, "email_triage_db_path", None) or str(
        base / "email_triage.db"
    )
    return EmailTriageEngine(
        db_path=db_path,
        pending_db_path=getattr(request.app.state, "pending_db_path", None),
        approval_db_path=getattr(request.app.state, "approval_db_path", None),
        scheduler_db_path=getattr(request.app.state, "scheduler_db_path", None),
        audit_logger=getattr(request.app.state, "audit_logger", None),
        kill_switch=getattr(request.app.state, "kill_switch", None),
    )


def _open_calendar_manager(request: Request) -> CalendarManager:
    from openjarvis.core.paths import get_config_dir

    base = get_config_dir()
    db_path = getattr(request.app.state, "calendar_db_path", None) or str(
        base / "calendar_sync.db"
    )
    return CalendarManager(
        db_path=db_path,
        approval_db_path=getattr(request.app.state, "approval_db_path", None),
        audit_logger=getattr(request.app.state, "audit_logger", None),
        kill_switch=getattr(request.app.state, "kill_switch", None),
    )


@comms_router.post("/email/triage")
def triage_email_endpoint(req: EmailTriageRequest, request: Request):
    _ensure_not_killed(request)
    engine = _open_email_engine(request)
    try:
        res = engine.triage_message(
            EmailMessageInput(
                message_id=req.message_id,
                sender=req.sender,
                subject=req.subject,
                body=req.body,
                received_at=req.received_at,
                thread_id=req.thread_id,
                labels=req.labels,
                source=req.source,
            )
        )
        return res.to_dict()
    finally:
        engine.close()


@comms_router.get("/email/triaged")
def list_triaged_emails(request: Request, limit: int = 50):
    engine = _open_email_engine(request)
    try:
        return {"items": engine.list_triaged(limit=limit)}
    finally:
        engine.close()


@comms_router.post("/email/deadlines/{item_id}/confirm")
def confirm_email_deadline(item_id: str, req: ConfirmDeadlineRequest, request: Request):
    _ensure_not_killed(request)
    engine = _open_email_engine(request)
    try:
        return engine.confirm_staged_deadline(
            item_id,
            actor=req.actor,
            user_confirmed=req.user_confirmed,
            deadline_override=req.deadline_override,
        )
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()


@comms_router.get("/email/drafts")
def list_email_drafts(request: Request, status: Optional[str] = None):
    engine = _open_email_engine(request)
    try:
        return {"drafts": [d.to_dict() for d in engine.list_drafts(status=status)]}
    finally:
        engine.close()


@comms_router.post("/email/drafts")
def create_email_draft(req: EmailDraftRequest, request: Request):
    _ensure_not_killed(request)
    engine = _open_email_engine(request)
    try:
        draft = engine.create_draft(
            to=req.to,
            subject=req.subject,
            body=req.body,
            thread_id=req.thread_id,
            in_reply_to=req.in_reply_to,
            metadata=req.metadata,
        )
        return {"draft": draft.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()


@comms_router.post("/email/drafts/{draft_id}/queue-send")
def queue_email_send(draft_id: str, request: Request):
    _ensure_not_killed(request)
    engine = _open_email_engine(request)
    try:
        draft, action = engine.queue_send_approval(draft_id)
        return {"draft": draft.to_dict(), "approval": action.to_dict()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()


@comms_router.post("/email/send")
def execute_email_send(req: EmailSendExecuteRequest, request: Request):
    _ensure_not_killed(request)
    engine = _open_email_engine(request)
    sender_fn = getattr(request.app.state, "email_sender_fn", None)
    try:
        draft = engine.execute_approved_send(
            req.approval_id,
            draft_id=req.draft_id,
            to=req.to,
            subject=req.subject,
            body=req.body,
            thread_id=req.thread_id,
            actor=req.actor,
            sender_fn=sender_fn,
        )
        return {"draft": draft.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        engine.close()


@comms_router.get("/calendar/events")
def list_calendar_events(
    request: Request,
    start_after: Optional[str] = None,
    end_before: Optional[str] = None,
):
    mgr = _open_calendar_manager(request)
    try:
        events = mgr.list_events(start_after=start_after, end_before=end_before)
        return {"events": [e.to_dict() for e in events]}
    finally:
        mgr.close()


@comms_router.post("/calendar/events")
def upsert_calendar_event(req: CalendarEventUpsertRequest, request: Request):
    _ensure_not_killed(request)
    mgr = _open_calendar_manager(request)
    try:
        ev = mgr.upsert_event(
            event_id=req.event_id,
            calendar_id=req.calendar_id,
            title=req.title,
            start_at=req.start_at,
            end_at=req.end_at,
            source=req.source,
            location=req.location,
            description=req.description,
            response_status=req.response_status,
            attendees=req.attendees,
            untrusted=req.untrusted,
        )
        return {"event": ev.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        mgr.close()


@comms_router.get("/calendar/conflicts")
def detect_calendar_conflicts(
    request: Request,
    start_after: Optional[str] = None,
    end_before: Optional[str] = None,
):
    mgr = _open_calendar_manager(request)
    try:
        conflicts = mgr.detect_conflicts(
            career_db_path=getattr(request.app.state, "career_db_path", None),
            scheduler_db_path=getattr(request.app.state, "scheduler_db_path", None),
            planner_db_path=getattr(request.app.state, "planner_db_path", None),
            start_after=start_after,
            end_before=end_before,
        )
        return {"conflicts": [c.to_dict() for c in conflicts]}
    finally:
        mgr.close()


@comms_router.post("/calendar/writes")
def queue_calendar_write(req: CalendarWriteQueueRequest, request: Request):
    _ensure_not_killed(request)
    mgr = _open_calendar_manager(request)
    try:
        proposal, action = mgr.queue_event_write(
            req.action_type,
            calendar_id=req.calendar_id,
            event_id=req.event_id,
            title=req.title,
            start_at=req.start_at,
            end_at=req.end_at,
            description=req.description,
            attendees=req.attendees,
        )
        return {"proposal": proposal.to_dict(), "approval": action.to_dict()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        mgr.close()


@comms_router.post("/calendar/writes/{approval_id}/execute")
def execute_calendar_write(
    approval_id: str, req: CalendarWriteExecuteRequest, request: Request
):
    _ensure_not_killed(request)
    mgr = _open_calendar_manager(request)
    executor_fn = getattr(request.app.state, "calendar_executor_fn", None)
    try:
        proposal = mgr.execute_approved_write(
            approval_id,
            payload_override=req.payload_override,
            actor=req.actor,
            executor_fn=executor_fn,
        )
        return {"proposal": proposal.to_dict()}
    except SecurityBlockError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    finally:
        mgr.close()


__all__ = ["comms_router"]
