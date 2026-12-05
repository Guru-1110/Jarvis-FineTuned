"""REST endpoints for the proactive-agent approval queue."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from openjarvis.security.kill_switch import (
    KillSwitchEngagedError,
    get_kill_switch,
)
from openjarvis.security.types import (
    AuditEvent,
    AuditEventType,
    AuditWriteError,
    redact,
)
from openjarvis.tools._stubs import (
    ApprovalExpiredError,
    ApprovalHashMismatchError,
    ApprovalStateError,
)
from openjarvis.tools.approval_store import (
    ApprovalStore,
    PendingAction,
)

try:
    from fastapi import APIRouter, Body, HTTPException, Request
    from pydantic import BaseModel
except ImportError:
    raise ImportError("fastapi is required for approval routes")

logger = logging.getLogger(__name__)

router = APIRouter()

# Singletons preserved across importlib.reload (F9b/F10/F11)
_store: Optional[ApprovalStore] = globals().get("_store")
_audit_logger: Optional[Any] = globals().get("_audit_logger")
_bus: Optional[Any] = globals().get("_bus")


class ApprovalDecisionBody(BaseModel):
    """Optional hash confirmation supplied by an approval screen."""

    action_hash: Optional[str] = None
    expected_hash: Optional[str] = None


def _get_store() -> ApprovalStore:
    global _store
    if _store is None:
        _store = ApprovalStore()
    return _store


def _audit_context(request: Request) -> tuple[Optional[Any], Optional[Any], str]:
    app_state = getattr(getattr(request, "app", None), "state", None)
    audit_logger = getattr(app_state, "audit_logger", None) or _audit_logger
    bus = getattr(app_state, "bus", None) or _bus
    header_actor = request.headers.get("X-OpenJarvis-Actor") if request else None
    if header_actor:
        actor = str(redact(header_actor))
    elif request is not None and request.client is not None:
        actor = f"http:{request.client.host}"
    else:
        actor = "http_api"
    return audit_logger, bus, actor


def _emit_route_audit(
    audit_logger: Optional[Any],
    bus: Optional[Any],
    event_type: AuditEventType,
    *,
    action: Optional[PendingAction] = None,
    action_id: str = "",
    outcome: str = "",
    reason: str = "",
    error_code: str = "",
    actor: str = "http_api",
    fail_closed: bool = False,
) -> None:
    if audit_logger is None and bus is None:
        return
    ev = AuditEvent(
        event_type=event_type,
        tool_name=action.action_type if action else "",
        action_type=action.action_type if action else "",
        target=str(redact(action.target)) if action else "",
        risk_tier=action.tier if action else "",
        source_run=action.source_run if action else "",
        approval_id=action.id if action else action_id,
        action_hash=action.action_hash if action else "",
        outcome=outcome,
        reason=str(redact(reason)),
        error_code=str(redact(error_code)),
        params_summary=redact(action.payload) if action else {},
        actor=str(redact(actor)),
    )
    persisted = False
    if audit_logger is not None:
        try:
            audit_logger.log_audit(ev)
            persisted = True
        except Exception as exc:
            if fail_closed:
                raise AuditWriteError(
                    f"Audit logging failed on HTTP approval route: {redact(exc)}"
                ) from exc
    if bus is not None:
        bus.publish_audit_event({**ev.to_dict(), "_audit_persisted": persisted})


def _serialize(action: PendingAction) -> Dict[str, Any]:
    return action.to_screen_dict()


@router.get("/v1/approvals/pending")
async def list_pending_approvals() -> Dict[str, Any]:
    store = _get_store()
    store.expire_stale()
    actions = store.list_pending()
    return {"actions": [_serialize(a) for a in actions], "count": len(actions)}


@router.get("/v1/approvals/{action_id}")
async def get_approval_detail(action_id: str) -> Dict[str, Any]:
    store = _get_store()
    store.expire_stale()
    action = store.get_action(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="Action not found")
    return _serialize(action)


@router.post("/v1/approvals/{action_id}/approve")
async def approve_action(
    action_id: str,
    request: Request,
    body: Optional[ApprovalDecisionBody] = Body(default=None),
) -> Dict[str, Any]:
    store = _get_store()
    audit_logger, bus, actor = _audit_context(request)
    expected_hash = None
    if body is not None:
        expected_hash = body.action_hash or body.expected_hash
    snapshot = store.get_action(action_id)
    store_logs_audit = (
        getattr(store, "_audit_logger", None) is audit_logger
        and audit_logger is not None
    )
    ks = getattr(getattr(request, "app", None), "state", None)
    ks = getattr(ks, "kill_switch", None) or get_kill_switch()
    if ks.is_engaged():
        _emit_route_audit(
            audit_logger,
            bus,
            AuditEventType.TOOL_CALL_DENIED,
            action=snapshot,
            action_id=action_id,
            outcome="http_423",
            reason="KILL_SWITCH",
            error_code="KillSwitchEngaged",
            actor=actor,
        )
        raise HTTPException(
            status_code=423,
            detail="Kill switch engaged; approvals cannot be granted until released.",
        )
    try:
        updated = store.approve_action(
            action_id, expected_hash=expected_hash, actor=actor
        )
    except KillSwitchEngagedError as exc:
        if not store_logs_audit:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.TOOL_CALL_DENIED,
                action=snapshot,
                action_id=action_id,
                outcome="http_423",
                reason="KILL_SWITCH",
                error_code="KillSwitchEngaged",
                actor=actor,
            )
        raise HTTPException(status_code=423, detail=str(exc)) from exc
    except KeyError as exc:
        _emit_route_audit(
            audit_logger,
            bus,
            AuditEventType.APPROVAL_REPLAY_REJECTED,
            action_id=action_id,
            outcome="http_404",
            reason="404: Action not found",
            error_code="KeyError",
            actor=actor,
        )
        raise HTTPException(status_code=404, detail="Action not found") from exc
    except ApprovalExpiredError as exc:
        if not store_logs_audit:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.APPROVAL_EXPIRED,
                action=snapshot,
                action_id=action_id,
                outcome="http_410",
                reason=str(exc),
                error_code="ApprovalExpiredError",
                actor=actor,
            )
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except ApprovalHashMismatchError as exc:
        if not store_logs_audit:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.APPROVAL_HASH_MISMATCH,
                action=snapshot,
                action_id=action_id,
                outcome="http_409",
                reason=str(exc),
                error_code="ApprovalHashMismatchError",
                actor=actor,
            )
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ApprovalStateError as exc:
        if not store_logs_audit:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.APPROVAL_REPLAY_REJECTED,
                action=snapshot,
                action_id=action_id,
                outcome="http_409",
                reason=str(exc),
                error_code="ApprovalStateError",
                actor=actor,
            )
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except AuditWriteError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    if not store_logs_audit:
        try:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.APPROVAL_GRANTED,
                action=updated,
                outcome="http_200",
                actor=actor,
                fail_closed=True,
            )
        except AuditWriteError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    logger.info(
        "Action %s approved via UI (hash=%s, actor=%s)",
        action_id,
        updated.action_hash[:12],
        actor,
    )
    return {
        "status": "approved",
        "id": action_id,
        "action_hash": updated.action_hash,
        "expires_at": updated.expires_at,
        "action": _serialize(updated),
    }


@router.post("/v1/approvals/{action_id}/deny")
async def deny_action(action_id: str, request: Request) -> Dict[str, Any]:
    store = _get_store()
    audit_logger, bus, actor = _audit_context(request)
    snapshot = store.get_action(action_id)
    store_logs_audit = (
        getattr(store, "_audit_logger", None) is audit_logger
        and audit_logger is not None
    )
    try:
        updated = store.deny_action(action_id, actor=actor)
    except KeyError as exc:
        _emit_route_audit(
            audit_logger,
            bus,
            AuditEventType.APPROVAL_DENIED,
            action_id=action_id,
            outcome="http_404",
            reason="404: Action not found",
            error_code="KeyError",
            actor=actor,
        )
        raise HTTPException(status_code=404, detail="Action not found") from exc
    except ApprovalExpiredError as exc:
        if not store_logs_audit:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.APPROVAL_EXPIRED,
                action=snapshot,
                action_id=action_id,
                outcome="http_410",
                reason=str(exc),
                error_code="ApprovalExpiredError",
                actor=actor,
            )
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except ApprovalStateError as exc:
        if not store_logs_audit:
            _emit_route_audit(
                audit_logger,
                bus,
                AuditEventType.APPROVAL_REPLAY_REJECTED,
                action=snapshot,
                action_id=action_id,
                outcome="http_409",
                reason=str(exc),
                error_code="ApprovalStateError",
                actor=actor,
            )
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    if not store_logs_audit:
        _emit_route_audit(
            audit_logger,
            bus,
            AuditEventType.APPROVAL_DENIED,
            action=updated,
            outcome="http_200",
            actor=actor,
        )

    logger.info("Action %s denied via UI (actor=%s)", action_id, actor)
    return {
        "status": "denied",
        "id": action_id,
        "action_hash": updated.action_hash,
    }


__all__ = ["router"]
