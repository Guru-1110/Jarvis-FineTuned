"""REST endpoints for the proactive-agent approval queue."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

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
    from fastapi import APIRouter, Body, HTTPException
    from pydantic import BaseModel
except ImportError:
    raise ImportError("fastapi is required for approval routes")

logger = logging.getLogger(__name__)

router = APIRouter()

# Singleton that shares the same DB file as ProactiveAgent (WAL mode is safe)
_store: Optional[ApprovalStore] = globals().get("_store")


class ApprovalDecisionBody(BaseModel):
    """Optional hash confirmation supplied by an approval screen."""

    action_hash: Optional[str] = None
    expected_hash: Optional[str] = None


def _get_store() -> ApprovalStore:
    global _store
    if _store is None:
        _store = ApprovalStore()
    return _store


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
    body: Optional[ApprovalDecisionBody] = Body(default=None),
) -> Dict[str, Any]:
    store = _get_store()
    expected_hash = None
    if body is not None:
        expected_hash = body.action_hash or body.expected_hash
    try:
        updated = store.approve_action(action_id, expected_hash=expected_hash)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Action not found") from exc
    except ApprovalExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except (ApprovalHashMismatchError, ApprovalStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    logger.info(
        "Action %s approved via UI (hash=%s)",
        action_id,
        updated.action_hash[:12],
    )
    return {
        "status": "approved",
        "id": action_id,
        "action_hash": updated.action_hash,
        "expires_at": updated.expires_at,
        "action": _serialize(updated),
    }


@router.post("/v1/approvals/{action_id}/deny")
async def deny_action(action_id: str) -> Dict[str, Any]:
    store = _get_store()
    try:
        updated = store.deny_action(action_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Action not found") from exc
    except ApprovalExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except ApprovalStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    logger.info("Action %s denied via UI", action_id)
    return {
        "status": "denied",
        "id": action_id,
        "action_hash": updated.action_hash,
    }


__all__ = ["router"]
