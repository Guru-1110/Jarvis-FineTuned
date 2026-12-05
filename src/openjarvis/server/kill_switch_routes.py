"""REST endpoints for the global kill switch (F12)."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from openjarvis.security.kill_switch import KillSwitch, get_kill_switch
from openjarvis.security.types import AuditWriteError, redact

try:
    from fastapi import APIRouter, Body, HTTPException, Request
    from pydantic import BaseModel
except ImportError:
    raise ImportError("fastapi is required for kill switch routes")

logger = logging.getLogger(__name__)

router = APIRouter()

# Reload-safe singletons (F9b/F10/F11/F12 pattern)
_kill_switch: Optional[KillSwitch] = globals().get("_kill_switch")
_audit_logger: Optional[Any] = globals().get("_audit_logger")
_bus: Optional[Any] = globals().get("_bus")


class EngageKillSwitchBody(BaseModel):
    """Optional metadata supplied when engaging the kill switch."""

    actor: Optional[str] = None
    reason: str = ""


class ReleaseKillSwitchBody(BaseModel):
    """Explicit confirmation payload required to release the kill switch."""

    actor: Optional[str] = None
    confirm: bool = False


def _context(
    request: Request,
) -> tuple[KillSwitch, Optional[Any], Optional[Any], Optional[str]]:
    app_state = getattr(getattr(request, "app", None), "state", None)
    ks = getattr(app_state, "kill_switch", None) or _kill_switch or get_kill_switch()
    audit_logger = getattr(app_state, "audit_logger", None) or _audit_logger
    bus = getattr(app_state, "bus", None) or _bus
    header_actor = request.headers.get("X-OpenJarvis-Actor") if request else None
    header_actor_clean = header_actor.strip() if isinstance(header_actor, str) else None
    return ks, audit_logger, bus, (header_actor_clean or None)


@router.get("/v1/killswitch/status")
async def get_kill_switch_status(request: Request) -> Dict[str, Any]:
    """Return current global kill-switch status."""
    ks, _, _, _ = _context(request)
    return ks.status()


@router.post("/v1/killswitch/engage")
async def engage_kill_switch(
    request: Request,
    body: Optional[EngageKillSwitchBody] = Body(default=None),
) -> Dict[str, Any]:
    """Engage the global kill switch immediately in one call."""
    ks, audit_logger, bus, header_actor = _context(request)
    body_actor = body.actor.strip() if body and body.actor else ""
    if body_actor:
        actor = body_actor
    elif header_actor:
        actor = header_actor
    elif request is not None and request.client is not None:
        actor = f"http:{request.client.host}"
    else:
        actor = "http_api"
    reason = body.reason if body is not None else ""
    result = ks.engage(
        actor=str(redact(actor)),
        reason=reason,
        audit_logger=audit_logger,
        bus=bus,
    )
    return result


@router.post("/v1/killswitch/release")
async def release_kill_switch(
    request: Request,
    body: Optional[ReleaseKillSwitchBody] = Body(default=None),
) -> Dict[str, Any]:
    """Release the global kill switch (requires explicit confirm=true and actor)."""
    ks, audit_logger, bus, header_actor = _context(request)
    body_actor = body.actor.strip() if body and body.actor else ""
    actor = body_actor or (header_actor or "")
    if not actor:
        raise HTTPException(
            status_code=400,
            detail="Explicit 'actor' is required to release the kill switch.",
        )
    if body is None or body.confirm is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit 'confirm=true' is required to release the kill switch.",
        )
    try:
        return ks.release(
            actor=str(redact(actor)),
            confirm=True,
            audit_logger=audit_logger,
            bus=bus,
        )
    except AuditWriteError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


__all__ = ["EngageKillSwitchBody", "ReleaseKillSwitchBody", "router"]
