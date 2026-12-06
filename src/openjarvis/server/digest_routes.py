"""FastAPI routes for the morning digest."""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from openjarvis.agents.digest_store import DigestStore
from openjarvis.cli.digest_cmd import (
    _cancel_scheduler_tasks,
    _create_scheduler_task,
    _save_digest_schedule,
)
from openjarvis.core.config import load_config


class ScheduleUpdate(BaseModel):
    """Request body for updating the digest schedule."""

    enabled: bool
    cron: Optional[str] = None


class FreeSlotCreateRequest(BaseModel):
    weekday: int | str
    start_time: str
    end_time: str
    slot_type: str = "class_gap"
    label: str = ""


class EveningCheckinRequest(BaseModel):
    checkin_date: Optional[str] = None
    done_ids: list[str] = []
    not_done_ids: list[str] = []
    notes: str = ""


def _generate_digest_sync() -> str:
    """Generate a digest with the whole Jarvis lifecycle on one worker."""
    from openjarvis.sdk import Jarvis

    with Jarvis() as jarvis:
        return jarvis.ask("Generate my morning digest", agent="morning_digest")


def create_digest_router(*, db_path: str = "", planner_db_path: str = "") -> APIRouter:
    """Create a digest + F17 planner/briefing API router."""
    router = APIRouter(prefix="/api/digest", tags=["digest"])
    store = DigestStore(db_path=db_path) if db_path else DigestStore()
    from openjarvis.agents.planner import PlannerStore
    from openjarvis.core.paths import get_config_dir
    from openjarvis.scheduler.store import SchedulerStore

    planner = PlannerStore(db_path=planner_db_path or None)

    def _open_sched_store():
        cfg = load_config()
        sdb = getattr(getattr(cfg, "scheduler", None), "db_path", "") or str(
            get_config_dir() / "scheduler.db"
        )
        return SchedulerStore(sdb)

    def _ensure_not_killed() -> None:
        from openjarvis.security.kill_switch import get_kill_switch

        if get_kill_switch().is_engaged():
            raise HTTPException(
                status_code=423,
                detail="Kill switch engaged: planner mutation blocked.",
            )

    @router.get("")
    async def get_digest():
        """Return the latest digest artifact."""
        artifact = store.get_today()
        if artifact is None:
            raise HTTPException(status_code=404, detail="No digest for today")
        return {
            "text": artifact.text,
            "sections": artifact.sections,
            "sources_used": artifact.sources_used,
            "generated_at": artifact.generated_at.isoformat(),
            "model_used": artifact.model_used,
            "voice_used": artifact.voice_used,
            "audio_available": (
                artifact.audio_path.exists() if artifact.audio_path.name else False
            ),
        }

    @router.get("/audio")
    async def get_digest_audio():
        """Stream the digest audio file."""
        artifact = store.get_today()
        if artifact is None:
            raise HTTPException(status_code=404, detail="No digest for today")
        if not artifact.audio_path.exists():
            raise HTTPException(status_code=404, detail="Audio not available")
        return FileResponse(
            str(artifact.audio_path),
            media_type="audio/mpeg",
            filename="digest.mp3",
        )

    @router.post("/generate")
    async def generate_digest():
        """Force re-generation of the digest."""
        try:
            result = await asyncio.to_thread(_generate_digest_sync)
            return {"status": "ok", "text": result}
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @router.get("/history")
    async def get_digest_history():
        """Return past digests."""
        history = store.history(limit=10)
        return [
            {
                "text": a.text[:200],
                "generated_at": a.generated_at.isoformat(),
                "model_used": a.model_used,
                "voice_used": a.voice_used,
            }
            for a in history
        ]

    @router.get("/schedule")
    async def get_schedule():
        """Return the current digest schedule configuration."""
        cfg = load_config()
        return {
            "enabled": cfg.digest.enabled,
            "cron": cfg.digest.schedule,
        }

    @router.post("/schedule")
    async def update_schedule(body: ScheduleUpdate):
        """Update the digest schedule configuration."""
        cfg = load_config()
        cron = body.cron if body.cron is not None else cfg.digest.schedule

        try:
            _save_digest_schedule(enabled=body.enabled, cron=cron)
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to save config: {exc}",
            )

        # Sync with the TaskScheduler
        if body.enabled:
            _create_scheduler_task(cron, cfg.digest.timezone)
        else:
            _cancel_scheduler_tasks()

        return {
            "enabled": body.enabled,
            "cron": cron,
        }

    @router.get("/slots")
    async def list_slots(weekday: Optional[str] = None):
        day = None
        if weekday is not None:
            try:
                from openjarvis.agents.planner import normalize_weekday

                day = normalize_weekday(weekday)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"slots": [s.to_dict() for s in planner.list_free_slots(weekday=day)]}

    @router.post("/slots")
    async def add_slot(body: FreeSlotCreateRequest):
        _ensure_not_killed()
        try:
            slot = planner.add_free_slot(
                body.weekday,
                body.start_time,
                body.end_time,
                slot_type=body.slot_type,
                label=body.label,
            )
            return {"slot": slot.to_dict()}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.delete("/slots/{slot_id}")
    async def remove_slot(slot_id: str):
        _ensure_not_killed()
        if not planner.delete_free_slot(slot_id):
            raise HTTPException(status_code=404, detail=f"Slot not found: {slot_id}")
        return {"deleted": slot_id}

    @router.get("/plan")
    async def get_daily_plan(date: Optional[str] = None):
        sched = _open_sched_store()
        try:
            plan = planner.build_daily_plan(date, scheduler_store=sched)
            return plan.to_dict()
        finally:
            sched.close()

    @router.get("/briefing")
    async def get_grounded_briefing(date: Optional[str] = None):
        sched = _open_sched_store()
        try:
            briefing = planner.build_grounded_briefing(date, scheduler_store=sched)
            return briefing.to_dict()
        finally:
            sched.close()

    @router.post("/checkin")
    async def run_evening_checkin(body: EveningCheckinRequest):
        _ensure_not_killed()
        sched = _open_sched_store()
        try:
            res = planner.evening_checkin(
                body.checkin_date,
                done_ids=body.done_ids,
                not_done_ids=body.not_done_ids,
                scheduler_store=sched,
                notes=body.notes,
            )
            return res.to_dict()
        finally:
            sched.close()

    return router
