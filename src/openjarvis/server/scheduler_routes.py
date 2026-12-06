"""FastAPI routes for F16 tasks with deadlines/recurrence and quiet-hours reminders."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

scheduler_router = APIRouter(prefix="/v1/scheduler", tags=["scheduler"])


class DeadlineTaskCreateRequest(BaseModel):
    title: str
    description: str = ""
    deadline_at: Optional[str] = None
    recurrence_spec: str = ""
    source_type: str = "user"
    source_id: str = ""
    priority: int = 2
    estimated_minutes: int = 30
    urgent: bool = False


def _open_scheduler(request: Request):
    from openjarvis.core.config import DEFAULT_CONFIG_DIR, load_config
    from openjarvis.scheduler.scheduler import QuietHoursConfig, TaskScheduler
    from openjarvis.scheduler.store import SchedulerStore

    state = request.app.state
    cfg = getattr(state, "config", None) or load_config()
    scfg = getattr(cfg, "scheduler", None)
    db_path = getattr(scfg, "db_path", "") or str(DEFAULT_CONFIG_DIR / "scheduler.db")
    store = SchedulerStore(db_path)
    qh = QuietHoursConfig(
        enabled=bool(getattr(scfg, "quiet_hours_enabled", True)),
        start=str(getattr(scfg, "quiet_hours_start", "22:00")),
        end=str(getattr(scfg, "quiet_hours_end", "07:00")),
        timezone_name=str(getattr(scfg, "quiet_hours_timezone", "UTC")),
    )
    sched = TaskScheduler(
        store,
        bus=getattr(state, "bus", None),
        kill_switch=getattr(state, "kill_switch", None),
        quiet_hours=qh,
        audit_logger=getattr(state, "audit_logger", None),
    )
    return store, sched


def _require_not_killed(request: Request) -> None:
    from openjarvis.security.kill_switch import get_kill_switch

    ks = getattr(request.app.state, "kill_switch", None) or get_kill_switch()
    if ks.is_engaged():
        raise HTTPException(
            status_code=423,
            detail="Kill switch engaged: scheduler mutations halted.",
        )


@scheduler_router.get("/tasks")
def list_tasks(
    request: Request,
    status: Optional[str] = None,
    include_done: bool = True,
):
    store, sched = _open_scheduler(request)
    try:
        return {
            "tasks": [
                t.to_dict()
                for t in sched.list_deadline_tasks(
                    status=status, include_done=include_done
                )
            ]
        }
    finally:
        store.close()


@scheduler_router.post("/tasks")
def create_task(req: DeadlineTaskCreateRequest, request: Request):
    _require_not_killed(request)
    store, sched = _open_scheduler(request)
    try:
        task = sched.create_deadline_task(
            req.title,
            description=req.description,
            deadline_at=req.deadline_at,
            recurrence_spec=req.recurrence_spec,
            source_type=req.source_type,
            source_id=req.source_id,
            priority=req.priority,
            estimated_minutes=req.estimated_minutes,
            urgent=req.urgent,
        )
        reminders = sched.list_reminders(task_id=task.id)
        return {
            "task": task.to_dict(),
            "reminders": [r.to_dict() for r in reminders],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        store.close()


@scheduler_router.post("/tasks/{task_id}/complete")
def complete_task(task_id: str, request: Request):
    _require_not_killed(request)
    store, sched = _open_scheduler(request)
    try:
        done_item, next_item = sched.complete_deadline_task(task_id)
        return {
            "completed": done_item.to_dict(),
            "next_task": next_item.to_dict() if next_item else None,
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    finally:
        store.close()


@scheduler_router.get("/reminders")
def list_reminders(
    request: Request,
    task_id: Optional[str] = None,
    status: Optional[str] = None,
):
    store, sched = _open_scheduler(request)
    try:
        return {
            "reminders": [
                r.to_dict()
                for r in sched.list_reminders(task_id=task_id, status=status)
            ]
        }
    finally:
        store.close()


@scheduler_router.post("/reminders/evaluate")
def evaluate_reminders(request: Request):
    _require_not_killed(request)
    store, sched = _open_scheduler(request)
    try:
        events = sched.evaluate_reminders()
        return {"events": events, "count": len(events)}
    finally:
        store.close()


__all__ = ["scheduler_router"]
