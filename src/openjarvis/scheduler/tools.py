"""MCP tools for scheduler operations — schedule, list, pause, resume, cancel."""

from __future__ import annotations

import json
from typing import Any, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.tools._stubs import BaseTool, ToolSpec


@ToolRegistry.register("schedule_task")
class ScheduleTaskTool(BaseTool):
    """Schedule a new task for future or recurring execution."""

    tool_id = "schedule_task"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="schedule_task",
            description=(
                "Schedule a task for future or recurring execution. "
                "Supports cron expressions, interval (seconds), or "
                "one-time ISO datetime scheduling."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "description": "The prompt/query to execute on schedule.",
                    },
                    "schedule_type": {
                        "type": "string",
                        "description": (
                            "Schedule type: 'cron', 'interval', or 'once'."
                        ),
                        "enum": ["cron", "interval", "once"],
                    },
                    "schedule_value": {
                        "type": "string",
                        "description": (
                            "Schedule value: cron expression, seconds for "
                            "interval, or ISO datetime for once."
                        ),
                    },
                    "agent": {
                        "type": "string",
                        "description": "Agent to use for execution (default: simple).",
                    },
                    "tools": {
                        "type": "string",
                        "description": (
                            "Comma-separated tool names for agent "
                            "(e.g. 'calculator,think')."
                        ),
                    },
                },
                "required": ["prompt", "schedule_type", "schedule_value"],
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if self._scheduler is None:
            return ToolResult(
                tool_name="schedule_task",
                content="Scheduler not available. Cannot schedule tasks.",
                success=False,
            )
        prompt = params.get("prompt", "")
        schedule_type = params.get("schedule_type", "")
        schedule_value = params.get("schedule_value", "")
        if not prompt or not schedule_type or not schedule_value:
            return ToolResult(
                tool_name="schedule_task",
                content=(
                    "Missing required parameters:"
                    " prompt, schedule_type, schedule_value."
                ),
                success=False,
            )
        try:
            task = self._scheduler.create_task(
                prompt=prompt,
                schedule_type=schedule_type,
                schedule_value=schedule_value,
                agent=params.get("agent", "simple"),
                tools=params.get("tools", ""),
            )
            return ToolResult(
                tool_name="schedule_task",
                content=json.dumps(
                    {
                        "task_id": task.id,
                        "next_run": task.next_run,
                        "status": task.status,
                    }
                ),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name="schedule_task",
                content=f"Failed to schedule task: {exc}",
                success=False,
            )


@ToolRegistry.register("list_scheduled_tasks")
class ListScheduledTasksTool(BaseTool):
    """List all scheduled tasks."""

    tool_id = "list_scheduled_tasks"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="list_scheduled_tasks",
            description="List all scheduled tasks, optionally filtered by status.",
            parameters={
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "description": (
                            "Filter by status: 'active', 'paused', "
                            "'completed', 'cancelled'."
                        ),
                    },
                },
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if self._scheduler is None:
            return ToolResult(
                tool_name="list_scheduled_tasks",
                content="Scheduler not available.",
                success=False,
            )
        try:
            status = params.get("status")
            tasks = self._scheduler.list_tasks(status=status)
            items = [t.to_dict() for t in tasks]
            return ToolResult(
                tool_name="list_scheduled_tasks",
                content=json.dumps(items, default=str),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name="list_scheduled_tasks",
                content=f"Failed to list tasks: {exc}",
                success=False,
            )


@ToolRegistry.register("pause_scheduled_task")
class PauseScheduledTaskTool(BaseTool):
    """Pause a scheduled task."""

    tool_id = "pause_scheduled_task"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="pause_scheduled_task",
            description="Pause an active scheduled task.",
            parameters={
                "type": "object",
                "properties": {
                    "task_id": {
                        "type": "string",
                        "description": "ID of the task to pause.",
                    },
                },
                "required": ["task_id"],
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if self._scheduler is None:
            return ToolResult(
                tool_name="pause_scheduled_task",
                content="Scheduler not available.",
                success=False,
            )
        task_id = params.get("task_id", "")
        if not task_id:
            return ToolResult(
                tool_name="pause_scheduled_task",
                content="Missing required parameter: task_id.",
                success=False,
            )
        try:
            self._scheduler.pause_task(task_id)
            return ToolResult(
                tool_name="pause_scheduled_task",
                content=f"Task {task_id} paused.",
                success=True,
            )
        except KeyError:
            return ToolResult(
                tool_name="pause_scheduled_task",
                content=f"Task not found: {task_id}",
                success=False,
            )
        except Exception as exc:
            return ToolResult(
                tool_name="pause_scheduled_task",
                content=f"Failed to pause task: {exc}",
                success=False,
            )


@ToolRegistry.register("resume_scheduled_task")
class ResumeScheduledTaskTool(BaseTool):
    """Resume a paused scheduled task."""

    tool_id = "resume_scheduled_task"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="resume_scheduled_task",
            description="Resume a paused scheduled task.",
            parameters={
                "type": "object",
                "properties": {
                    "task_id": {
                        "type": "string",
                        "description": "ID of the task to resume.",
                    },
                },
                "required": ["task_id"],
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if self._scheduler is None:
            return ToolResult(
                tool_name="resume_scheduled_task",
                content="Scheduler not available.",
                success=False,
            )
        task_id = params.get("task_id", "")
        if not task_id:
            return ToolResult(
                tool_name="resume_scheduled_task",
                content="Missing required parameter: task_id.",
                success=False,
            )
        try:
            self._scheduler.resume_task(task_id)
            return ToolResult(
                tool_name="resume_scheduled_task",
                content=f"Task {task_id} resumed.",
                success=True,
            )
        except KeyError:
            return ToolResult(
                tool_name="resume_scheduled_task",
                content=f"Task not found: {task_id}",
                success=False,
            )
        except Exception as exc:
            return ToolResult(
                tool_name="resume_scheduled_task",
                content=f"Failed to resume task: {exc}",
                success=False,
            )


@ToolRegistry.register("cancel_scheduled_task")
class CancelScheduledTaskTool(BaseTool):
    """Cancel a scheduled task."""

    tool_id = "cancel_scheduled_task"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="cancel_scheduled_task",
            description="Cancel a scheduled task.",
            parameters={
                "type": "object",
                "properties": {
                    "task_id": {
                        "type": "string",
                        "description": "ID of the task to cancel.",
                    },
                },
                "required": ["task_id"],
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if self._scheduler is None:
            return ToolResult(
                tool_name="cancel_scheduled_task",
                content="Scheduler not available.",
                success=False,
            )
        task_id = params.get("task_id", "")
        if not task_id:
            return ToolResult(
                tool_name="cancel_scheduled_task",
                content="Missing required parameter: task_id.",
                success=False,
            )
        try:
            self._scheduler.cancel_task(task_id)
            return ToolResult(
                tool_name="cancel_scheduled_task",
                content=f"Task {task_id} cancelled.",
                success=True,
            )
        except KeyError:
            return ToolResult(
                tool_name="cancel_scheduled_task",
                content=f"Task not found: {task_id}",
                success=False,
            )
        except Exception as exc:
            return ToolResult(
                tool_name="cancel_scheduled_task",
                content=f"Failed to cancel task: {exc}",
                success=False,
            )


@ToolRegistry.register("create_task")
class CreateDeadlineTaskTool(BaseTool):
    """Create a deadline/recurring todo task with automatic reminders."""

    tool_id = "create_task"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="create_task",
            description=(
                "Create a deadline or recurring task with automated 7d/1d/2h "
                "reminders and optional source link."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Task title."},
                    "deadline_at": {
                        "type": "string",
                        "description": "Optional ISO-8601 deadline timestamp.",
                    },
                    "recurrence_spec": {
                        "type": "string",
                        "description": (
                            "Optional recurrence: daily, weekly, every N days, "
                            "interval:<sec>, cron:<expr>."
                        ),
                    },
                    "source_type": {"type": "string", "description": "Origin type."},
                    "source_id": {"type": "string", "description": "Origin record id."},
                    "estimated_minutes": {"type": "integer", "default": 30},
                    "priority": {"type": "integer", "default": 2},
                    "urgent": {"type": "boolean", "default": False},
                },
                "required": ["title"],
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        if self._scheduler is None:
            return ToolResult(
                tool_name=self.spec.name,
                content="Scheduler not available.",
                success=False,
            )
        title = str(params.get("title", "") or "").strip()
        if not title:
            return ToolResult(
                tool_name=self.spec.name,
                content="Missing required parameter: title.",
                success=False,
            )
        try:
            item = self._scheduler.create_deadline_task(
                title=title,
                description=str(params.get("description", "") or ""),
                deadline_at=params.get("deadline_at"),
                recurrence_spec=str(params.get("recurrence_spec", "") or ""),
                source_type=str(params.get("source_type", "user") or "user"),
                source_id=str(params.get("source_id", "") or ""),
                priority=int(params.get("priority", 2)),
                estimated_minutes=int(params.get("estimated_minutes", 30)),
                urgent=bool(params.get("urgent", False)),
            )
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps(item.to_dict()),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Failed to create task: {exc}",
                success=False,
            )


@ToolRegistry.register("complete_task")
class CompleteDeadlineTaskTool(BaseTool):
    """Complete a deadline task and advance recurrence if configured."""

    tool_id = "complete_task"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="complete_task",
            description="Mark a deadline task done and advance recurring tasks.",
            parameters={
                "type": "object",
                "properties": {
                    "task_id": {
                        "type": "string",
                        "description": "Task id to complete.",
                    },
                },
                "required": ["task_id"],
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        if self._scheduler is None:
            return ToolResult(
                tool_name=self.spec.name,
                content="Scheduler not available.",
                success=False,
            )
        task_id = str(params.get("task_id", "") or "").strip()
        if not task_id:
            return ToolResult(
                tool_name=self.spec.name,
                content="Missing required parameter: task_id.",
                success=False,
            )
        try:
            done_item, next_item = self._scheduler.complete_deadline_task(task_id)
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps(
                    {
                        "completed": done_item.to_dict(),
                        "next_task": next_item.to_dict() if next_item else None,
                    }
                ),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Failed to complete task: {exc}",
                success=False,
            )


@ToolRegistry.register("list_tasks")
class ListDeadlineTasksTool(BaseTool):
    """List deadline/recurring tasks."""

    tool_id = "list_tasks"
    _scheduler: Optional[Any] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="list_tasks",
            description="List deadline and recurring tasks.",
            parameters={
                "type": "object",
                "properties": {
                    "status": {"type": "string"},
                    "include_done": {"type": "boolean", "default": True},
                },
            },
            category="scheduler",
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        if self._scheduler is None:
            return ToolResult(
                tool_name=self.spec.name,
                content="Scheduler not available.",
                success=False,
            )
        items = self._scheduler.list_deadline_tasks(
            status=params.get("status"),
            include_done=bool(params.get("include_done", True)),
        )
        return ToolResult(
            tool_name=self.spec.name,
            content=json.dumps([t.to_dict() for t in items]),
            success=True,
        )


__all__ = [
    "CancelScheduledTaskTool",
    "CompleteDeadlineTaskTool",
    "CreateDeadlineTaskTool",
    "ListDeadlineTasksTool",
    "ListScheduledTasksTool",
    "PauseScheduledTaskTool",
    "ResumeScheduledTaskTool",
    "ScheduleTaskTool",
]
