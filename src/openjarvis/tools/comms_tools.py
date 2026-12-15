"""Built-in Phase 5 communication & calendar tools (F25–F26)."""

from __future__ import annotations

import json
from typing import Any, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.tools._stubs import BaseTool, ToolSpec


@ToolRegistry.register("email_triage_read")
class EmailTriageReadTool(BaseTool):
    """Categorize an email, strip injections, and quarantine deadline hints (N2/N4)."""

    tool_id = "email_triage_read"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="email_triage_read",
            description=(
                "Triage an untrusted email (categorize + strip prompt injections + "
                "stage deadlines as pending suggestions). Always marks the run tainted."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "message_id": {"type": "string"},
                    "sender": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["message_id", "subject", "body"],
            },
            category="communication",
            required_capabilities=["memory:read", "memory:write", "network:fetch"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.connectors.email_triage import (
            EmailMessageInput,
            EmailTriageEngine,
        )

        engine = EmailTriageEngine(db_path=self._db_path)
        try:
            res = engine.triage_message(
                EmailMessageInput(
                    message_id=str(params.get("message_id") or "").strip(),
                    sender=str(params.get("sender") or ""),
                    subject=str(params.get("subject") or ""),
                    body=str(params.get("body") or ""),
                )
            )
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps(res.to_dict()),
                success=True,
                metadata={
                    "_external": True,
                    "_taint_source": f"email:gmail:{res.message_id}",
                },
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Email triage failed: {exc}",
                success=False,
            )
        finally:
            engine.close()


@ToolRegistry.register("email_draft_reply")
class EmailDraftReplyTool(BaseTool):
    """Save a local email reply draft (draft-only, never sends without F10 approval)."""

    tool_id = "email_draft_reply"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="email_draft_reply",
            description=(
                "Save a local email reply draft without sending. Sending requires a "
                "separate F10 hash-bound user approval."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                    "thread_id": {"type": "string"},
                    "in_reply_to": {"type": "string"},
                },
                "required": ["to", "subject", "body"],
            },
            category="communication",
            required_capabilities=["memory:write"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.connectors.email_triage import EmailTriageEngine

        engine = EmailTriageEngine(db_path=self._db_path)
        try:
            draft = engine.create_draft(
                to=str(params.get("to") or ""),
                subject=str(params.get("subject") or ""),
                body=str(params.get("body") or ""),
                thread_id=str(params.get("thread_id") or ""),
                in_reply_to=str(params.get("in_reply_to") or ""),
            )
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps(draft.to_dict()),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Draft save failed: {exc}",
                success=False,
            )
        finally:
            engine.close()


@ToolRegistry.register("calendar_check_conflicts")
class CalendarCheckConflictsTool(BaseTool):
    """Detect conflicts across calendar events, TestRounds, tasks, and free slots."""

    tool_id = "calendar_check_conflicts"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="calendar_check_conflicts",
            description=(
                "Inspect calendar events and detect clashes against tests, deadlines, "
                "and recurring free slots."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "start_after": {"type": "string"},
                    "end_before": {"type": "string"},
                },
            },
            category="productivity",
            required_capabilities=["memory:read"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.connectors.calendar_sync import CalendarManager

        mgr = CalendarManager(db_path=self._db_path)
        try:
            conflicts = mgr.detect_conflicts(
                start_after=params.get("start_after"),
                end_before=params.get("end_before"),
            )
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps([c.to_dict() for c in conflicts]),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Calendar conflict check failed: {exc}",
                success=False,
            )
        finally:
            mgr.close()


__all__ = [
    "CalendarCheckConflictsTool",
    "EmailDraftReplyTool",
    "EmailTriageReadTool",
]
