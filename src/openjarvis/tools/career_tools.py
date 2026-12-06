"""Built-in career tools wrapping F19 Opportunity & Test/Round tracker."""

from __future__ import annotations

import json
from typing import Any, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.tools._stubs import BaseTool, ToolSpec


@ToolRegistry.register("career_list")
class CareerListTool(BaseTool):
    """List or search tracked opportunities and test/interview rounds."""

    tool_id = "career_list"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="career_list",
            description=(
                "List or search career opportunities and test/interview rounds."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Optional FTS query."},
                    "status": {
                        "type": "string",
                        "description": "Optional pipeline status filter.",
                    },
                    "opportunity_id": {
                        "type": "string",
                        "description": "Optional ID to include rounds.",
                    },
                    "limit": {"type": "integer", "default": 25},
                },
            },
            category="career",
            required_capabilities=["memory:read"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.career.tracker import CareerTrackerStore

        store = CareerTrackerStore(db_path=self._db_path)
        try:
            opp_id = str(params.get("opportunity_id") or "").strip()
            if opp_id:
                opp = store.get_opportunity(opp_id)
                if opp is None:
                    return ToolResult(
                        tool_name=self.spec.name,
                        content=f"Opportunity not found: {opp_id}",
                        success=False,
                    )
                rounds = [r.to_dict() for r in store.list_test_rounds(opp_id)]
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps(
                        {"opportunity": opp.to_dict(), "rounds": rounds}
                    ),
                    success=True,
                )
            query = str(params.get("query") or "").strip()
            limit = max(1, int(params.get("limit", 25)))
            if query:
                items = store.search_opportunities(query, limit=limit)
            else:
                items = store.list_opportunities(
                    status=params.get("status"), limit=limit
                )
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps([i.to_dict() for i in items]),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Career list failed: {exc}",
                success=False,
            )
        finally:
            store.close()


@ToolRegistry.register("career_track")
class CareerTrackTool(BaseTool):
    """Add or update career opportunities and test rounds (never marks Applied)."""

    tool_id = "career_track"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="career_track",
            description=(
                "Create/update tracked opportunities or add test/interview rounds. "
                "Cannot mark Applied (manual user action only)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["create", "status", "add_round"],
                    },
                    "opportunity_id": {"type": "string"},
                    "company": {"type": "string"},
                    "role": {"type": "string"},
                    "location": {"type": "string"},
                    "deadline_at": {"type": "string"},
                    "link": {"type": "string"},
                    "source": {"type": "string"},
                    "status": {"type": "string"},
                    "notes": {"type": "string"},
                    "round_name": {"type": "string"},
                    "scheduled_at": {"type": "string"},
                    "mode": {"type": "string"},
                    "sections": {"type": "array", "items": {"type": "string"}},
                    "syllabus_link": {"type": "string"},
                },
                "required": ["action"],
            },
            category="career",
            required_capabilities=["memory:write", "schedule:create"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.career.tracker import CareerTrackerStore

        action = str(params.get("action") or "").strip().lower()
        store = CareerTrackerStore(db_path=self._db_path)
        try:
            if action == "create":
                opp = store.create_opportunity(
                    company=str(params.get("company") or ""),
                    role=str(params.get("role") or ""),
                    location=str(params.get("location") or ""),
                    deadline_at=params.get("deadline_at"),
                    link=str(params.get("link") or ""),
                    source=str(params.get("source") or "agent"),
                    status=str(params.get("status") or "Discovered"),
                    notes=str(params.get("notes") or ""),
                    actor="agent",
                    user_confirmed=False,
                )
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps(opp.to_dict()),
                    success=True,
                )
            if action == "status":
                opp_id = str(params.get("opportunity_id") or "").strip()
                target_status = str(params.get("status") or "").strip()
                opp = store.transition_status(
                    opp_id,
                    target_status,
                    actor="agent",
                    user_confirmed=False,
                    notes=params.get("notes"),
                )
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps(opp.to_dict()),
                    success=True,
                )
            if action == "add_round":
                rnd = store.add_test_round(
                    opportunity_id=str(params.get("opportunity_id") or "").strip(),
                    round_name=str(params.get("round_name") or "").strip(),
                    scheduled_at=params.get("scheduled_at"),
                    mode=str(params.get("mode") or "online"),
                    sections=list(params.get("sections") or []),
                    syllabus_link=str(params.get("syllabus_link") or ""),
                    notes=str(params.get("notes") or ""),
                )
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps(rnd.to_dict()),
                    success=True,
                )
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Unsupported career_track action: {action!r}",
                success=False,
            )
        except (SecurityBlockError, KeyError, ValueError) as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Career action blocked/failed: {exc}",
                success=False,
            )
        finally:
            store.close()


@ToolRegistry.register("career_defense")
class CareerDefenseTool(BaseTool):
    """Query explain-it defense status or enforce N8 interview-readiness gate."""

    tool_id = "career_defense"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="career_defense",
            description=(
                "Check or initiate interview-defense explain-it sessions. "
                "Cannot self-pass or mark interview-ready (N8 user gate)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["start", "status", "mark_ready"],
                    },
                    "subject_type": {"type": "string"},
                    "subject_id": {"type": "string"},
                    "subject_label": {"type": "string"},
                },
                "required": ["action", "subject_type", "subject_id"],
            },
            category="career",
            required_capabilities=["memory:read", "memory:write"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.career.defense import DefenseStore

        action = str(params.get("action") or "").strip().lower()
        subj_type = str(params.get("subject_type") or "").strip()
        subj_id = str(params.get("subject_id") or "").strip()
        store = DefenseStore(db_path=self._db_path)
        try:
            if action == "start":
                chk = store.start_check(
                    subj_type,
                    subj_id,
                    subject_label=str(params.get("subject_label") or ""),
                )
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps(chk.to_dict()),
                    success=True,
                )
            if action == "status":
                chk = store.get_latest_check(subj_type, subj_id)
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps(
                        {
                            "interview_ready": store.is_interview_ready(
                                subj_type, subj_id
                            ),
                            "defense_flag": store.get_resume_defense_flag(
                                subj_type, subj_id
                            ),
                            "latest_check": chk.to_dict() if chk else None,
                        }
                    ),
                    success=True,
                )
            if action == "mark_ready":
                # Autonomous agents are never allowed to bypass N8 explain-it check.
                store.mark_interview_ready(
                    subj_type,
                    subj_id,
                    actor="agent",
                    user_confirmed=False,
                )
                return ToolResult(
                    tool_name=self.spec.name,
                    content="Unexpectedly allowed",
                    success=True,
                )
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Unsupported career_defense action: {action!r}",
                success=False,
            )
        except (SecurityBlockError, KeyError, ValueError) as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Defense action blocked/failed: {exc}",
                success=False,
            )
        finally:
            store.close()


__all__ = ["CareerDefenseTool", "CareerListTool", "CareerTrackTool"]
