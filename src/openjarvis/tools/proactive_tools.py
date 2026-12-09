# ruff: noqa: E501
"""Proactive agent tools — check/record permissions, queue and execute actions.

These tools are used exclusively by ``ProactiveAgent`` to manage the
propose → approve → execute lifecycle for autonomous actions.

Permission key convention: ``"{action_type}:{context_key}"``

Approval response parsing
-------------------------
When the user replies to a pending-actions notification, their message is
expected to contain one or more tokens of the form:

    ``{action_id} yes``   or   ``{action_id} no``
    ``yes {action_id}``   or   ``no {action_id}``
    ``always yes {action_id}``  →  approve + remember
    ``always no {action_id}``   →  deny + remember
    ``yes all``  /  ``no all``  →  bulk approve/deny all pending

Call ``parse_approval_response(text, store)`` from any channel message handler
to process these replies without running the full agent.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.security.kill_switch import KillSwitchEngagedError
from openjarvis.tools._stubs import ApprovalError, BaseTool, ToolSpec
from openjarvis.tools.approval_store import (
    DECISION_ALWAYS_APPROVE,
    DECISION_ALWAYS_DENY,
    TIER_HIGH,
    TIER_LOW,
    TIER_MEDIUM,
    TIER_TRIVIAL,
    ApprovalStore,
    PendingAction,
)

# ---------------------------------------------------------------------------
# Shared store (lazily initialised, one per process)
# ---------------------------------------------------------------------------

_store: Optional[ApprovalStore] = globals().get("_store")


def get_store() -> ApprovalStore:
    global _store
    if _store is None:
        _store = ApprovalStore()
    return _store


# ---------------------------------------------------------------------------
# check_permission
# ---------------------------------------------------------------------------


@ToolRegistry.register("check_permission")
class CheckPermissionTool(BaseTool):
    """Look up whether the user has a remembered decision for a permission key."""

    tool_id = "check_permission"

    def __init__(self, store: Optional[ApprovalStore] = None) -> None:
        self._store = store

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="check_permission",
            description=(
                "Check whether the user has a remembered permission decision for "
                "an action pattern. Returns 'always_approve', 'always_deny', or 'unknown'."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "permission_key": {
                        "type": "string",
                        "description": (
                            "Permission pattern key, e.g. "
                            "'email_delete:domain:noreply.github.com'"
                        ),
                    },
                },
                "required": ["permission_key"],
            },
            category="proactive",
        )

    def execute(self, **params: Any) -> ToolResult:
        key = params.get("permission_key", "")
        store = self._store or get_store()
        rule = store.get_permission(key)
        decision = rule.decision if rule else "unknown"
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=decision,
            metadata={"permission_key": key, "decision": decision},
        )


# ---------------------------------------------------------------------------
# queue_action
# ---------------------------------------------------------------------------


@ToolRegistry.register("queue_action")
class QueueActionTool(BaseTool):
    """Queue a proposed action for user approval or immediate execution."""

    tool_id = "queue_action"

    def __init__(self, store: Optional[ApprovalStore] = None) -> None:
        self._store = store

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="queue_action",
            description=(
                "Queue a proposed action. Tier controls whether user approval is required:\n"
                f"  '{TIER_TRIVIAL}' — execute immediately, no approval needed\n"
                f"  '{TIER_LOW}'     — ask once per pattern, then remember\n"
                f"  '{TIER_MEDIUM}'  — ask each time unless user said 'always'\n"
                f"  '{TIER_HIGH}'    — always ask, never auto-remember\n"
                "Returns the action_id so you can reference it in notifications."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action_type": {
                        "type": "string",
                        "description": "Short slug, e.g. 'email_delete', 'sms_draft_reply'.",
                    },
                    "description": {
                        "type": "string",
                        "description": "Human-readable description of what will be done.",
                    },
                    "payload": {
                        "type": "object",
                        "description": "JSON payload the executor will use to carry out the action.",
                    },
                    "permission_key": {
                        "type": "string",
                        "description": "Pattern key for permission memory lookup.",
                    },
                    "tier": {
                        "type": "string",
                        "enum": [TIER_TRIVIAL, TIER_LOW, TIER_MEDIUM, TIER_HIGH],
                        "description": "Approval tier.",
                    },
                    "target": {
                        "type": "string",
                        "description": "Optional explicit target (recipient, path, URL, etc.).",
                    },
                    "source_run": {
                        "type": "string",
                        "description": "Optional identifier of the originating run or agent.",
                    },
                },
                "required": [
                    "action_type",
                    "description",
                    "payload",
                    "permission_key",
                    "tier",
                ],
            },
            category="proactive",
        )

    def execute(self, **params: Any) -> ToolResult:
        store = self._store or get_store()
        if params["action_type"] == "sms_draft_reply":
            fields, error = _validated_sms_draft_fields(params.get("payload", {}))
            if fields is None:
                return ToolResult(
                    tool_name=self.spec.name,
                    success=False,
                    content=error,
                    metadata={"status": "rejected"},
                )
        action = store.queue_action(
            action_type=params["action_type"],
            description=params["description"],
            payload=params.get("payload", {}),
            permission_key=params["permission_key"],
            tier=params["tier"],
            target=str(params.get("target") or ""),
            source_run=str(params.get("source_run") or ""),
        )
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=action.id,
            metadata={
                "action_id": action.id,
                "status": action.status,
                "action_hash": action.action_hash,
                "expires_at": action.expires_at,
                "target": action.target,
                "source_run": action.source_run,
            },
        )


# ---------------------------------------------------------------------------
# get_pending_actions
# ---------------------------------------------------------------------------


@ToolRegistry.register("get_pending_actions")
class GetPendingActionsTool(BaseTool):
    """Return all pending (not yet decided) actions as a JSON list."""

    tool_id = "get_pending_actions"

    def __init__(self, store: Optional[ApprovalStore] = None) -> None:
        self._store = store

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_pending_actions",
            description="Return all pending actions awaiting user approval as a JSON list.",
            parameters={"type": "object", "properties": {}},
            category="proactive",
        )

    def execute(self, **params: Any) -> ToolResult:
        store = self._store or get_store()
        store.expire_stale()
        actions = store.list_pending()
        data = [a.to_screen_dict() for a in actions]
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=json.dumps(data, indent=2),
            metadata={"count": len(data)},
        )


# ---------------------------------------------------------------------------
# record_decision
# ---------------------------------------------------------------------------


@ToolRegistry.register("record_decision")
class RecordDecisionTool(BaseTool):
    """Record a user approval or denial for a queued action."""

    tool_id = "record_decision"

    def __init__(self, store: Optional[ApprovalStore] = None) -> None:
        self._store = store

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="record_decision",
            description=(
                "Record the user's approval or denial for a pending action. "
                "Set remember=true to save the decision to permission memory so "
                "the same pattern is handled automatically in future."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action_id": {
                        "type": "string",
                        "description": "The action_id returned by queue_action.",
                    },
                    "approved": {
                        "type": "boolean",
                        "description": "True to approve, false to deny.",
                    },
                    "remember": {
                        "type": "boolean",
                        "description": "Save decision to permission memory for this pattern.",
                    },
                    "notes": {
                        "type": "string",
                        "description": "Optional note to store alongside the permission rule.",
                    },
                    "expected_hash": {
                        "type": "string",
                        "description": "Optional expected action_hash for hash-bound approval.",
                    },
                },
                "required": ["action_id", "approved"],
            },
            category="proactive",
        )

    def execute(self, **params: Any) -> ToolResult:
        store = self._store or get_store()
        action_id = params["action_id"]
        approved = bool(params.get("approved", False))
        remember = bool(params.get("remember", False))
        notes = params.get("notes", "")
        expected_hash = params.get("expected_hash")

        try:
            if approved:
                action = store.approve_action(
                    action_id,
                    expected_hash=expected_hash
                    if isinstance(expected_hash, str)
                    else None,
                )
            else:
                action = store.deny_action(action_id)
        except KeyError:
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Action not found: {action_id}",
            )
        except (ApprovalError, KillSwitchEngagedError) as exc:
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=str(exc),
            )

        remember_applied = remember and action.tier != TIER_HIGH
        decision = ""
        if remember_applied:
            decision = DECISION_ALWAYS_APPROVE if approved else DECISION_ALWAYS_DENY
            store.set_permission(
                action.permission_key,
                decision,
                approved=approved,
                notes=notes,
            )

        msg = f"Action {action_id} {'approved' if approved else 'denied'}."
        if remember_applied:
            msg += f" Permission '{action.permission_key}' saved as {decision}."
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=msg,
            metadata={
                "action_id": action_id,
                "approved": approved,
                "remembered": remember_applied,
                "action_hash": action.action_hash,
            },
        )


# ---------------------------------------------------------------------------
# execute_pending_actions
# ---------------------------------------------------------------------------


@ToolRegistry.register("execute_pending_actions")
class ExecutePendingActionsTool(BaseTool):
    """Execute all approved (or trivial) actions and return a summary."""

    tool_id = "execute_pending_actions"

    def __init__(
        self,
        store: Optional[ApprovalStore] = None,
        executor_fn: Optional[Any] = None,
    ) -> None:
        self._store = store
        # executor_fn(action: PendingAction) -> (success: bool, message: str)
        self._executor_fn = executor_fn

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="execute_pending_actions",
            description=(
                "Execute all approved actions in the queue. "
                "Returns a JSON summary of what succeeded and what failed."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of specific action IDs to execute. "
                        "If omitted, executes all approved actions.",
                    },
                },
            },
            category="proactive",
        )

    def execute(self, **params: Any) -> ToolResult:
        store = self._store or get_store()
        ks = store._effective_kill_switch()
        blocked = self._kill_switch_blocked(kill_switch=ks)
        if blocked is not None:
            return blocked
        store.expire_stale()
        action_ids: Optional[List[str]] = params.get("action_ids")

        if action_ids:
            actions: List[PendingAction] = []
            results: List[Dict[str, Any]] = []
            seen_ids: set[str] = set()
            for aid in action_ids:
                if aid in seen_ids:
                    continue
                seen_ids.add(aid)
                found = store.get_action(aid)
                if found is None:
                    results.append(
                        {
                            "id": aid,
                            "action_type": "",
                            "description": "",
                            "success": False,
                            "message": f"Approval {aid} not found",
                        }
                    )
                    continue
                actions.append(found)
        else:
            actions = store.list_approved()
            results = []

        for action in actions:
            ok, verify_detail = store.verify_approved(
                action.id,
                action_type=action.action_type,
                payload=action.payload,
                target=action.target,
            )
            if not ok:
                results.append(
                    {
                        "id": action.id,
                        "action_type": action.action_type,
                        "description": action.description,
                        "success": False,
                        "message": verify_detail,
                    }
                )
                continue
            if ks.is_engaged() is True:
                results.append(
                    {
                        "id": action.id,
                        "action_type": action.action_type,
                        "description": action.description,
                        "success": False,
                        "message": "Kill switch engaged: action aborted before execution.",
                    }
                )
                break
            success, message = self._run_action(action)
            if success:
                consumed, consume_detail = store.consume_approved(
                    action.id,
                    action_type=action.action_type,
                    payload=action.payload,
                    target=action.target,
                )
                if not consumed:
                    success = False
                    message = consume_detail
            results.append(
                {
                    "id": action.id,
                    "action_type": action.action_type,
                    "description": action.description,
                    "success": success,
                    "message": message,
                }
            )

        failed = sum(not entry["success"] for entry in results)
        return ToolResult(
            tool_name=self.spec.name,
            success=failed == 0,
            content=json.dumps(results, indent=2),
            metadata={
                "attempted": len(results),
                "executed": len(results) - failed,
                "failed": failed,
            },
        )

    def _run_action(self, action: PendingAction) -> Tuple[bool, str]:
        if self._executor_fn is not None:
            try:
                return self._executor_fn(action)
            except Exception as exc:
                return False, str(exc)

        # Built-in dispatcher — extend as connectors grow
        payload = action.payload
        atype = action.action_type

        try:
            if atype == "email_delete":
                return _exec_email_delete(payload)
            if atype == "email_archive":
                return _exec_email_archive(payload)
            if atype == "sms_send":
                return _exec_sms_send(payload)
            if atype == "sms_draft_reply":
                return _exec_sms_draft_reply(payload)
            if atype == "calendar_decline":
                return _exec_calendar_decline(payload)
            if atype == "calendar_accept":
                return _exec_calendar_accept(payload)
            if atype == "email_send":
                return _exec_email_send(payload)
            if atype in {"calendar_create", "calendar_update"}:
                return _exec_calendar_upsert(payload)
            return False, f"No executor registered for action_type '{atype}'"
        except Exception as exc:
            return False, str(exc)


# ---------------------------------------------------------------------------
# Built-in action executors (thin wrappers around connector/channel APIs)
# ---------------------------------------------------------------------------


def _validated_sms_draft_fields(
    payload: Dict[str, Any],
) -> Tuple[Optional[Tuple[str, str]], str]:
    """Return normalized SMS draft fields or an actionable validation error."""
    raw_contact = payload.get("contact")
    raw_body = payload.get("body")
    if not isinstance(raw_contact, str) or not raw_contact.strip():
        return None, "Missing contact in payload"
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None, "Missing body in payload"
    return (raw_contact.strip(), raw_body.strip()), ""


def _exec_sms_draft_reply(payload: Dict[str, Any]) -> Tuple[bool, str]:
    """Validate and surface a draft without sending it."""

    fields, error = _validated_sms_draft_fields(payload)
    if fields is None:
        return False, error
    contact, body = fields
    return True, f"Draft for {contact}: {body[:80]}"


def _exec_email_delete(payload: Dict[str, Any]) -> Tuple[bool, str]:
    msg_id = payload.get("message_id", "")
    if not msg_id:
        return False, "Missing message_id in payload"
    try:
        from openjarvis.connectors.gmail import GmailConnector

        conn = GmailConnector()
        conn.delete_message(msg_id)
        return True, f"Deleted email {msg_id}"
    except Exception as exc:
        return False, str(exc)


def _exec_email_archive(payload: Dict[str, Any]) -> Tuple[bool, str]:
    msg_id = payload.get("message_id", "")
    if not msg_id:
        return False, "Missing message_id in payload"
    try:
        from openjarvis.connectors.gmail import GmailConnector

        conn = GmailConnector()
        conn.archive_message(msg_id)
        return True, f"Archived email {msg_id}"
    except Exception as exc:
        return False, str(exc)


def _exec_sms_send(payload: Dict[str, Any]) -> Tuple[bool, str]:
    contact = payload.get("contact", "")
    body = payload.get("body", "")
    if not contact or not body:
        return False, "Missing contact or body in payload"
    try:
        from openjarvis.channels.imessage_daemon import send_imessage

        send_imessage(contact, body)
        return True, f"Sent iMessage to {contact}"
    except Exception as exc:
        return False, str(exc)


def _exec_calendar_decline(payload: Dict[str, Any]) -> Tuple[bool, str]:
    event_id = payload.get("event_id", "")
    calendar_id = payload.get("calendar_id", "primary")
    if not event_id:
        return False, "Missing event_id in payload"
    try:
        from openjarvis.connectors.gcalendar import GCalendarConnector

        conn = GCalendarConnector()
        conn.decline_event(event_id, calendar_id=calendar_id)
        return True, f"Declined calendar event {event_id}"
    except Exception as exc:
        return False, str(exc)


def _exec_calendar_accept(payload: Dict[str, Any]) -> Tuple[bool, str]:
    event_id = payload.get("event_id", "")
    calendar_id = payload.get("calendar_id", "primary")
    if not event_id:
        return False, "Missing event_id in payload"
    try:
        from openjarvis.connectors.gcalendar import GCalendarConnector

        conn = GCalendarConnector()
        conn.accept_event(event_id, calendar_id=calendar_id)
        return True, f"Accepted calendar event {event_id}"
    except Exception as exc:
        return False, str(exc)


def _exec_email_send(payload: Dict[str, Any]) -> Tuple[bool, str]:
    to = str(payload.get("to") or "").strip()
    subject = str(payload.get("subject") or "").strip()
    body = str(payload.get("body") or "").strip()
    thread_id = str(payload.get("thread_id") or "").strip()
    if not to or not body:
        return False, "Missing recipient or body in payload"
    try:
        from openjarvis.channels.gmail import GmailChannel

        channel = GmailChannel()
        if channel._service is None:
            return False, "GmailChannel transport is not connected"
        sent = channel.send(
            to,
            body,
            conversation_id=thread_id,
            metadata={"subject": subject or "Reply"},
        )
        return (
            (True, f"Sent email to {to}")
            if sent
            else (False, f"Failed to send email to {to}")
        )
    except Exception as exc:
        return False, str(exc)


def _exec_calendar_upsert(payload: Dict[str, Any]) -> Tuple[bool, str]:
    title = str(payload.get("title") or "").strip()
    start_at = str(payload.get("start_at") or "").strip()
    if not title or not start_at:
        return False, "Missing title or start_at in payload"
    try:
        from openjarvis.connectors.calendar_sync import CalendarManager

        mgr = CalendarManager()
        try:
            ev = mgr.upsert_event(
                event_id=str(payload.get("event_id") or "") or None,
                calendar_id=str(payload.get("calendar_id") or "primary"),
                title=title,
                start_at=start_at,
                end_at=str(payload.get("end_at") or "") or None,
                source="user_approved",
                attendees=list(payload.get("attendees") or []),
            )
            return True, f"Saved calendar event {ev.id}"
        finally:
            mgr.close()
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Approval response parser (for channel message handlers)
# ---------------------------------------------------------------------------

# Matches: "abc123 yes", "yes abc123", "always yes abc123", "yes all", etc.
_APPROVAL_RE = re.compile(
    r"\b(?P<always>always\s+)?(?P<decision>yes|no|approve|deny)\s+(?P<target>[a-f0-9]{12}|all)\b"
    r"|"
    r"\b(?P<target2>[a-f0-9]{12}|all)\s+(?P<always2>always\s+)?(?P<decision2>yes|no|approve|deny)\b",
    re.IGNORECASE,
)


def parse_approval_response(
    text: str,
    store: Optional[ApprovalStore] = None,
) -> List[Dict[str, Any]]:
    """Parse a free-text message for approval tokens and update the store.

    Returns a list of dicts describing each decision that was processed,
    for use in an acknowledgement message back to the user.

    Call this from any channel message handler before routing the message
    to the main agent, e.g. inside the iMessage daemon or Telegram bot.
    """
    s = store or get_store()
    processed: List[Dict[str, Any]] = []

    # Notification template displays ids as `[abc123]`; users naturally reply
    # with `{abc123} yes`, `(abc123) yes`, etc.  Strip those surrounding
    # brackets/braces/parens before regex matching so the word-boundary
    # check sees a clean id.
    text = re.sub(r"[\[\]\{\}\(\)]", " ", text)

    for m in _APPROVAL_RE.finditer(text):
        target = (m.group("target") or m.group("target2") or "").lower()
        raw_decision = (m.group("decision") or m.group("decision2") or "").lower()
        always = bool(m.group("always") or m.group("always2"))

        approved = raw_decision in ("yes", "approve")

        if target == "all":
            s.expire_stale()
            pending = s.list_pending()
            for action in pending:
                try:
                    if approved:
                        s.approve_action(action.id)
                    else:
                        s.deny_action(action.id)
                except ApprovalError:
                    continue
                remember = always and action.tier in (TIER_LOW, TIER_MEDIUM)
                if remember:
                    decision = (
                        DECISION_ALWAYS_APPROVE if approved else DECISION_ALWAYS_DENY
                    )
                    s.set_permission(action.permission_key, decision, approved=approved)
                processed.append(
                    {"id": action.id, "approved": approved, "remembered": remember}
                )
        else:
            action = s.get_action(target)
            if action is None:
                continue
            try:
                if approved:
                    s.approve_action(target)
                else:
                    s.deny_action(target)
            except ApprovalError:
                continue
            remember = always and action.tier in (TIER_LOW, TIER_MEDIUM)
            if remember:
                decision = DECISION_ALWAYS_APPROVE if approved else DECISION_ALWAYS_DENY
                s.set_permission(action.permission_key, decision, approved=approved)
            processed.append(
                {"id": target, "approved": approved, "remembered": remember}
            )

    return processed


__all__ = [
    "CheckPermissionTool",
    "ExecutePendingActionsTool",
    "GetPendingActionsTool",
    "QueueActionTool",
    "RecordDecisionTool",
    "get_store",
    "parse_approval_response",
]
