"""F10 security tests: hash-bound, 15-minute, single-use approvals."""

from __future__ import annotations

import importlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import openjarvis.server.approval_routes as approval_routes_mod
import openjarvis.tools._stubs as tool_stubs_mod
import openjarvis.tools.approval_store as approval_store_mod
import openjarvis.tools.proactive_tools as proactive_tools_mod
from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.tools._stubs import (
    APPROVAL_TTL_SECONDS,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalHashMismatchError,
    ApprovalRequest,
    ApprovalStateError,
    BaseTool,
    ToolExecutor,
    ToolSpec,
    compute_action_hash,
)
from openjarvis.tools.approval_store import (
    STATUS_APPROVED,
    STATUS_EXECUTED,
    STATUS_EXPIRED,
    TIER_HIGH,
    TIER_MEDIUM,
    ApprovalStore,
)
from openjarvis.tools.proactive_tools import (
    ExecutePendingActionsTool,
    GetPendingActionsTool,
    RecordDecisionTool,
)

try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


class _WriteEmailTool(BaseTool):
    tool_id = "channel_send"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="channel_send",
            description="Send a message to an external recipient.",
            parameters={
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["to", "body"],
            },
            requires_confirmation=True,
            required_capabilities=["channel:send"],
        )

    def execute(self, **params: Any) -> ToolResult:
        self.calls.append(dict(params))
        return ToolResult(
            tool_name=self.tool_id,
            content=f"sent to {params.get('to')}",
            success=True,
        )


def _store(tmp_path) -> ApprovalStore:
    return ApprovalStore(db_path=str(tmp_path / "approvals.db"))


class TestActionHashBinding:
    def test_hash_is_canonical_and_sensitive_to_every_field(self) -> None:
        h1 = compute_action_hash(
            "channel_send",
            {"to": "alice@example.com", "body": "hi", "meta": {"b": 2, "a": 1}},
            target="alice@example.com",
        )
        h_reordered = compute_action_hash(
            "channel_send",
            {"meta": {"a": 1, "b": 2}, "body": "hi", "to": "alice@example.com"},
            target="alice@example.com",
        )
        assert h1 == h_reordered

        h_changed_param = compute_action_hash(
            "channel_send",
            {"to": "bob@example.com", "body": "hi", "meta": {"a": 1, "b": 2}},
            target="alice@example.com",
        )
        h_changed_type = compute_action_hash(
            "file_write",
            {"to": "alice@example.com", "body": "hi", "meta": {"a": 1, "b": 2}},
            target="alice@example.com",
        )
        h_changed_target = compute_action_hash(
            "channel_send",
            {"to": "alice@example.com", "body": "hi", "meta": {"a": 1, "b": 2}},
            target="bob@example.com",
        )
        assert len({h1, h_changed_param, h_changed_type, h_changed_target}) == 4

    def test_approval_defaults_to_15_minutes_and_carries_screen_data(
        self, tmp_path
    ) -> None:
        store = _store(tmp_path)
        try:
            action = store.queue_action(
                action_type="channel_send",
                description="Send message to Alice",
                payload={"to": "alice@example.com", "body": "hello"},
                permission_key="channel_send:alice@example.com",
                tier=TIER_HIGH,
                source_run="run-123",
            )
            created = datetime.fromisoformat(action.created_at)
            expires = datetime.fromisoformat(action.expires_at)
            assert (
                int(round((expires - created).total_seconds())) == APPROVAL_TTL_SECONDS
            )
            assert action.target == "alice@example.com"
            assert action.source_run == "run-123"
            assert len(action.action_hash) == 64

            screen = json.loads(GetPendingActionsTool(store=store).execute().content)[0]
            assert screen["action_type"] == "channel_send"
            assert screen["target"] == "alice@example.com"
            assert screen["parameters"] == {"to": "alice@example.com", "body": "hello"}
            assert screen["risk_tier"] == TIER_HIGH
            assert screen["source_run"] == "run-123"
            assert screen["action_hash"] == action.action_hash
        finally:
            store.close()

    def test_param_mutation_invalidates_approval_and_forces_reask(
        self, tmp_path
    ) -> None:
        store = _store(tmp_path)
        tool = _WriteEmailTool()
        try:
            action = store.queue_action(
                action_type="channel_send",
                description="Send email to Alice",
                payload={"to": "alice@example.com", "body": "Approved text"},
                permission_key="channel_send:alice",
                tier=TIER_HIGH,
                source_run="run-1",
            )
            store.approve_action(action.id, expected_hash=action.action_hash)

            executor = ToolExecutor(
                [tool],
                approval_store=store,
                source_run="run-1",
            )
            tampered_call = ToolCall(
                id="c1",
                name="channel_send",
                arguments=json.dumps(
                    {
                        "to": "alice@example.com",
                        "body": "Tampered text!",
                        "_approval_id": action.id,
                    }
                ),
            )
            result = executor.execute(tampered_call)
            assert result.success is False
            assert "hash mismatch" in result.content
            assert tool.calls == []
            assert store.get_action(action.id).status == STATUS_APPROVED
        finally:
            store.close()

    def test_single_use_happy_path_and_replay_rejection(self, tmp_path) -> None:
        store = _store(tmp_path)
        tool = _WriteEmailTool()
        try:
            executor = ToolExecutor(
                [tool],
                approval_store=store,
                source_run="run-abc",
                queue_unapproved=True,
            )
            args = {"to": "alice@example.com", "body": "Offer acceptance"}
            denied = executor.execute(
                ToolCall(id="c1", name="channel_send", arguments=json.dumps(args))
            )
            assert denied.success is False
            assert "requires confirmation" in denied.content
            approval_id = denied.metadata["approval_id"]
            assert tool.calls == []

            approved = store.approve_action(
                approval_id, expected_hash=denied.metadata["action_hash"]
            )
            assert approved.status == STATUS_APPROVED

            ok_result = executor.execute(
                ToolCall(
                    id="c2",
                    name="channel_send",
                    arguments=json.dumps({**args, "_approval_id": approval_id}),
                )
            )
            assert ok_result.success is True
            assert tool.calls == [args]
            persisted = store.get_action(approval_id)
            assert persisted is not None
            assert persisted.status == STATUS_EXECUTED
            assert persisted.consumed_at is not None

            replay = executor.execute(
                ToolCall(
                    id="c3",
                    name="channel_send",
                    arguments=json.dumps({**args, "_approval_id": approval_id}),
                )
            )
            assert replay.success is False
            assert "already been used" in replay.content
            assert len(tool.calls) == 1
        finally:
            store.close()

    def test_concurrent_single_use_consumption_allows_only_one(self, tmp_path) -> None:
        store = _store(tmp_path)
        try:
            action = store.queue_action(
                action_type="channel_send",
                description="Send once",
                payload={"to": "alice@example.com", "body": "hello"},
                permission_key="channel_send:alice",
                tier=TIER_HIGH,
            )
            store.approve_action(action.id)

            def _try_consume(_idx: int) -> bool:
                ok, _ = store.consume_approved(
                    action.id,
                    action_type="channel_send",
                    payload={"to": "alice@example.com", "body": "hello"},
                )
                return ok

            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(_try_consume, range(8)))
            assert outcomes.count(True) == 1
        finally:
            store.close()


class TestDeniedAndExpiryPaths:
    def test_denied_by_default_and_bogus_token_rejected(self, tmp_path) -> None:
        store = _store(tmp_path)
        tool = _WriteEmailTool()
        try:
            no_store_exec = ToolExecutor([tool])
            res1 = no_store_exec.execute(
                ToolCall(
                    id="c1",
                    name="channel_send",
                    arguments=json.dumps(
                        {"to": "a@b.com", "body": "hi", "_approval_id": "forged"}
                    ),
                )
            )
            assert res1.success is False
            assert "no approval store" in res1.content

            with_store_exec = ToolExecutor([tool], approval_store=store)
            res2 = with_store_exec.execute(
                ToolCall(
                    id="c2",
                    name="channel_send",
                    arguments=json.dumps(
                        {"to": "a@b.com", "body": "hi", "_approval_id": "missing"}
                    ),
                )
            )
            assert res2.success is False
            assert "not found" in res2.content

            pending = store.queue_action(
                action_type="channel_send",
                description="Not approved yet",
                payload={"to": "a@b.com", "body": "hi"},
                permission_key="channel_send:a",
                tier=TIER_HIGH,
            )
            res3 = with_store_exec.execute(
                ToolCall(
                    id="c3",
                    name="channel_send",
                    arguments=json.dumps(
                        {"to": "a@b.com", "body": "hi", "_approval_id": pending.id}
                    ),
                )
            )
            assert res3.success is False
            assert "not approved" in res3.content
            assert tool.calls == []
        finally:
            store.close()

    def test_expired_approval_cannot_be_approved_or_executed(self, tmp_path) -> None:
        store = _store(tmp_path)
        try:
            a1 = store.queue_action(
                action_type="channel_send",
                description="Expired before decision",
                payload={"to": "a@b.com", "body": "hi"},
                permission_key="k",
                tier=TIER_MEDIUM,
            )
            past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            store._conn.execute(
                "UPDATE pending_actions SET expires_at = ? WHERE id = ?",
                (past, a1.id),
            )
            store._conn.commit()
            with pytest.raises(ApprovalExpiredError):
                store.approve_action(a1.id)
            assert store.get_action(a1.id).status == STATUS_EXPIRED

            a2 = store.queue_action(
                action_type="channel_send",
                description="Expired after approval",
                payload={"to": "a@b.com", "body": "hi"},
                permission_key="k",
                tier=TIER_MEDIUM,
            )
            store.approve_action(a2.id)
            store._conn.execute(
                "UPDATE pending_actions SET expires_at = ? WHERE id = ?",
                (past, a2.id),
            )
            store._conn.commit()
            assert store.list_approved() == []
            ok, msg = store.consume_approved(a2.id)
            assert ok is False
            assert "expired" in msg
            assert store.get_action(a2.id).status == STATUS_EXPIRED
        finally:
            store.close()

    def test_db_payload_tamper_fails_hash_integrity_and_blocks_execute(
        self, tmp_path
    ) -> None:
        store = _store(tmp_path)
        ran: list[str] = []
        try:
            action = store.queue_action(
                action_type="sms_draft_reply",
                description="Draft SMS",
                payload={"contact": "+15550001111", "body": "Safe message"},
                permission_key="sms_draft_reply:test",
                tier=TIER_MEDIUM,
            )
            store.approve_action(action.id)
            store._conn.execute(
                "UPDATE pending_actions SET payload = ? WHERE id = ?",
                (
                    json.dumps({"contact": "+15550001111", "body": "Evil link!"}),
                    action.id,
                ),
            )
            store._conn.commit()

            tool = ExecutePendingActionsTool(
                store=store,
                executor_fn=lambda act: (ran.append(act.id) or True, "done"),
            )
            res = tool.execute(action_ids=[action.id])
            assert res.success is False
            entry = json.loads(res.content)[0]
            assert entry["success"] is False
            assert "hash integrity" in entry["message"]
            assert ran == []
        finally:
            store.close()

    def test_high_tier_record_decision_never_remembers_always_approve(
        self, tmp_path
    ) -> None:
        store = _store(tmp_path)
        try:
            action = store.queue_action(
                action_type="shell_exec",
                description="Run build",
                payload={"command": "echo ok"},
                permission_key="shell_exec:echo",
                tier=TIER_HIGH,
            )
            res = RecordDecisionTool(store=store).execute(
                action_id=action.id, approved=True, remember=True
            )
            assert res.success is True
            assert res.metadata["remembered"] is False
            assert store.get_permission("shell_exec:echo") is None
        finally:
            store.close()

    def test_interactive_approval_callback_receives_bound_screen_request(self) -> None:
        seen: list[ApprovalRequest] = []
        tool = _WriteEmailTool()
        executor = ToolExecutor(
            [tool],
            interactive=True,
            approval_callback=lambda req: seen.append(req) or False,
            source_run="run-screen-42",
        )
        res = executor.execute(
            ToolCall(
                id="c1",
                name="channel_send",
                arguments=json.dumps({"to": "hr@company.com", "body": "Resume"}),
            )
        )
        assert res.success is False
        assert "denied by user" in res.content
        assert len(seen) == 1
        req = seen[0]
        assert req.action_type == "channel_send"
        assert req.target == "hr@company.com"
        assert req.parameters == {"to": "hr@company.com", "body": "Resume"}
        assert req.risk_tier == "high"
        assert req.source_run == "run-screen-42"
        assert len(req.action_hash) == 64

    def test_legacy_unhashed_db_migrates_and_fails_closed(self, tmp_path) -> None:
        import sqlite3

        db_path = tmp_path / "legacy.db"
        conn = sqlite3.connect(str(db_path))
        conn.executescript("""
            CREATE TABLE pending_actions (
                id TEXT PRIMARY KEY,
                action_type TEXT NOT NULL,
                description TEXT NOT NULL,
                payload TEXT NOT NULL,
                permission_key TEXT NOT NULL,
                tier TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                notification_sent INTEGER NOT NULL DEFAULT 0,
                decision_at TEXT
            );
            CREATE TABLE permission_memory (
                permission_key TEXT PRIMARY KEY,
                decision TEXT NOT NULL,
                times_approved INTEGER NOT NULL DEFAULT 0,
                times_denied INTEGER NOT NULL DEFAULT 0,
                last_updated TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT ''
            );
        """)
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        conn.execute(
            "INSERT INTO pending_actions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy123",
                "channel_send",
                "Legacy action",
                json.dumps({"to": "a@b.com"}),
                "k",
                "high",
                "approved",
                "2026-01-01T00:00:00+00:00",
                future,
                0,
                None,
            ),
        )
        conn.commit()
        conn.close()

        store = ApprovalStore(db_path=str(db_path))
        try:
            ok, msg = store.consume_approved("legacy123")
            assert ok is False
            assert "lacks an action hash" in msg
        finally:
            store.close()


@pytest.mark.skipif(not HAS_FASTAPI, reason="fastapi not installed")
class TestApprovalRoutesV2:
    def test_routes_expose_screen_fields_and_enforce_hash_expiry_single_use(
        self, tmp_path
    ) -> None:
        store = _store(tmp_path)
        original = approval_routes_mod._store
        approval_routes_mod._store = store
        try:
            app = FastAPI()
            app.include_router(approval_routes_mod.router)
            client = TestClient(app)

            action = store.queue_action(
                action_type="channel_send",
                description="Send email",
                payload={"to": "recruiter@example.com", "body": "Applied"},
                permission_key="channel_send:recruiter",
                tier=TIER_HIGH,
                source_run="run-ui-9",
            )

            detail = client.get(f"/v1/approvals/{action.id}")
            assert detail.status_code == 200
            body = detail.json()
            assert body["action_type"] == "channel_send"
            assert body["target"] == "recruiter@example.com"
            assert body["parameters"] == {
                "to": "recruiter@example.com",
                "body": "Applied",
            }
            assert body["risk_tier"] == TIER_HIGH
            assert body["source_run"] == "run-ui-9"
            assert body["action_hash"] == action.action_hash

            mismatch = client.post(
                f"/v1/approvals/{action.id}/approve",
                json={"action_hash": "0" * 64},
            )
            assert mismatch.status_code == 409

            approved = client.post(
                f"/v1/approvals/{action.id}/approve",
                json={"action_hash": action.action_hash},
            )
            assert approved.status_code == 200
            assert approved.json()["action_hash"] == action.action_hash

            second_approve = client.post(f"/v1/approvals/{action.id}/approve")
            assert second_approve.status_code == 409

            stale = store.queue_action(
                action_type="file_write",
                description="Expired item",
                payload={"path": "out.txt"},
                permission_key="file_write:out",
                tier=TIER_MEDIUM,
            )
            past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            store._conn.execute(
                "UPDATE pending_actions SET expires_at = ? WHERE id = ?",
                (past, stale.id),
            )
            store._conn.commit()
            expired_resp = client.post(f"/v1/approvals/{stale.id}/approve")
            assert expired_resp.status_code == 410
        finally:
            approval_routes_mod._store = original
            store.close()


class TestReloadSafety:
    def test_reloading_approval_modules_preserves_types_and_stores(
        self, tmp_path
    ) -> None:
        base_err = ApprovalError
        exp_err = ApprovalExpiredError
        hash_err = ApprovalHashMismatchError
        state_err = ApprovalStateError
        req_cls = ApprovalRequest

        sentinel_store = _store(tmp_path)
        orig_routes_store = approval_routes_mod._store
        orig_tools_store = proactive_tools_mod._store
        approval_routes_mod._store = sentinel_store
        proactive_tools_mod._store = sentinel_store
        try:
            reloaded_store_mod = importlib.reload(approval_store_mod)
            reloaded_tools_mod = importlib.reload(proactive_tools_mod)
            reloaded_routes_mod = importlib.reload(approval_routes_mod)

            assert reloaded_store_mod.ApprovalError is base_err
            assert reloaded_store_mod.ApprovalExpiredError is exp_err
            assert reloaded_store_mod.ApprovalHashMismatchError is hash_err
            assert reloaded_store_mod.ApprovalStateError is state_err
            assert tool_stubs_mod.ApprovalRequest is req_cls
            assert reloaded_tools_mod.ApprovalError is base_err
            assert reloaded_tools_mod._store is sentinel_store
            assert reloaded_routes_mod._store is sentinel_store
            assert reloaded_routes_mod.ApprovalExpiredError is exp_err
        finally:
            approval_routes_mod._store = orig_routes_store
            proactive_tools_mod._store = orig_tools_store
            sentinel_store.close()
