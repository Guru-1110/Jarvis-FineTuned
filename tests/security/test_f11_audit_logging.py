"""F11 security tests: tamper-evident Merkle audit logging and N7 redaction."""

from __future__ import annotations

import importlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import openjarvis.core.events as events_mod
import openjarvis.security.audit as audit_mod
import openjarvis.security.types as sec_types_mod
import openjarvis.server.approval_routes as approval_routes_mod
import openjarvis.tools.approval_store as approval_store_mod
from openjarvis.core.events import EventBus
from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.security.audit import AuditLogger, verify_audit_log
from openjarvis.security.capabilities import CapabilityPolicy
from openjarvis.security.taint import TaintLabel, TaintSet
from openjarvis.security.types import (
    AUDIT_SCHEMA_VERSION,
    AuditEvent,
    AuditEventType,
    AuditWriteError,
    redact,
)
from openjarvis.tools._stubs import BaseTool, ToolExecutor, ToolSpec
from openjarvis.tools.approval_store import TIER_HIGH, TIER_MEDIUM, ApprovalStore

try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


class _WriteTool(BaseTool):
    tool_id = "file_write"

    def __init__(self, *, requires_confirmation: bool = True, fail: bool = False):
        self.calls: list[dict[str, Any]] = []
        self._requires_confirmation = requires_confirmation
        self._fail = fail

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="file_write",
            description="Write a file.",
            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
            requires_confirmation=self._requires_confirmation,
            required_capabilities=["file:write"],
        )

    def execute(self, **params: Any) -> ToolResult:
        self.calls.append(dict(params))
        if self._fail:
            raise RuntimeError(
                "upstream failed with sk-proj-plantsecret1234567890abcdef"
            )
        return ToolResult(tool_name="file_write", content="ok", success=True)


class _ReadOnlyTool(BaseTool):
    tool_id = "file_read"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="file_read",
            description="Read a file.",
            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
            requires_confirmation=False,
            required_capabilities=["file:read"],
        )

    def execute(self, **params: Any) -> ToolResult:
        self.calls.append(dict(params))
        return ToolResult(tool_name="file_read", content="read-ok", success=True)


class _SendTool(BaseTool):
    tool_id = "channel_send"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="channel_send",
            description="Send outbound message.",
            parameters={"type": "object", "properties": {"to": {"type": "string"}}},
            requires_confirmation=True,
            required_capabilities=["channel:send"],
        )

    def execute(self, **params: Any) -> ToolResult:
        self.calls.append(dict(params))
        return ToolResult(tool_name="channel_send", content="sent", success=True)


def _types(events: list[AuditEvent]) -> set[AuditEventType | str]:
    return {ev.event_type for ev in events}


class TestEventCoverage:
    def test_tool_and_approval_lifecycle_emit_all_expected_event_types(
        self, tmp_path
    ) -> None:
        db_path = tmp_path / "audit.db"
        audit = AuditLogger(db_path=db_path)
        bus = EventBus(record_history=True)
        store = ApprovalStore(
            db_path=str(tmp_path / "approvals.db"),
            audit_logger=audit,
            bus=bus,
        )
        try:
            # 1. Interactive happy path: requested -> granted -> started -> succeeded
            tool = _WriteTool(requires_confirmation=True)
            exec_ok = ToolExecutor(
                [tool],
                bus=bus,
                audit_logger=audit,
                interactive=True,
                confirm_callback=lambda _p: True,
                source_run="run-1",
            )
            res = exec_ok.execute(
                ToolCall(
                    id="c1",
                    name="file_write",
                    arguments=json.dumps({"path": "out.txt"}),
                )
            )
            assert res.success is True

            # 2. Failure path: started -> failed
            failing = _WriteTool(requires_confirmation=True, fail=True)
            exec_fail = ToolExecutor(
                [failing],
                bus=bus,
                audit_logger=audit,
                interactive=True,
                confirm_callback=lambda _p: True,
                source_run="run-2",
            )
            res_fail = exec_fail.execute(
                ToolCall(
                    id="c2",
                    name="file_write",
                    arguments=json.dumps({"path": "err.txt"}),
                )
            )
            assert res_fail.success is False

            # 3. Denied paths: user denied + capability denied + taint + forged token
            exec_deny = ToolExecutor(
                [_WriteTool(requires_confirmation=True)],
                bus=bus,
                audit_logger=audit,
                interactive=True,
                confirm_callback=lambda _p: False,
                source_run="run-3",
            )
            exec_deny.execute(
                ToolCall(id="c3", name="file_write", arguments='{"path": "x"}')
            )

            deny_policy = CapabilityPolicy(default_deny=True)
            exec_cap = ToolExecutor(
                [_WriteTool(requires_confirmation=False)],
                audit_logger=audit,
                capability_policy=deny_policy,
                agent_id="restricted",
            )
            exec_cap.execute(
                ToolCall(id="c4", name="file_write", arguments='{"path": "y"}')
            )

            exec_taint = ToolExecutor([_SendTool()], audit_logger=audit)
            exec_taint.execute(
                ToolCall(
                    id="c5",
                    name="channel_send",
                    arguments=json.dumps({"to": "a@b.com"}),
                )
            )
            exec_taint_block = ToolExecutor(
                [_WriteTool(requires_confirmation=False)], audit_logger=audit
            )
            exec_taint_block.execute(
                ToolCall(
                    id="c6",
                    name="file_write",
                    arguments=json.dumps(
                        {
                            "path": "leak.txt",
                            "_taint": None,
                        }
                    ),
                )
            )
            # Explicit taint violation check
            exec_taint_real = ToolExecutor([_WriteTool()], audit_logger=audit)
            with exec_taint_real._taint_lock:
                exec_taint_real._session_taint = TaintSet.from_labels(TaintLabel.SECRET)
            exec_taint_real.execute(
                ToolCall(id="c7", name="file_write", arguments='{"path": "s.txt"}')
            )

            # 4. ApprovalStore full lifecycle
            a_ok = store.queue_action(
                action_type="file_write",
                description="Write ok",
                payload={"path": "ok.txt"},
                permission_key="file_write:ok",
                tier=TIER_HIGH,
                source_run="run-store",
            )
            store.approve_action(a_ok.id, expected_hash=a_ok.action_hash)

            exec_bound = ToolExecutor(
                [tool],
                bus=bus,
                audit_logger=audit,
                approval_store=store,
                source_run="run-store",
            )
            # Hash mismatch attempt
            bad_exec = exec_bound.execute(
                ToolCall(
                    id="c8",
                    name="file_write",
                    arguments=json.dumps(
                        {"path": "tampered.txt", "_approval_id": a_ok.id}
                    ),
                )
            )
            assert bad_exec.success is False

            # Valid consume
            good_exec = exec_bound.execute(
                ToolCall(
                    id="c9",
                    name="file_write",
                    arguments=json.dumps({"path": "ok.txt", "_approval_id": a_ok.id}),
                )
            )
            assert good_exec.success is True

            # Replay attempt
            replay_exec = exec_bound.execute(
                ToolCall(
                    id="c10",
                    name="file_write",
                    arguments=json.dumps({"path": "ok.txt", "_approval_id": a_ok.id}),
                )
            )
            assert replay_exec.success is False

            # Explicit deny & expiry
            a_deny = store.queue_action(
                action_type="file_write",
                description="Denied",
                payload={"path": "d.txt"},
                permission_key="k",
                tier=TIER_MEDIUM,
            )
            store.deny_action(a_deny.id)

            a_exp = store.queue_action(
                action_type="file_write",
                description="Expired",
                payload={"path": "exp.txt"},
                permission_key="k",
                tier=TIER_MEDIUM,
            )
            past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            store._conn.execute(
                "UPDATE pending_actions SET expires_at = ? WHERE id = ?",
                (past, a_exp.id),
            )
            store._conn.commit()
            store.expire_stale()

            # F12/F13 placeholders loggable directly
            for placeholder in (
                AuditEventType.KILL_SWITCH_ACTIVATED,
                AuditEventType.KILL_SWITCH_RELEASED,
                AuditEventType.CAPABILITY_BLOCKED,
            ):
                audit.log_audit(AuditEvent(event_type=placeholder, outcome="ok"))

            events = audit.get_audit_events(limit=200)
            emitted = _types(events)
            for expected in AuditEventType:
                assert expected in emitted, f"Missing audit event type: {expected}"

            assert all(ev.schema_version == AUDIT_SCHEMA_VERSION for ev in events)
            assert audit.verify_chain() == (True, None)
        finally:
            store.close()
            audit.close()


class TestMerkleIntegrityAndCheckpoints:
    def _seed(self, tmp_path, count: int = 5, checkpoint_interval: int = 2):
        db_path = tmp_path / "audit.db"
        audit = AuditLogger(db_path=db_path, checkpoint_interval=checkpoint_interval)
        for idx in range(count):
            audit.log_audit(
                AuditEvent(
                    event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                    tool_name="calculator",
                    action_type="calculator",
                    outcome="succeeded",
                    params_summary={"i": idx},
                )
            )
        assert audit.verify_chain() == (True, None)
        return db_path, audit

    def test_tamper_modify_detects_exact_broken_index(self, tmp_path) -> None:
        db_path, audit = self._seed(tmp_path, count=5)
        try:
            audit._conn.execute(
                "UPDATE security_events SET reason = 'tampered' WHERE id = 3"
            )
            audit._conn.commit()
            valid, broken_idx = audit.verify_chain()
            assert valid is False
            assert broken_idx == 2
        finally:
            audit.close()

    def test_delete_first_middle_and_tail_detected(self, tmp_path) -> None:
        # Middle deletion
        _, audit_mid = self._seed(tmp_path / "mid", count=4)
        try:
            audit_mid._conn.execute("DELETE FROM security_events WHERE id = 2")
            audit_mid._conn.commit()
            valid, broken_idx = audit_mid.verify_chain()
            assert valid is False
            assert broken_idx == 1
        finally:
            audit_mid.close()

        # First deletion
        _, audit_first = self._seed(tmp_path / "first", count=4)
        try:
            audit_first._conn.execute("DELETE FROM security_events WHERE id = 1")
            audit_first._conn.commit()
            valid, broken_idx = audit_first.verify_chain()
            assert valid is False
            assert broken_idx == 0
        finally:
            audit_first.close()

        # Tail deletion caught by chain_state & checkpoints
        _, audit_tail = self._seed(tmp_path / "tail", count=4)
        try:
            audit_tail._conn.execute("DELETE FROM security_events WHERE id = 4")
            audit_tail._conn.commit()
            valid, broken_idx = audit_tail.verify_chain()
            assert valid is False
            assert broken_idx == 3
        finally:
            audit_tail.close()

    def test_reorder_and_insert_detected(self, tmp_path) -> None:
        # Reorder rows 2 and 3
        _, audit_re = self._seed(tmp_path / "reorder", count=4)
        try:
            r2 = audit_re._conn.execute(
                "SELECT seq, row_hash, prev_hash FROM security_events WHERE id = 2"
            ).fetchone()
            r3 = audit_re._conn.execute(
                "SELECT seq, row_hash, prev_hash FROM security_events WHERE id = 3"
            ).fetchone()
            audit_re._conn.execute(
                "UPDATE security_events SET seq = ?, row_hash = ?, prev_hash = ? "
                "WHERE id = 2",
                r3,
            )
            audit_re._conn.execute(
                "UPDATE security_events SET seq = ?, row_hash = ?, prev_hash = ? "
                "WHERE id = 3",
                r2,
            )
            audit_re._conn.commit()
            valid, broken_idx = audit_re.verify_chain()
            assert valid is False
            assert broken_idx == 1
        finally:
            audit_re.close()

        # Spurious insert at tail
        _, audit_ins = self._seed(tmp_path / "insert", count=3, checkpoint_interval=3)
        try:
            tail = audit_ins.tail_hash()
            audit_ins._conn.execute(
                "INSERT INTO security_events "
                "(timestamp, event_type, row_hash, prev_hash, seq, chain_version) "
                "VALUES (1.0, 'tool_call_succeeded', 'deadbeef', ?, 4, '2')",
                (tail,),
            )
            audit_ins._conn.commit()
            valid, broken_idx = audit_ins.verify_chain()
            assert valid is False
            assert broken_idx == 3
        finally:
            audit_ins.close()

    def test_periodic_merkle_checkpoints_and_verify_cli_helper(self, tmp_path) -> None:
        db_path, audit = self._seed(tmp_path, count=6, checkpoint_interval=2)
        try:
            cps = audit.list_checkpoints()
            assert len(cps) == 3
            assert [cp["event_count"] for cp in cps] == [2, 4, 6]
            manual = audit.create_checkpoint()
            assert manual is not None
            assert manual["event_count"] == 6
        finally:
            audit.close()

        assert verify_audit_log(db_path) == (True, None)
        assert audit_mod._main(["--db", str(db_path)]) == 0

    def test_concurrent_audit_writers_produce_single_linear_chain(
        self, tmp_path
    ) -> None:
        db_path = tmp_path / "audit.db"
        loggers = [
            AuditLogger(db_path=db_path, checkpoint_interval=25) for _ in range(4)
        ]

        def _write(idx: int) -> None:
            loggers[idx % 4].log_audit(
                AuditEvent(
                    event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                    tool_name="calculator",
                    outcome="succeeded",
                    params_summary={"idx": idx},
                )
            )

        try:
            with ThreadPoolExecutor(max_workers=12) as pool:
                list(pool.map(_write, range(80)))
            assert loggers[0].count() == 80
            assert loggers[0].verify_chain() == (True, None)
            assert len(loggers[0].list_checkpoints()) == 3
        finally:
            for lg in loggers:
                lg.close()


class TestRedactionN7:
    def test_planted_secrets_never_reach_db_bytes_bus_or_exceptions(
        self, tmp_path
    ) -> None:
        secrets = [
            "sk-proj-supersecretvalue1234567890",
            "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.signaturepart999",
            "Bearer MySecretBearerTokenValue123456",
            "TopSecretPassphrase99!",
            "dGhpcyBpcyBhIHNlY3JldCBiYXNlNjQgYmxvYiAxMjM0NTY=",
            "0123456789abcdef0123456789abcdef01234567",
            "C0okieSessionSecretValue!@#",
            (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEpAIBAAKCAQEAtoken\n"
                "-----END RSA PRIVATE KEY-----"
            ),
        ]
        nested_params = {
            "api_key": secrets[0],
            "nested": {
                "token": secrets[1],
                "aws": secrets[2],
                "password": secrets[5],
                "cookie": secrets[8],
                "private_key": secrets[9],
                "bearer": secrets[4],
                "credential": "cred-secret-val",
                "authorization": f"Authorization: {secrets[4]}",
                "secret": secrets[3],
                "blob": f"value={secrets[6]} hex={secrets[7]}",
            },
            "large": "BIGSECRET_" + ("A" * 400),
        }

        db_path = tmp_path / "audit.db"
        audit = AuditLogger(db_path=db_path)
        bus = EventBus(record_history=True)
        failing_tool = _WriteTool(requires_confirmation=True, fail=True)
        executor = ToolExecutor(
            [failing_tool],
            bus=bus,
            audit_logger=audit,
            interactive=True,
            confirm_callback=lambda _p: True,
        )
        try:
            res = executor.execute(
                ToolCall(
                    id="sec1",
                    name="file_write",
                    arguments=json.dumps(nested_params),
                )
            )
            assert res.success is False
            assert "sk-proj-plantsecret1234567890abcdef" not in res.content

            audit.close()
            raw_db_bytes = db_path.read_bytes().decode("utf-8", errors="ignore")
            for secret in [
                *secrets,
                "sk-proj-plantsecret1234567890abcdef",
                "BIGSECRET_",
            ]:
                assert secret not in raw_db_bytes

            # Inspect every event bus payload recorded
            bus_dump = json.dumps([ev.data for ev in bus.history], default=str)
            for secret in [
                *secrets,
                "sk-proj-plantsecret1234567890abcdef",
                "BIGSECRET_",
            ]:
                assert secret not in bus_dump
            assert "REDACTED:" in bus_dump
            assert "TRUNCATED len=410 sha256=" in raw_db_bytes
            assert redact(redact(nested_params)) == redact(nested_params)
        finally:
            try:
                audit.close()
            except Exception:
                pass


class TestFailClosedAndReload:
    def test_audit_write_failure_blocks_state_changing_tool_but_warns_on_readonly(
        self, tmp_path
    ) -> None:
        class _BrokenAudit:
            def log_audit(self, event: AuditEvent) -> AuditEvent:
                raise sqlite3.OperationalError(
                    "disk full sk-proj-secretfailure1234567890"
                )

        broken = _BrokenAudit()
        write_tool = _WriteTool(requires_confirmation=True)
        ro_tool = _ReadOnlyTool()

        # 1. Approval-gated / state-changing tool aborts (fail-closed)
        exec_write = ToolExecutor(
            [write_tool],
            audit_logger=broken,
            interactive=True,
            confirm_callback=lambda _p: True,
        )
        res_write = exec_write.execute(
            ToolCall(id="fc1", name="file_write", arguments='{"path": "a.txt"}')
        )
        assert res_write.success is False
        assert "fail-closed" in res_write.content
        assert write_tool.calls == []

        # 2. Store approve_action & consume_approved also fail-closed & roll back
        store = ApprovalStore(
            db_path=str(tmp_path / "approvals.db"),
            audit_logger=broken,
        )
        try:
            act = store.queue_action(
                action_type="file_write",
                description="Write",
                payload={"path": "b.txt"},
                permission_key="k",
                tier=TIER_HIGH,
            )
            with pytest.raises(AuditWriteError) as exc_info:
                store.approve_action(act.id)
            assert "sk-proj-secretfailure1234567890" not in str(exc_info.value)
            assert store.get_action(act.id).status == "pending"
        finally:
            store.close()

        # 3. Read-only tool warns and still runs
        exec_ro = ToolExecutor([ro_tool], audit_logger=broken)
        res_ro = exec_ro.execute(
            ToolCall(id="ro1", name="file_read", arguments='{"path": "r.txt"}')
        )
        assert res_ro.success is True
        assert ro_tool.calls == [{"path": "r.txt"}]

    @pytest.mark.skipif(not HAS_FASTAPI, reason="fastapi not installed")
    def test_http_routes_emit_audit_records_including_409_and_410(
        self, tmp_path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        store = ApprovalStore(
            db_path=str(tmp_path / "approvals.db"),
            audit_logger=audit,
        )
        orig_store = approval_routes_mod._store
        orig_audit = approval_routes_mod._audit_logger
        approval_routes_mod._store = store
        approval_routes_mod._audit_logger = audit
        try:
            app = FastAPI()
            app.state.audit_logger = audit
            app.include_router(approval_routes_mod.router)
            client = TestClient(app)

            a1 = store.queue_action(
                action_type="channel_send",
                description="Send 1",
                payload={"to": "u@x.com", "api_key": "sk-proj-route1234567890abcdef"},
                permission_key="k1",
                tier=TIER_HIGH,
                source_run="run-http",
            )
            assert (
                client.post(
                    f"/v1/approvals/{a1.id}/approve",
                    headers={"X-OpenJarvis-Actor": "reviewer-ui"},
                    json={"action_hash": "0" * 64},
                ).status_code
                == 409
            )
            assert (
                client.post(
                    f"/v1/approvals/{a1.id}/approve",
                    headers={"X-OpenJarvis-Actor": "reviewer-ui"},
                    json={"action_hash": a1.action_hash},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/v1/approvals/{a1.id}/approve",
                    headers={"X-OpenJarvis-Actor": "reviewer-ui"},
                ).status_code
                == 409
            )

            a2 = store.queue_action(
                action_type="file_write",
                description="Deny me",
                payload={"path": "deny.txt"},
                permission_key="k2",
                tier=TIER_MEDIUM,
            )
            assert client.post(f"/v1/approvals/{a2.id}/deny").status_code == 200

            a3 = store.queue_action(
                action_type="file_write",
                description="Expired item",
                payload={"path": "exp.txt"},
                permission_key="k3",
                tier=TIER_MEDIUM,
            )
            past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            store._conn.execute(
                "UPDATE pending_actions SET expires_at = ? WHERE id = ?",
                (past, a3.id),
            )
            store._conn.commit()
            assert client.post(f"/v1/approvals/{a3.id}/approve").status_code == 410

            events = audit.get_audit_events(limit=100)
            etypes = _types(events)
            assert AuditEventType.APPROVAL_HASH_MISMATCH in etypes
            assert AuditEventType.APPROVAL_GRANTED in etypes
            assert AuditEventType.APPROVAL_REPLAY_REJECTED in etypes
            assert AuditEventType.APPROVAL_DENIED in etypes
            assert AuditEventType.APPROVAL_EXPIRED in etypes
            assert any(ev.actor == "reviewer-ui" for ev in events)
            assert audit.verify_chain() == (True, None)
        finally:
            approval_routes_mod._store = orig_store
            approval_routes_mod._audit_logger = orig_audit
            store.close()
            audit.close()

    def test_query_filters_and_reload_stability(self, tmp_path) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        orig_default = audit_mod._default_audit_logger
        audit_mod._default_audit_logger = audit
        try:
            audit.log_audit(
                AuditEvent(
                    event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                    tool_name="file_read",
                    action_type="file_read",
                    source_run="run-alpha",
                    approval_id="appr-1",
                    outcome="succeeded",
                )
            )
            filtered = audit.get_audit_events(
                event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                tool_name="file_read",
                source_run="run-alpha",
                approval_id="appr-1",
                outcome="succeeded",
            )
            assert len(filtered) == 1
            assert filtered[0].schema_version == AUDIT_SCHEMA_VERSION

            bus_before = events_mod.get_event_bus()
            err_before = sec_types_mod.AuditWriteError

            reloaded_types = importlib.reload(sec_types_mod)
            reloaded_events = importlib.reload(events_mod)
            reloaded_audit = importlib.reload(audit_mod)
            reloaded_store = importlib.reload(approval_store_mod)
            reloaded_routes = importlib.reload(approval_routes_mod)

            assert reloaded_audit._default_audit_logger is audit
            assert reloaded_events.get_event_bus() is bus_before
            assert reloaded_types.AuditWriteError is err_before
            assert reloaded_audit.AuditWriteError is err_before
            assert reloaded_store.ApprovalStore is not None
            assert reloaded_routes.router is not None
        finally:
            audit_mod._default_audit_logger = orig_default
            audit.close()
