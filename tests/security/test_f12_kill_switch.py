"""F12 security tests: global kill switch across tools, agents, schedulers,
approvals, HTTP server routes, CLI, persistence, concurrency, and 2s SLA.
"""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

import openjarvis.core.events as events_mod
import openjarvis.security.kill_switch as kill_switch_mod
import openjarvis.server.approval_routes as approval_routes_mod
import openjarvis.server.kill_switch_routes as ks_routes_mod
from openjarvis.agents._stubs import AgentContext
from openjarvis.agents.executor import AgentExecutor
from openjarvis.agents.manager import AgentManager
from openjarvis.agents.native_react import NativeReActAgent
from openjarvis.agents.orchestrator import OrchestratorAgent
from openjarvis.agents.proactive_agent import ProactiveAgent
from openjarvis.agents.scheduler import AgentScheduler
from openjarvis.core.config import JarvisConfig
from openjarvis.core.events import EventBus, EventType
from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.scheduler.scheduler import TaskScheduler
from openjarvis.scheduler.store import SchedulerStore
from openjarvis.security.audit import AuditLogger
from openjarvis.security.kill_switch import (
    KILL_SWITCH_STATE_ACTIVE,
    KILL_SWITCH_STATE_RELEASED,
    KillSwitch,
    KillSwitchEngagedError,
    get_active_cancel_event,
    get_kill_switch,
    reset_kill_switch,
)
from openjarvis.security.types import AuditEventType, AuditWriteError
from openjarvis.tools._stubs import BaseTool, ToolExecutor, ToolSpec
from openjarvis.tools.approval_store import (
    STATUS_APPROVED,
    STATUS_EXPIRED,
    STATUS_PENDING,
    TIER_MEDIUM,
    ApprovalStore,
)

try:
    from fastapi.testclient import TestClient

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


@pytest.fixture(autouse=True)
def _isolate_global_kill_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Ensure every test uses a clean isolated state directory and singleton."""
    oj_home = tmp_path / "oj_home"
    oj_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("OPENJARVIS_HOME", str(oj_home))
    monkeypatch.setenv("OPENJARVIS_KILL_SWITCH_PATH", str(tmp_path / "global_ks.json"))
    reset_kill_switch()
    yield
    reset_kill_switch()


class _ReadOnlyTool(BaseTool):
    tool_id = "read_only_probe"

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="read_only_probe",
            description="Safe read-only probe tool.",
            required_capabilities=["file:read"],
        )

    def execute(self, **params: Any) -> ToolResult:
        self.calls.append(dict(params))
        return ToolResult(tool_name="read_only_probe", content="read-ok", success=True)


class _WriteTool(BaseTool):
    tool_id = "write_probe"

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="write_probe",
            description="Confirmation-gated write tool.",
            requires_confirmation=True,
            required_capabilities=["file:write"],
        )

    def execute(self, **params: Any) -> ToolResult:
        self.calls.append(dict(params))
        return ToolResult(tool_name="write_probe", content="write-ok", success=True)


class _CooperativeLongTool(BaseTool):
    tool_id = "long_probe"

    def __init__(self) -> None:
        self.started = threading.Event()
        self.exited_by_cancel = threading.Event()

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="long_probe",
            description="Long-running cooperative tool checking active cancel signal.",
            timeout_seconds=15.0,
        )

    def execute(self, **params: Any) -> ToolResult:
        self.started.set()
        cancel_ev = get_active_cancel_event()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if cancel_ev is not None and cancel_ev.is_set():
                self.exited_by_cancel.set()
                return ToolResult(
                    tool_name="long_probe",
                    content="cancelled cooperatively",
                    success=False,
                )
            time.sleep(0.02)
        return ToolResult(tool_name="long_probe", content="finished", success=True)


class _LoopingMockEngine:
    """Deterministic engine that always requests another tool turn."""

    def __init__(self, tool_name: str = "read_only_probe") -> None:
        self.tool_name = tool_name
        self.calls = 0

    def generate(self, messages: Any, **kwargs: Any) -> Dict[str, Any]:
        self.calls += 1
        time.sleep(0.01)
        return {
            "content": "",
            "tool_calls": [
                {
                    "id": f"tc-{self.calls}",
                    "name": self.tool_name,
                    "arguments": "{}",
                }
            ],
            "usage": {"prompt_tokens": 2, "completion_tokens": 2},
        }


class _ManagedLoopEngine:
    """Engine registered for managed AgentExecutor tests."""

    def __init__(self, first_call_event: threading.Event | None = None) -> None:
        self.calls = 0
        self.first_call_event = first_call_event

    def generate(self, messages: Any, **kwargs: Any) -> Dict[str, Any]:
        self.calls += 1
        if self.first_call_event is not None:
            self.first_call_event.set()
        time.sleep(0.05)
        if kwargs.get("tools"):
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": f"tc-{self.calls}",
                        "name": "read_only_probe",
                        "arguments": "{}",
                    }
                ],
                "usage": {"prompt_tokens": 3, "completion_tokens": 3},
            }
        return {
            "content": "ping done",
            "usage": {"prompt_tokens": 3, "completion_tokens": 3},
        }


class TestToolBlockingAndCoopCancel:
    def test_engage_blocks_readonly_and_state_changing_tools_with_audit(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        bus = EventBus(record_history=True)
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit, bus=bus)
        ro = _ReadOnlyTool()
        wr = _WriteTool()
        executor = ToolExecutor(
            [ro, wr],
            bus=bus,
            audit_logger=audit,
            kill_switch=ks,
            interactive=True,
            confirm_callback=lambda _p: True,
        )

        # Normal pre-engage call works
        ok_res = executor.execute(
            ToolCall(id="t1", name="read_only_probe", arguments='{"p": 1}')
        )
        assert ok_res.success is True
        assert len(ro.calls) == 1

        ks.engage(
            actor="operator:alice", reason="incident sk-proj-secret1234567890abcd"
        )

        ro_denied = executor.execute(
            ToolCall(id="t2", name="read_only_probe", arguments='{"p": 2}')
        )
        wr_denied = executor.execute(
            ToolCall(id="t3", name="write_probe", arguments='{"path": "x.txt"}')
        )

        assert ro_denied.success is False
        assert "kill switch engaged" in ro_denied.content.lower()
        assert wr_denied.success is False
        assert "kill switch engaged" in wr_denied.content.lower()
        assert len(ro.calls) == 1
        assert len(wr.calls) == 0

        events = audit.get_audit_events(limit=50)
        ks_activated = [
            e for e in events if e.event_type == AuditEventType.KILL_SWITCH_ACTIVATED
        ]
        assert len(ks_activated) == 1
        assert ks_activated[0].actor == "operator:alice"
        assert "sk-proj-secret1234567890abcd" not in ks_activated[0].reason

        denied_events = [
            e
            for e in events
            if e.event_type == AuditEventType.TOOL_CALL_DENIED
            and e.reason == "KILL_SWITCH"
        ]
        assert {e.tool_name for e in denied_events} == {
            "read_only_probe",
            "write_probe",
        }
        assert audit.verify_chain_details()["valid"] is True

        # EventBus kill-switch event redacted
        ks_bus_events = [
            e for e in bus.history if e.event_type == EventType.KILL_SWITCH_ACTIVATED
        ]
        assert len(ks_bus_events) == 1
        assert "sk-proj-secret1234567890abcd" not in json.dumps(ks_bus_events[0].data)
        audit.close()

    def test_in_flight_tool_gets_cooperative_cancel_signal(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
        long_tool = _CooperativeLongTool()
        executor = ToolExecutor([long_tool], audit_logger=audit, kill_switch=ks)

        box: Dict[str, Any] = {}

        def _run_tool() -> None:
            box["result"] = executor.execute(
                ToolCall(id="long1", name="long_probe", arguments="{}")
            )

        t = threading.Thread(target=_run_tool)
        t.start()
        assert long_tool.started.wait(timeout=2.0)

        t0 = time.monotonic()
        ks.engage(actor="alice", reason="cancel in-flight")
        t.join(timeout=2.0)
        elapsed = time.monotonic() - t0

        assert not t.is_alive()
        assert elapsed < 2.0
        assert long_tool.exited_by_cancel.wait(timeout=1.0)
        assert box["result"].success is False
        assert "kill switch engaged" in box["result"].content.lower()
        audit.close()


class TestPersistenceFailClosedAndReleaseRules:
    def test_persisted_engaged_state_survives_restart_and_corrupted_file_fails_closed(
        self, tmp_path: Path
    ) -> None:
        state_file = tmp_path / "ks.json"
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        ks1 = KillSwitch(state_path=state_file, audit_logger=audit)
        ks1.engage(actor="oncall", reason="maintenance")
        assert state_file.exists()

        # Re-instantiating simulates daemon/process restart
        ks2 = KillSwitch(state_path=state_file, audit_logger=audit)
        assert ks2.is_engaged() is True
        st = ks2.status()
        assert st["state"] == KILL_SWITCH_STATE_ACTIVE
        assert st["activated_by"] == "oncall"
        assert st["reason"] == "maintenance"

        # Corrupted state file MUST fail closed (ACTIVE)
        state_file.write_text("{broken json!!!", encoding="utf-8")
        ks3 = KillSwitch(state_path=state_file, audit_logger=audit)
        assert ks3.is_engaged() is True
        assert ks3.status()["state"] == KILL_SWITCH_STATE_ACTIVE

        # Invalid state string MUST fail closed (ACTIVE)
        state_file.write_text('{"state": "MYSTERY"}', encoding="utf-8")
        ks4 = KillSwitch(state_path=state_file, audit_logger=audit)
        assert ks4.is_engaged() is True

        # Explicit release recovers cleanly and persists RELEASED
        ks4.release(actor="admin", confirm=True)
        ks5 = KillSwitch(state_path=state_file, audit_logger=audit)
        assert ks5.is_engaged() is False
        assert ks5.status()["state"] == KILL_SWITCH_STATE_RELEASED
        audit.close()

    def test_release_requires_confirm_and_actor_and_ops_are_idempotent(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)

        # Idempotent release while already released
        noop_rel = ks.release(actor="admin", confirm=True)
        assert noop_rel["changed"] is False
        assert noop_rel["engaged"] is False

        first = ks.engage(actor="alice", reason="first")
        assert first["changed"] is True
        second = ks.engage(actor="bob", reason="second")
        assert second["changed"] is False
        assert second["activated_by"] == "alice"
        assert second["reason"] == "first"

        with pytest.raises(ValueError):
            ks.release(actor="admin", confirm=False)
        with pytest.raises(ValueError):
            ks.release(actor="admin")
        with pytest.raises(ValueError):
            ks.release(actor="  ", confirm=True)
        assert ks.is_engaged() is True

        rel = ks.release(actor="admin", confirm=True)
        assert rel["changed"] is True
        assert rel["engaged"] is False

        events = audit.get_audit_events(limit=20)
        assert (
            len(
                [
                    e
                    for e in events
                    if e.event_type == AuditEventType.KILL_SWITCH_ACTIVATED
                ]
            )
            == 1
        )
        assert (
            len(
                [
                    e
                    for e in events
                    if e.event_type == AuditEventType.KILL_SWITCH_RELEASED
                ]
            )
            == 1
        )
        audit.close()

    def test_engage_stays_engaged_when_audit_fails_but_release_fails_closed(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        class _FailingAudit:
            def __init__(self, fail_on_engage: bool = True) -> None:
                self.fail_on_engage = fail_on_engage

            def log_audit(self, event: Any) -> Any:
                raise AuditWriteError("disk full")

        # 1. Safety over logging on engage
        ks_eng = KillSwitch(
            state_path=tmp_path / "ks1.json",
            audit_logger=_FailingAudit(),
            auto_audit=False,
        )
        with caplog.at_level("WARNING"):
            res = ks_eng.engage(actor="alice", reason="disk emergency")
        assert res["engaged"] is True
        assert ks_eng.is_engaged() is True
        assert any("safety over logging" in r.message for r in caplog.records)

        # 2. Fail closed on release when audit fails
        good_audit = AuditLogger(db_path=tmp_path / "good.db")
        ks_rel = KillSwitch(
            state_path=tmp_path / "ks2.json",
            audit_logger=good_audit,
            auto_audit=False,
        )
        ks_rel.engage(actor="alice", reason="test")
        ks_rel.bind(audit_logger=_FailingAudit())
        with pytest.raises(AuditWriteError):
            ks_rel.release(actor="admin", confirm=True)
        assert ks_rel.is_engaged() is True
        good_audit.close()

    def test_cross_process_worker_observes_engage_within_two_seconds(
        self, tmp_path: Path
    ) -> None:
        state_file = tmp_path / "cross_ks.json"
        ks_parent = KillSwitch(
            state_path=state_file, auto_audit=False, poll_interval_seconds=0.1
        )
        worker_code = (
            "import sys, time\n"
            "from openjarvis.security.kill_switch import KillSwitch\n"
            f"ks = KillSwitch(state_path={str(state_file)!r}, auto_audit=False, "
            "poll_interval_seconds=0.1)\n"
            "print('READY', flush=True)\n"
            "t0 = time.monotonic()\n"
            "while time.monotonic() - t0 < 5.0:\n"
            "    if ks.is_engaged():\n"
            "        print('ENGAGED', flush=True)\n"
            "        sys.exit(0)\n"
            "    time.sleep(0.05)\n"
            "sys.exit(1)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", worker_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            ready = proc.stdout.readline().strip()
            assert ready == "READY"
            t0 = time.monotonic()
            ks_parent.engage(actor="parent", reason="cross-process")
            seen = proc.stdout.readline().strip()
            elapsed = time.monotonic() - t0
            rc = proc.wait(timeout=3.0)
            assert seen == "ENGAGED"
            assert rc == 0
            assert elapsed <= 2.0
        finally:
            if proc.poll() is None:
                proc.kill()


class TestAgentSchedulerAndApprovalEnforcement:
    def test_standalone_agent_loops_pause_at_step_boundary_and_checkpoint(
        self, tmp_path: Path
    ) -> None:
        ks = KillSwitch(state_path=tmp_path / "ks.json", auto_audit=False)
        ro = _ReadOnlyTool()
        engine = _LoopingMockEngine("read_only_probe")
        checkpoints: List[Dict[str, Any]] = []

        # Engage after 1 tool turn inside tool execution or callback
        class _TriggerTool(BaseTool):
            tool_id = "trigger_ks"

            @property
            def spec(self) -> ToolSpec:
                return ToolSpec(
                    name="trigger_ks", description="Engages switch on call."
                )

            def execute(self, **params: Any) -> ToolResult:
                ks.engage(actor="agent-hook", reason="pause test")
                return ToolResult(tool_name="trigger_ks", content="ok", success=True)

        # 1. OrchestratorAgent
        trig = _TriggerTool()
        orch = OrchestratorAgent(
            _LoopingMockEngine("trigger_ks"),
            "m",
            tools=[trig, ro],
            max_turns=10,
            kill_switch=ks,
        )
        ctx = AgentContext(metadata={"checkpoint_callback": checkpoints.append})
        res = orch.run("loop forever", context=ctx)
        assert res.metadata.get("status") == "PAUSED"
        assert res.metadata.get("paused") is True
        assert res.metadata.get("paused_by_kill_switch") is True
        assert res.turns == 1
        assert len(checkpoints) == 1
        assert res.metadata["checkpoint"]["turns"] == 1

        # 2. Pre-engaged NativeReActAgent stops before turn 1
        react = NativeReActAgent(engine, "m", tools=[ro], max_turns=5)
        react._kill_switch = ks
        res_react = react.run("hello")
        assert res_react.metadata.get("status") == "PAUSED"
        assert res_react.turns == 0

        # 3. Pre-engaged ProactiveAgent stops before collecting connectors
        proactive = ProactiveAgent(engine, "m", tools=[ro])
        proactive._kill_switch = ks
        res_pro = proactive.run()
        assert res_pro.metadata.get("status") == "PAUSED"

    def test_managed_agent_stays_paused_after_release(self, tmp_path: Path) -> None:
        from openjarvis.agents.simple import SimpleAgent
        from openjarvis.core.registry import AgentRegistry, ToolRegistry

        if not AgentRegistry.contains("orchestrator"):
            AgentRegistry.register("orchestrator")(OrchestratorAgent)
        if not AgentRegistry.contains("simple"):
            AgentRegistry.register("simple")(SimpleAgent)
        if not ToolRegistry.contains("read_only_probe"):
            ToolRegistry.register("read_only_probe")(_ReadOnlyTool)

        ks = KillSwitch(state_path=tmp_path / "ks.json", auto_audit=False)
        mgr = AgentManager(db_path=str(tmp_path / "agents.db"))
        bus = EventBus(record_history=True)
        first_call = threading.Event()
        engine = _ManagedLoopEngine(first_call_event=first_call)
        system = MagicMock()
        system.engine = engine
        system.model = "test-model"
        system.capability_policy = None
        system.rate_limiter = None
        system.memory_backend = None
        system.channel_backend = None
        system.mcp_tools = []
        system._mcp_clients = []
        system.knowledge_db_path = None
        system.config = JarvisConfig()

        # Registered orchestrator + read_only_probe
        agent_rec = mgr.create_agent(
            name="loop-worker",
            agent_type="orchestrator",
            config={
                "max_turns": 20,
                "instruction": "keep looping",
                "tools": ["read_only_probe"],
            },
        )
        executor = AgentExecutor(mgr, bus, system=system, kill_switch=ks)
        scheduler = AgentScheduler(
            mgr, executor, tick_interval=0.05, event_bus=bus, kill_switch=ks
        )
        other_rec = mgr.create_agent(
            name="due-worker",
            agent_type="simple",
            config={
                "schedule_type": "interval",
                "schedule_value": 0.01,
                "instruction": "ping",
            },
        )
        scheduler.register_agent(other_rec["id"])

        try:
            # Start an active tick in background
            tick_thread = threading.Thread(
                target=executor.execute_tick, args=(agent_rec["id"],)
            )
            tick_thread.start()
            assert first_call.wait(timeout=2.0)

            ks.engage(actor="alice", reason="pause managed agent")
            tick_thread.join(timeout=2.0)
            assert not tick_thread.is_alive()

            paused_row = mgr.get_agent(agent_rec["id"])
            assert paused_row is not None
            assert paused_row["status"] == "paused"
            cp = mgr.get_latest_checkpoint(agent_rec["id"])
            assert cp is not None
            assert cp["tool_state"].get("paused_by") == "kill_switch"

            # Scheduler ticks become a no-op while engaged
            engine_calls_while_engaged = engine.calls
            scheduler.tick()
            assert engine.calls == engine_calls_while_engaged

            # Release does NOT auto-resume the paused agent, while others tick
            ks.release(actor="alice", confirm=True)
            assert mgr.get_agent(agent_rec["id"])["status"] == "paused"

            # Unpaused due agent CAN resume ticking once released
            scheduler._agents[other_rec["id"]]["next_fire"] = 0.0
            scheduler.tick()
            assert engine.calls > engine_calls_while_engaged

            # Explicit user resume clears paused -> idle
            mgr.resume_agent(agent_rec["id"])
            assert mgr.get_agent(agent_rec["id"])["status"] == "idle"
        finally:
            scheduler.stop()
            mgr.close()

    def test_task_scheduler_noops_while_engaged_and_resumes_after_release(
        self, tmp_path: Path
    ) -> None:
        ks = KillSwitch(state_path=tmp_path / "ks.json", auto_audit=False)
        store = SchedulerStore(db_path=str(tmp_path / "sched.db"))
        mock_system = MagicMock()
        mock_system.ask.return_value = "done"
        sched = TaskScheduler(
            store, system=mock_system, poll_interval=1, kill_switch=ks
        )
        try:
            task = sched.create_task("run briefing", "interval", "60")
            d = store.get_task(task.id)
            assert d is not None
            past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
            d["next_run"] = past
            store.update_task(d)

            ks.engage(actor="alice", reason="pause tasks")
            ran = sched.tick()
            assert ran == 0
            mock_system.ask.assert_not_called()

            ks.release(actor="alice", confirm=True)
            ran_after = sched.tick()
            assert ran_after == 1
            mock_system.ask.assert_called_once()
        finally:
            sched.stop()
            store.close()

    def test_approval_approve_and_consume_rejected_while_pending_expiry_runs(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
        store = ApprovalStore(
            db_path=str(tmp_path / "approvals.db"),
            audit_logger=audit,
            kill_switch=ks,
        )
        try:
            pending = store.queue_action(
                action_type="file_write",
                description="Write pending",
                payload={"path": "a.txt"},
                permission_key="file_write:a",
                tier=TIER_MEDIUM,
            )
            approved_before = store.queue_action(
                action_type="file_write",
                description="Already approved",
                payload={"path": "b.txt"},
                permission_key="file_write:b",
                tier=TIER_MEDIUM,
            )
            store.approve_action(
                approved_before.id, expected_hash=approved_before.action_hash
            )
            will_expire = store.queue_action(
                action_type="file_write",
                description="Expiring item",
                payload={"path": "c.txt"},
                permission_key="file_write:c",
                tier=TIER_MEDIUM,
            )

            ks.engage(actor="alice", reason="freeze approvals")

            with pytest.raises(KillSwitchEngagedError):
                store.approve_action(pending.id, expected_hash=pending.action_hash)
            ok, msg = store.consume_approved(
                approved_before.id,
                action_type="file_write",
                payload={"path": "b.txt"},
                target="b.txt",
            )
            assert ok is False
            assert "kill switch engaged" in msg.lower()

            # Items were not deleted and statuses remained intact
            assert store.get_action(pending.id).status == STATUS_PENDING
            assert store.get_action(approved_before.id).status == STATUS_APPROVED
            assert store.get_action(approved_before.id).consumed_at is None

            # Simulate 15-minute TTL elapsing while kill switch was engaged
            past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
            store._conn.execute(
                "UPDATE pending_actions SET expires_at = ? WHERE id = ?",
                (past, will_expire.id),
            )
            store._conn.commit()
            assert store.expire_stale() == 1
            assert store.get_action(will_expire.id).status == STATUS_EXPIRED

            # After release, still-valid pending & approved actions succeed
            ks.release(actor="alice", confirm=True)
            now_approved = store.approve_action(
                pending.id, expected_hash=pending.action_hash
            )
            assert now_approved.status == STATUS_APPROVED
            ok2, _ = store.consume_approved(
                approved_before.id,
                action_type="file_write",
                payload={"path": "b.txt"},
                target="b.txt",
            )
            assert ok2 is True
        finally:
            store.close()
            audit.close()


@pytest.mark.skipif(not HAS_FASTAPI, reason="fastapi not installed")
class TestHTTPRoutesAndCLIFlows:
    def test_http_routes_auth_host_engage_release_status_and_423_approvals(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("OPENJARVIS_ALLOWED_HOSTS", raising=False)
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        bus = EventBus(record_history=True)
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit, bus=bus)
        store = ApprovalStore(
            db_path=str(tmp_path / "approvals.db"),
            audit_logger=audit,
            bus=bus,
            kill_switch=ks,
        )
        orig_store = approval_routes_mod._store
        orig_audit = approval_routes_mod._audit_logger
        orig_ks_route = ks_routes_mod._kill_switch
        approval_routes_mod._store = store
        approval_routes_mod._audit_logger = audit
        ks_routes_mod._kill_switch = ks

        engine = MagicMock()
        engine.engine_id = "mock"
        engine.health.return_value = True
        engine.list_models.return_value = ["test-model"]
        mgr = AgentManager(db_path=str(tmp_path / "agents.db"))
        managed_agent = mgr.create_agent(name="http-agent", agent_type="simple")
        cfg = JarvisConfig()
        cfg.server.host = "127.0.0.1"
        cfg.traces.enabled = False
        cfg.analytics.enabled = False
        cfg.security.enabled = False
        cfg.agent_manager.enabled = True

        api_key = "oj_sk_test_f12_secret_token"
        app = create_app_helper(
            engine,
            cfg,
            api_key=api_key,
            audit=audit,
            bus=bus,
            ks=ks,
            agent_manager=mgr,
        )
        client = TestClient(app, base_url="http://127.0.0.1")
        headers = {"Authorization": f"Bearer {api_key}"}

        try:
            # F2 Auth enforcement (401 without bearer token)
            assert client.get("/v1/killswitch/status").status_code == 401
            assert client.post("/v1/killswitch/engage").status_code == 401
            assert client.post("/v1/killswitch/release").status_code == 401

            # F6 Host validation (invalid Host header rejected)
            bad_host = client.get(
                "/v1/killswitch/status",
                headers={**headers, "Host": "evil.example.com"},
            )
            assert bad_host.status_code in (400, 403)

            # One-call engage works with empty body
            eng_resp = client.post("/v1/killswitch/engage", headers=headers)
            assert eng_resp.status_code == 200
            assert eng_resp.json()["state"] == KILL_SWITCH_STATE_ACTIVE
            assert eng_resp.json()["engaged"] is True

            st_resp = client.get("/v1/killswitch/status", headers=headers)
            assert st_resp.status_code == 200
            assert st_resp.json()["engaged"] is True

            # Approvals and managed-agent runs return 423 while engaged
            assert (
                client.post(
                    f"/v1/managed-agents/{managed_agent['id']}/run",
                    headers=headers,
                ).status_code
                == 423
            )
            queued = store.queue_action(
                action_type="channel_send",
                description="Send",
                payload={"to": "u@example.com"},
                permission_key="k",
                tier=TIER_MEDIUM,
            )
            appr_resp = client.post(
                f"/v1/approvals/{queued.id}/approve",
                headers=headers,
                json={"action_hash": queued.action_hash},
            )
            assert appr_resp.status_code == 423

            # Release requires explicit confirm=True and actor
            assert (
                client.post(
                    "/v1/killswitch/release",
                    headers=headers,
                    json={"actor": "alice", "confirm": False},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/v1/killswitch/release",
                    headers=headers,
                    json={"confirm": True},
                ).status_code
                == 400
            )

            # Audit failure on release fails closed with 503 and keeps switch engaged
            class _BrokenAudit:
                def log_audit(self, _ev: Any) -> Any:
                    raise AuditWriteError("audit disk offline")

            orig_app_audit = app.state.audit_logger
            app.state.audit_logger = _BrokenAudit()
            try:
                assert (
                    client.post(
                        "/v1/killswitch/release",
                        headers=headers,
                        json={"actor": "alice", "confirm": True},
                    ).status_code
                    == 503
                )
                assert ks.is_engaged() is True
            finally:
                app.state.audit_logger = orig_app_audit

            # Valid release returns 200 and unlocks approvals
            rel_resp = client.post(
                "/v1/killswitch/release",
                headers=headers,
                json={"actor": "alice", "confirm": True},
            )
            assert rel_resp.status_code == 200
            assert rel_resp.json()["state"] == KILL_SWITCH_STATE_RELEASED
            assert (
                client.post(
                    f"/v1/approvals/{queued.id}/approve",
                    headers=headers,
                    json={"action_hash": queued.action_hash},
                ).status_code
                == 200
            )
        finally:
            approval_routes_mod._store = orig_store
            approval_routes_mod._audit_logger = orig_audit
            ks_routes_mod._kill_switch = orig_ks_route
            mgr.close()
            store.close()
            audit.close()

    def test_cli_killswitch_commands_and_keyboard_shortcuts(
        self, tmp_path: Path
    ) -> None:
        from openjarvis.cli import cli

        runner = CliRunner()
        res_st1 = runner.invoke(cli, ["killswitch", "status", "--json"])
        assert res_st1.exit_code == 0
        assert json.loads(res_st1.output)["engaged"] is False

        # One-command engage + single-key shortcut & halt alias
        res_eng = runner.invoke(
            cli,
            [
                "killswitch",
                "engage",
                "--actor",
                "cli-op",
                "--reason",
                "drill",
                "--json",
            ],
        )
        assert res_eng.exit_code == 0
        assert json.loads(res_eng.output)["state"] == KILL_SWITCH_STATE_ACTIVE

        # Release without --confirm must fail
        res_bad_rel = runner.invoke(cli, ["killswitch", "release", "--actor", "cli-op"])
        assert res_bad_rel.exit_code != 0

        res_rel = runner.invoke(
            cli,
            ["killswitch", "release", "--actor", "cli-op", "--confirm", "--json"],
        )
        assert res_rel.exit_code == 0
        assert json.loads(res_rel.output)["engaged"] is False

        # Keyboard-friendly shortcut `jarvis ks e`
        res_ks = runner.invoke(cli, ["ks", "e", "--json"])
        assert res_ks.exit_code == 0
        assert json.loads(res_ks.output)["engaged"] is True
        runner.invoke(
            cli, ["ks", "release", "--actor", "cli-op", "--confirm", "--json"]
        )

        # Keyboard-friendly top-level `jarvis halt`
        res_halt = runner.invoke(cli, ["halt", "--json"])
        assert res_halt.exit_code == 0
        assert json.loads(res_halt.output)["engaged"] is True


def create_app_helper(
    engine: Any,
    cfg: JarvisConfig,
    *,
    api_key: str,
    audit: AuditLogger,
    bus: EventBus,
    ks: KillSwitch,
    agent_manager: Any = None,
):
    from openjarvis.server.app import create_app

    return create_app(
        engine,
        "test-model",
        bus=bus,
        config=cfg,
        agent_manager=agent_manager,
        audit_logger=audit,
        kill_switch=ks,
        api_key=api_key,
    )


class TestLatencyConcurrencyAndReload:
    def test_agent_scheduler_and_tool_loop_quiesce_within_two_seconds(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
        mgr = AgentManager(db_path=str(tmp_path / "agents.db"))
        ro = _ReadOnlyTool()
        tool_exec = ToolExecutor([ro], audit_logger=audit, kill_switch=ks)

        # 1. Active looping agent
        loop_agent = OrchestratorAgent(
            _LoopingMockEngine("read_only_probe"),
            "m",
            tools=[ro],
            max_turns=200,
            kill_switch=ks,
        )
        agent_done = threading.Event()
        agent_box: Dict[str, Any] = {}

        def _run_agent_loop() -> None:
            try:
                agent_box["result"] = loop_agent.run(
                    "loop",
                    context=AgentContext(
                        metadata={"agent_manager": mgr, "agent_id": "agent-sla"}
                    ),
                )
            finally:
                agent_done.set()

        mgr.create_agent(name="sla-agent", agent_type="orchestrator")

        # 2. Active scheduler tick loop
        sched_exec = MagicMock()
        sched_ticks_before = 0
        sched_ticks_after = 0
        tick_lock = threading.Lock()
        engaged_flag = threading.Event()

        def _fake_tick(agent_id: str) -> None:
            nonlocal sched_ticks_before, sched_ticks_after
            with tick_lock:
                if engaged_flag.is_set():
                    sched_ticks_after += 1
                else:
                    sched_ticks_before += 1

        sched_exec.execute_tick.side_effect = _fake_tick
        due_agent = mgr.create_agent(
            name="due-sla",
            agent_type="simple",
            config={"schedule_type": "interval", "schedule_value": 0.02},
        )
        scheduler = AgentScheduler(mgr, sched_exec, tick_interval=0.05, kill_switch=ks)
        scheduler.register_agent(due_agent["id"])

        # 3. Active tool dispatch loop
        tool_stop = threading.Event()
        tool_done = threading.Event()
        tool_denied_seen = threading.Event()

        def _tool_loop() -> None:
            try:
                while not tool_stop.is_set():
                    r = tool_exec.execute(
                        ToolCall(id="loop", name="read_only_probe", arguments="{}")
                    )
                    if not r.success and "kill switch engaged" in r.content.lower():
                        tool_denied_seen.set()
                        return
                    time.sleep(0.01)
            finally:
                tool_done.set()

        t_agent = threading.Thread(target=_run_agent_loop, daemon=True)
        t_tool = threading.Thread(target=_tool_loop, daemon=True)
        try:
            scheduler.start()
            t_agent.start()
            t_tool.start()

            # Let all three warm up briefly
            time.sleep(0.1)

            # Trigger global kill switch and measure time to full quiescence
            t0 = time.monotonic()
            ks.engage(actor="sla-test", reason="2s SLA verification")
            engaged_flag.set()

            assert agent_done.wait(timeout=2.0)
            assert tool_done.wait(timeout=2.0)
            # Confirm scheduler no-ops through multiple tick intervals
            time.sleep(0.15)
            elapsed = time.monotonic() - t0

            assert elapsed <= 2.0
            assert agent_box["result"].metadata.get("status") == "PAUSED"
            assert tool_denied_seen.is_set()
            assert sched_ticks_after == 0
        finally:
            tool_stop.set()
            scheduler.stop()
            t_agent.join(timeout=1.0)
            t_tool.join(timeout=1.0)
            mgr.close()
            audit.close()

    def test_concurrent_engage_and_release_preserve_consistent_state(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        state_file = tmp_path / "race_ks.json"
        ks = KillSwitch(state_path=state_file, audit_logger=audit)
        errors: List[Exception] = []

        def _engager(idx: int) -> None:
            try:
                for step in range(8):
                    ks.engage(actor=f"eng-{idx}", reason=f"step-{step}")
                    time.sleep(0.002)
            except Exception as exc:
                errors.append(exc)

        def _releaser(idx: int) -> None:
            try:
                for _ in range(8):
                    ks.release(actor=f"rel-{idx}", confirm=True)
                    time.sleep(0.002)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_engager, args=(i,)) for i in range(4)] + [
            threading.Thread(target=_releaser, args=(i,)) for i in range(4)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            assert not t.is_alive()

        assert errors == []
        mem_status = ks.status()
        fresh = KillSwitch(state_path=state_file, audit_logger=audit)
        assert fresh.is_engaged() == mem_status["engaged"]
        assert fresh.status()["state"] == mem_status["state"]
        assert mem_status["state"] in (
            KILL_SWITCH_STATE_ACTIVE,
            KILL_SWITCH_STATE_RELEASED,
        )
        details = audit.verify_chain_details()
        assert details["valid"] is True
        audit.close()

    def test_importlib_reload_preserves_kill_switch_singleton_and_errors(
        self, tmp_path: Path
    ) -> None:
        before_ks = get_kill_switch()
        before_err = KillSwitchEngagedError
        before_event_enum = events_mod.EventType

        before_ks.engage(actor="reload-tester", reason="persist across reload")

        reloaded_events = importlib.reload(events_mod)
        reloaded_ks_mod = importlib.reload(kill_switch_mod)

        assert reloaded_events.EventType is before_event_enum
        assert reloaded_ks_mod.KillSwitchEngagedError is before_err
        after_ks = reloaded_ks_mod.get_kill_switch()
        assert after_ks is before_ks
        assert after_ks.is_engaged() is True

        after_ks.release(actor="reload-tester", confirm=True)
        assert after_ks.is_engaged() is False


class TestBypassPathClosure:
    def test_direct_tool_execute_calls_blocked_when_global_kill_switch_engaged(
        self, tmp_path: Path
    ) -> None:
        from openjarvis.a2a.tool import A2AAgentTool
        from openjarvis.tools.agent_tools import (
            AgentKillTool,
            AgentSendTool,
            AgentSpawnTool,
        )
        from openjarvis.tools.browser import BrowserNavigateTool
        from openjarvis.tools.code_interpreter import CodeInterpreterTool
        from openjarvis.tools.code_interpreter_docker import DockerCodeInterpreterTool
        from openjarvis.tools.docker_shell_exec import DockerShellExecTool
        from openjarvis.tools.file_read import FileReadTool
        from openjarvis.tools.file_write import FileWriteTool
        from openjarvis.tools.git_tool import (
            GitCommitTool,
            GitDiffTool,
            GitLogTool,
            GitStatusTool,
        )
        from openjarvis.tools.http_request import HttpRequestTool
        from openjarvis.tools.mcp_adapter import MCPToolAdapter
        from openjarvis.tools.repl import ReplTool
        from openjarvis.tools.shell_exec import ShellExecTool
        from openjarvis.tools.templates.loader import ToolTemplate
        from openjarvis.tools.web_search import WebSearchTool

        target_file = tmp_path / "sample.txt"
        target_file.write_text("hello", encoding="utf-8")

        mock_mcp = MagicMock()
        mock_a2a = MagicMock()
        mock_a2a.discover.side_effect = RuntimeError("offline")

        direct_tools: List[tuple[Any, Dict[str, Any]]] = [
            (ShellExecTool(), {"command": "echo should_not_run"}),
            (CodeInterpreterTool(), {"code": "print(1)"}),
            (DockerCodeInterpreterTool(), {"code": "print(1)"}),
            (DockerShellExecTool(), {"command": "echo hi"}),
            (
                ToolTemplate(
                    {
                        "name": "tmpl_sh",
                        "action": {"type": "shell", "command": "echo hi"},
                    }
                ),
                {},
            ),
            (ReplTool(), {"code": "1 + 1"}),
            (GitStatusTool(), {"repo_path": str(tmp_path)}),
            (GitDiffTool(), {"repo_path": str(tmp_path)}),
            (GitCommitTool(), {"message": "nope", "repo_path": str(tmp_path)}),
            (GitLogTool(), {"repo_path": str(tmp_path)}),
            (FileReadTool(allowed_dirs=[str(tmp_path)]), {"path": str(target_file)}),
            (
                FileWriteTool(allowed_dirs=[str(tmp_path)]),
                {"path": str(tmp_path / "w.txt"), "content": "x"},
            ),
            (HttpRequestTool(), {"url": "https://example.com"}),
            (WebSearchTool(), {"query": "openjarvis"}),
            (BrowserNavigateTool(), {"url": "https://example.com"}),
            (AgentSpawnTool(), {"agent_type": "simple"}),
            (AgentSendTool(), {"agent_id": "a1", "message": "hi"}),
            (AgentKillTool(), {"agent_id": "a1"}),
            (
                MCPToolAdapter(mock_mcp, ToolSpec(name="remote_tool", description="r")),
                {},
            ),
            (A2AAgentTool(mock_a2a, name="remote_a2a"), {"input": "hi"}),
        ]

        ks = get_kill_switch()
        ks.engage(actor="bypass-test", reason="block direct .execute()")

        for tool, params in direct_tools:
            res = tool.execute(**params)
            assert res.success is False, f"{tool.spec.name} unexpectedly succeeded"
            assert res.metadata.get("kill_switch_engaged") is True, tool.spec.name
            assert "kill switch" in res.content.lower(), tool.spec.name

        mock_mcp.call_tool.assert_not_called()
        mock_a2a.send_task.assert_not_called()
        assert not (tmp_path / "w.txt").exists()

    def test_verify_approved_and_execute_pending_actions_blocked_when_engaged(
        self, tmp_path: Path
    ) -> None:
        from openjarvis.tools.proactive_tools import (
            ExecutePendingActionsTool,
            RecordDecisionTool,
        )

        audit = AuditLogger(db_path=tmp_path / "audit.db")
        ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
        store = ApprovalStore(
            db_path=str(tmp_path / "approvals.db"), audit_logger=audit, kill_switch=ks
        )
        ran_ids: List[str] = []
        try:
            a1 = store.queue_action(
                action_type="email_archive",
                description="Archive 1",
                payload={"message_id": "m1"},
                permission_key="email:a1",
                tier=TIER_MEDIUM,
            )
            store.approve_action(a1.id, expected_hash=a1.action_hash)
            a2 = store.queue_action(
                action_type="email_archive",
                description="Archive 2",
                payload={"message_id": "m2"},
                permission_key="email:a2",
                tier=TIER_MEDIUM,
            )

            exec_tool = ExecutePendingActionsTool(
                store=store,
                executor_fn=lambda act: (ran_ids.append(act.id) or True, "ok"),
            )
            rec_tool = RecordDecisionTool(store=store)

            ks.engage(actor="op", reason="freeze proactive")

            ok, detail = store.verify_approved(
                a1.id, action_type=a1.action_type, payload=a1.payload, target=a1.target
            )
            assert ok is False
            assert "kill switch" in detail.lower()

            exec_res = exec_tool.execute(action_ids=[a1.id])
            assert exec_res.success is False
            assert ran_ids == []

            dec_res = rec_tool.execute(
                action_id=a2.id, approved=True, expected_hash=a2.action_hash
            )
            assert dec_res.success is False
            assert "kill switch" in dec_res.content.lower()

            denied_events = audit.get_audit_events(
                event_type=AuditEventType.TOOL_CALL_DENIED
            )
            assert any(e.reason == "KILL_SWITCH" for e in denied_events)
        finally:
            store.close()
            audit.close()

    def test_hybrid_claude_opencode_digest_and_system_respect_kill_switch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from openjarvis.agents.claude_code import ClaudeCodeAgent
        from openjarvis.agents.hybrid._base import (
            LocalCloudAgent,
            tavily_search_context,
        )
        from openjarvis.agents.hybrid.mini_swe_agent import _run_bash
        from openjarvis.agents.hybrid.skillorchestra.pool import ModelSpec
        from openjarvis.agents.hybrid.skillorchestra.tools import run_code
        from openjarvis.agents.morning_digest import MorningDigestAgent
        from openjarvis.agents.opencode import OpenCodeAgent
        from openjarvis.system.orchestrator import QueryOrchestrator

        ks = get_kill_switch()
        ks.engage(actor="op", reason="halt hybrid/secondary paths")

        # tavily_search_context
        t_res = tavily_search_context("openjarvis")
        assert t_res["success"] is False
        assert "kill switch" in t_res["text"].lower()

        # LocalCloudAgent entry pause (even with empty capabilities)
        class _ProbeHybrid(LocalCloudAgent):
            def _run_paradigm(self, input: str, context=None, **kwargs):
                raise AssertionError("Should not run paradigm while engaged")

        hyb = _ProbeHybrid(MagicMock(), "m")
        hyb_res = hyb.run("test")
        assert hyb_res.metadata.get("status") == "PAUSED"
        assert hyb_res.metadata.get("paused_by_kill_switch") is True

        # mini_swe_agent._run_bash entry guard
        b_res = _run_bash("echo should_not_spawn", tmp_path)
        assert b_res["kill_switch_engaged"] is True
        assert "kill switch" in b_res["stderr"].lower()

        # skillorchestra run_code respects engagement
        er_res = run_code(
            hyb,
            ModelSpec(alias="a", model="m", endpoint="anthropic", kind="cloud"),
            context_str="ctx",
            problem="1+1",
        )
        assert "kill switch" in er_res["exec_result"].lower()

        # ClaudeCodeAgent, OpenCodeAgent, MorningDigestAgent pause before subprocess/LLM
        cc_agent = ClaudeCodeAgent(MagicMock(), "m")
        cc_res = cc_agent.run("say hi")
        assert cc_res.metadata.get("status") == "PAUSED"

        oc_agent = OpenCodeAgent(MagicMock(), "provider/m")
        oc_res = oc_agent.run("say hi")
        assert oc_res.metadata.get("status") == "PAUSED"

        dig_engine = MagicMock()
        dig_agent = MorningDigestAgent(dig_engine, "m")
        dig_res = dig_agent.run("briefing")
        assert dig_res.metadata.get("status") == "PAUSED"
        dig_engine.generate.assert_not_called()

        # System QueryOrchestrator.ask() (covers wire_channel when agent='none')
        sys_dep = MagicMock()
        sys_dep.config = JarvisConfig()
        sys_dep.agent_name = "none"
        sys_dep.model = "m"
        sys_dep.engine_key = "mock"
        orch = QueryOrchestrator(sys_dep)
        ask_res = orch.ask("hello", context=False)
        assert ask_res.get("paused_by_kill_switch") is True
        sys_dep.engine.generate.assert_not_called()

        # Release and test mid-command cancellation on _run_bash
        ks.release(actor="op", confirm=True)

        real_popen = subprocess.Popen

        def _python_sleeper_popen(cmd, **kw):
            return real_popen(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                cwd=kw.get("cwd"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=bool(kw.get("start_new_session", False)),
            )

        bash_out: Dict[str, Any] = {}
        sleep_seconds = 10.0
        # Local kill latency is ~0.06-0.27s; allow 6.0s (well below the 10s sleep
        # and 15s timeout) so slow CI runners still prove rapid cancellation.
        max_kill_seconds = 6.0
        with monkeypatch.context() as mp:
            mp.setattr(subprocess, "Popen", _python_sleeper_popen)

            def _invoke_bash() -> None:
                try:
                    bash_out["res"] = _run_bash("sleep 10", tmp_path, timeout=15)
                except BaseException as exc:
                    bash_out["exc"] = exc

            t_bash = threading.Thread(target=_invoke_bash, daemon=True)
            t_bash.start()
            time.sleep(0.2)
            t0 = time.monotonic()
            ks.engage(actor="op", reason="kill mid-bash")
            t_bash.join(timeout=max_kill_seconds + 2.0)
            elapsed = time.monotonic() - t0
            assert "exc" not in bash_out, bash_out.get("exc")
            assert not t_bash.is_alive()
            assert elapsed <= max_kill_seconds
            assert elapsed < sleep_seconds
            assert bash_out["res"].get("kill_switch_engaged") is True

        # Test ChannelBridge resume/chat while kill switch remains engaged
        from openjarvis.server.channel_bridge import ChannelBridge

        mgr = AgentManager(db_path=str(tmp_path / "cb_agents.db"))
        try:
            a_rec = mgr.create_agent(name="cb-agent", agent_type="simple")
            mgr.pause_agent(a_rec["id"])
            cb = ChannelBridge(
                channels={},
                session_store=MagicMock(),
                bus=EventBus(),
                agent_manager=mgr,
                system=MagicMock(),
            )
            msg_resume = cb._handle_agent_command(a_rec["id"], "resume")
            assert "kill switch" in msg_resume.lower()
            assert mgr.get_agent(a_rec["id"])["status"] == "paused"
            msg_chat = cb._handle_chat("user1", "hello", "fake", 1600)
            assert "kill switch" in msg_chat.lower()
        finally:
            mgr.close()

    def test_cross_process_repl_exec_cancelled_and_http_resume_returns_423(
        self, tmp_path: Path
    ) -> None:
        from openjarvis.tools._repl_worker import ReplWorkerManager

        # 1. Cross-process REPL kill mid-execution within 2s
        global_ks = get_kill_switch()
        mgr_repl = ReplWorkerManager(timeout=15.0)
        try:
            sess = mgr_repl.resolve_session("sleep-sess")
            outcome_box: Dict[str, Any] = {}

            def _run_repl() -> None:
                outcome_box["out"] = mgr_repl.exec_code(sess, "while True:\n    pass")

            t_repl = threading.Thread(target=_run_repl, daemon=True)
            t_repl.start()
            time.sleep(0.2)
            t0 = time.monotonic()
            # Simulate an external process writing ACTIVE state file
            payload = {
                "state": KILL_SWITCH_STATE_ACTIVE,
                "activated_at": datetime.now(timezone.utc).isoformat(),
                "activated_by": "external-cli",
                "reason": "cross-proc-repl",
                "released_at": None,
                "released_by": "",
            }
            Path(global_ks.state_path).write_text(json.dumps(payload), encoding="utf-8")
            t_repl.join(timeout=2.5)
            elapsed = time.monotonic() - t0
            assert not t_repl.is_alive()
            assert elapsed <= 2.0
            assert outcome_box["out"].success is False
            assert "kill switch" in outcome_box["out"].output.lower()
        finally:
            mgr_repl.close()

        # 2. HTTP /v1/managed-agents/{id}/resume returns 423 while engaged
        if HAS_FASTAPI:
            audit = AuditLogger(db_path=tmp_path / "http_audit.db")
            bus = EventBus(record_history=True)
            mgr = AgentManager(db_path=str(tmp_path / "http_agents.db"))
            try:
                rec = mgr.create_agent(name="resumable", agent_type="simple")
                mgr.pause_agent(rec["id"])
                cfg = JarvisConfig()
                cfg.server.host = "127.0.0.1"
                cfg.traces.enabled = False
                cfg.analytics.enabled = False
                cfg.security.enabled = False
                cfg.agent_manager.enabled = True
                app = create_app_helper(
                    MagicMock(),
                    cfg,
                    api_key="oj_sk_resume_test",
                    audit=audit,
                    bus=bus,
                    ks=global_ks,
                    agent_manager=mgr,
                )
                client = TestClient(app, base_url="http://127.0.0.1")
                headers = {"Authorization": "Bearer oj_sk_resume_test"}
                r_423 = client.post(
                    f"/v1/managed-agents/{rec['id']}/resume", headers=headers
                )
                assert r_423.status_code == 423
                assert mgr.get_agent(rec["id"])["status"] == "paused"
            finally:
                mgr.close()
                audit.close()

    def test_transient_state_path_error_fails_closed_without_poisoning_recovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import patch

        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path))
        ks = KillSwitch(auto_audit=False, poll_interval_seconds=1.0)
        assert ks.is_engaged() is False

        with patch(
            "openjarvis.security.kill_switch.get_config_dir",
            side_effect=RuntimeError("no home dir"),
        ):
            with patch.dict("os.environ", {}, clear=True):
                assert ks.is_engaged() is True
                assert ks.is_engaged() is True

        # Restoring the environment must recover cleanly on the very next check
        # instead of staying poisoned for poll_interval_seconds.
        assert ks.is_engaged() is False
