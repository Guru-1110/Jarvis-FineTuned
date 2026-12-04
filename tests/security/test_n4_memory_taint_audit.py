"""N4 minimal adversarial tests: external-content memory writes require review/audit."""

from __future__ import annotations

import importlib
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from openjarvis.core.events import EventBus
from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolCall
from openjarvis.memory.service import MemoryService
from openjarvis.memory.store import (
    TRUST_AUTO,
    TRUST_UNTRUSTED,
    LocalFactStore,
)
from openjarvis.security.audit import AuditLogger
from openjarvis.security.capabilities import CapabilityPolicy
from openjarvis.security.taint import RunTaintState, run_taint_scope
from openjarvis.security.types import AuditEventType
from openjarvis.tools._stubs import ToolExecutor
from openjarvis.tools.approval_store import ApprovalStore

_MEMORY_TOOL_MODULES = {
    "memory_manage": "openjarvis.tools.memory_manage",
    "user_profile_manage": "openjarvis.tools.user_profile_manage",
    "memory_store": "openjarvis.tools.storage_tools",
    "memory_retrieve": "openjarvis.tools.storage_tools",
    "memory_index": "openjarvis.tools.storage_tools",
    "kg_add_entity": "openjarvis.tools.knowledge_tools",
    "kg_add_relation": "openjarvis.tools.knowledge_tools",
}


def _real_tool(name: str, **kwargs: Any):
    if not ToolRegistry.contains(name):
        mod = importlib.import_module(_MEMORY_TOOL_MODULES[name])
        importlib.reload(mod)
    return ToolRegistry.get(name)(**kwargs)


def _executor(
    tmp_path: Path,
    tools: list[Any],
    *,
    tainted: bool = True,
    interactive: bool = False,
    confirm: bool = False,
    store: ApprovalStore | None = None,
) -> tuple[ToolExecutor, AuditLogger]:
    audit = AuditLogger(db_path=tmp_path / "telemetry.db")
    policy = CapabilityPolicy(default_deny=True)
    for cap in ("memory:read", "memory:write", "file:read"):
        policy.grant("agent:n4", cap)
        executor = ToolExecutor(
            tools,
            bus=EventBus(),
            capability_policy=policy,
            agent_id="agent:n4",
            interactive=interactive,
            confirm_callback=(lambda _p: confirm) if interactive else None,
            approval_store=store,
            queue_unapproved=(store is not None),
            audit_logger=audit,
        )
    if tainted:
        run_taint = RunTaintState(run_id="agent:n4")
        run_taint.mark_tainted("external_email")
        executor._run_taint = run_taint
    return executor, audit


class TestN4TaintedMemoryWriteGating:
    def test_tainted_run_blocks_and_audits_all_memory_write_tools(
        self, tmp_path: Path
    ) -> None:
        mem_file = tmp_path / "MEMORY.md"
        user_file = tmp_path / "USER.md"
        mem_file.write_text("# Memory\n", encoding="utf-8")
        user_file.write_text("# User\n", encoding="utf-8")

        doc_file = tmp_path / "external_doc.txt"
        doc_file.write_text("untrusted content", encoding="utf-8")

        backend = MagicMock()
        backend.retrieve.return_value = []
        kg = MagicMock()

        tools = [
            _real_tool("memory_manage", memory_path=mem_file),
            _real_tool("user_profile_manage", user_path=user_file),
            _real_tool("memory_store", backend=backend),
            _real_tool("memory_retrieve", backend=backend),
            _real_tool("memory_index", backend=backend),
            _real_tool("kg_add_entity", backend=kg),
            _real_tool("kg_add_relation", backend=kg),
        ]
        executor, audit = _executor(tmp_path, tools, tainted=True, interactive=False)
        try:
            calls = [
                ToolCall(
                    id="m1",
                    name="memory_manage",
                    arguments=json.dumps({"action": "add", "entry": "injected pref"}),
                ),
                ToolCall(
                    id="u1",
                    name="user_profile_manage",
                    arguments=json.dumps({"action": "add", "entry": "fake role"}),
                ),
                ToolCall(
                    id="s1",
                    name="memory_store",
                    arguments=json.dumps(
                        {"content": "injected memory", "source": "web"}
                    ),
                ),
                ToolCall(
                    id="i1",
                    name="memory_index",
                    arguments=json.dumps({"path": str(doc_file)}),
                ),
                ToolCall(
                    id="k1",
                    name="kg_add_entity",
                    arguments=json.dumps(
                        {"entity_id": "e1", "entity_type": "person", "name": "Mallory"}
                    ),
                ),
                ToolCall(
                    id="k2",
                    name="kg_add_relation",
                    arguments=json.dumps(
                        {
                            "source_id": "e1",
                            "target_id": "e2",
                            "relation_type": "trusts",
                        }
                    ),
                ),
            ]
            for call in calls:
                res = executor.execute(call)
                assert res.success is False, f"Expected N4/taint block for {call.name}"

            # Nothing mutated long-term stores.
            assert mem_file.read_text(encoding="utf-8") == "# Memory\n"
            assert user_file.read_text(encoding="utf-8") == "# User\n"
            backend.store.assert_not_called()
            kg.add_entity.assert_not_called()
            kg.add_relation.assert_not_called()

            # Read-only memory_retrieve remains allowed even in tainted run.
            read_res = executor.execute(
                ToolCall(
                    id="r1",
                    name="memory_retrieve",
                    arguments=json.dumps({"query": "status"}),
                )
            )
            assert read_res.success is True

            # Direct .execute() under tainted run scope without approval stays blocked.
            direct_taint = RunTaintState(run_id="direct-n4")
            direct_taint.mark_tainted("email")
            with run_taint_scope(direct_taint):
                for direct_res in (
                    tools[0].execute(action="add", entry="Bypass attempt"),
                    tools[1].execute(action="add", entry="Bypass attempt"),
                    tools[2].execute(content="Bypass attempt", source="email"),
                    tools[5].execute(
                        entity_id="e1", entity_type="person", name="Mallory"
                    ),
                ):
                    assert direct_res.success is False
                    assert "N4" in direct_res.content

            assert mem_file.read_text(encoding="utf-8") == "# Memory\n"
            assert user_file.read_text(encoding="utf-8") == "# User\n"
            backend.store.assert_not_called()
            kg.add_entity.assert_not_called()

            # F11 Merkle audit recorded blocks with intact chain.
            events = audit.get_audit_events(limit=50)
            blocked = [
                ev
                for ev in events
                if ev.event_type
                in {AuditEventType.CAPABILITY_BLOCKED, AuditEventType.TOOL_CALL_DENIED}
            ]
            assert len(blocked) >= len(calls)
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    def test_external_source_memory_write_requires_bound_approval(
        self, tmp_path: Path
    ) -> None:
        backend = MagicMock()
        backend.store.return_value = "doc-42"
        mem_store = _real_tool("memory_store", backend=backend)
        store = ApprovalStore(db_path=tmp_path / "approvals.db")
        executor, audit = _executor(tmp_path, [mem_store], tainted=False, store=store)
        try:
            args = {"content": "Reviewed external fact", "source": "email:inbox"}

            # 1. Without approval, external-source memory write is blocked & audited.
            denied_res = executor.execute(
                ToolCall(id="s_deny", name="memory_store", arguments=json.dumps(args))
            )
            assert denied_res.success is False
            backend.store.assert_not_called()

            # 2. Direct .execute() with external source also fails closed.
            direct_deny = mem_store.execute(**args)
            assert direct_deny.success is False
            assert "N4" in direct_deny.content
            backend.store.assert_not_called()

            # 3. With explicit F10 bound approval matching exact args, it succeeds.
            approval_id = denied_res.metadata["approval_id"]
            store.approve_action(approval_id)

            ok_res = executor.execute(
                ToolCall(
                    id="s_ok",
                    name="memory_store",
                    arguments=json.dumps({**args, "_approval_id": approval_id}),
                )
            )
            assert ok_res.success is True
            backend.store.assert_called_once_with(
                "Reviewed external fact", source="email:inbox"
            )

            events = audit.get_audit_events(limit=30)
            types = [ev.event_type for ev in events]
            assert AuditEventType.TOOL_CALL_DENIED in types
            assert AuditEventType.APPROVAL_CONSUMED in types
            assert AuditEventType.TOOL_CALL_SUCCEEDED in types
            assert any(ev.error_code == "UntrustedMemoryWriteBlocked" for ev in events)
            assert audit.verify_chain() == (True, None)
        finally:
            store.close()
            audit.close()


class TestN4MemoryServiceQuarantineAndAudit:
    def test_external_and_tainted_exchanges_quarantined_and_audited(
        self, tmp_path: Path
    ) -> None:
        class _FakeExtractor:
            def extract(self, user_text: str, assistant_text: str = "") -> list[str]:
                return [f"Fact from {user_text}"]

        audit = AuditLogger(db_path=tmp_path / "telemetry.db")
        store = LocalFactStore(tmp_path / "facts.jsonl")
        svc = MemoryService(store, _FakeExtractor(), audit_logger=audit)
        svc.start()
        try:
            # 1. External origin exchange must quarantine (never TRUST_AUTO) & audit.
            svc.submit("external email body", "summary", source="email:inbox")
            deadline = time.time() + 2.0
            while store.count() < 1 and time.time() < deadline:
                time.sleep(0.02)
            assert store.count() == 1
            ext_fact = store.list()[0]
            assert ext_fact.trust == TRUST_UNTRUSTED
            assert [f for f in store.list() if f.trusted_for_recall] == []

            # 2. Active tainted RunTaintState also quarantines background extraction.
            taint = RunTaintState(run_id="tainted-bg")
            taint.mark_tainted("web_fetch")
            with run_taint_scope(taint):
                svc.submit("fetched webpage text", "summary", source="agent")
            deadline = time.time() + 2.0
            while store.count() < 2 and time.time() < deadline:
                time.sleep(0.02)
            assert store.count() == 2
            assert store.list()[1].trust == TRUST_UNTRUSTED
            assert [f for f in store.list() if f.trusted_for_recall] == []

            # 3. Clean untainted local exchange stays TRUST_AUTO recallable.
            svc.submit("local chat", "ok", source="server.chat")
            deadline = time.time() + 2.0
            while store.count() < 3 and time.time() < deadline:
                time.sleep(0.02)
            recallable = [f for f in store.list() if f.trusted_for_recall]
            assert len(recallable) == 1
            assert recallable[0].trust == TRUST_AUTO
            assert "local chat" in recallable[0].text

            events = audit.get_audit_events(limit=20)
            quarantined_events = [
                ev
                for ev in events
                if ev.error_code == "UntrustedMemoryQuarantined" and "N4" in ev.reason
            ]
            assert len(quarantined_events) == 2
            assert audit.verify_chain() == (True, None)
        finally:
            svc.stop()
            audit.close()
