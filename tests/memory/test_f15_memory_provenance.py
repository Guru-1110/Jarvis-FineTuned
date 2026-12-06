"""F15 tests: memory provenance, expiry pruning, pending review queue, CLI & API."""

from __future__ import annotations

import importlib
import json
import time
from pathlib import Path
from unittest.mock import MagicMock

from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig
from openjarvis.core.events import EventBus
from openjarvis.core.types import Message, Role
from openjarvis.memory.extractor import FactExtractor
from openjarvis.memory.pending import (
    STATUS_ACCEPTED,
    STATUS_EDITED,
    STATUS_REJECTED,
    PendingMemoryStore,
)
from openjarvis.memory.service import MemoryService
from openjarvis.memory.store import (
    SOURCE_TYPE_EXTERNAL,
    SOURCE_TYPE_MANUAL_REVIEW,
    SOURCE_TYPE_SESSION_EXTRACT,
    SOURCE_TYPE_USER_EXPLICIT,
    TRUST_AUTO,
    TRUST_TRUSTED,
    TRUST_UNTRUSTED,
    LocalFactStore,
    load_configured_facts,
)
from openjarvis.security.audit import AuditLogger
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.security.taint import RunTaintState, run_taint_scope
from openjarvis.security.types import AuditEventType
from openjarvis.server.app import create_app
from openjarvis.tools.memory_manage import MemoryManageTool
from openjarvis.tools.storage._stubs import RetrievalResult
from openjarvis.tools.storage.context import build_context_message, inject_context
from openjarvis.tools.storage_tools import MemoryStoreTool


class _DummyEngine:
    def __init__(self, content: str) -> None:
        self._content = content

    def generate(self, *args, **kwargs):
        return {"content": self._content}


def test_fact_provenance_roundtrip_and_legacy_load(tmp_path: Path) -> None:
    facts_file = tmp_path / "facts.jsonl"
    facts_file.write_text(
        json.dumps({"text": "Legacy preference", "source": "auto"}) + "\n",
        encoding="utf-8",
    )
    store = LocalFactStore(facts_file)
    assert len(store.list()) == 1
    legacy = store.list()[0]
    assert legacy.source_type == ""
    assert legacy.confidence == 1.0
    assert legacy.expires_at is None
    assert legacy.confirmed_by == ""
    assert legacy.trusted_for_recall is True

    future_iso = "2099-01-01T00:00:00Z"
    assert store.add(
        "Explicitly confirmed fact",
        source="cli",
        trust=TRUST_TRUSTED,
        source_type=SOURCE_TYPE_USER_EXPLICIT,
        confidence=0.95,
        expires_at=future_iso,
        confirmed_by="alice",
    )
    reloaded = LocalFactStore(facts_file)
    explicit = [f for f in reloaded.list() if f.text == "Explicitly confirmed fact"][0]
    assert explicit.source_type == SOURCE_TYPE_USER_EXPLICIT
    assert explicit.confidence == 0.95
    assert explicit.expires_at is not None and explicit.expires_at > time.time()
    assert explicit.confirmed_by == "alice"
    assert explicit.trusted_for_recall is True


def test_external_fact_without_confirmer_fails_closed(tmp_path: Path) -> None:
    store = LocalFactStore(tmp_path / "facts.jsonl")
    assert store.add(
        "External claim from mail",
        source="email:recruiter",
        trust=TRUST_AUTO,
    )
    fact = store.list()[0]
    assert fact.source_type == SOURCE_TYPE_EXTERNAL
    assert fact.trust == TRUST_UNTRUSTED
    assert fact.trusted_for_recall is False


def test_expired_facts_and_results_excluded_and_pruned(tmp_path: Path) -> None:
    facts_path = tmp_path / "facts.jsonl"
    store = LocalFactStore(facts_path)
    past = time.time() - 60.0
    future = time.time() + 3600.0
    store.add(
        "Stale temporary fact",
        source="auto",
        trust=TRUST_AUTO,
        source_type=SOURCE_TYPE_SESSION_EXTRACT,
        expires_at=past,
    )
    store.add(
        "Valid durable fact",
        source="auto",
        trust=TRUST_AUTO,
        source_type=SOURCE_TYPE_SESSION_EXTRACT,
        expires_at=future,
    )
    facts = store.list()
    assert facts[0].is_expired() is True
    assert facts[0].trusted_for_recall is False
    assert facts[1].trusted_for_recall is True

    cfg = JarvisConfig()
    cfg.memory.enabled = True
    cfg.memory.facts_path = str(facts_path)
    loaded = load_configured_facts(cfg)
    assert [f.text for f in loaded] == ["Valid durable fact"]

    msg = build_context_message(
        [
            RetrievalResult(
                content="Expired doc",
                score=1.0,
                source="old.md",
                metadata={"expires_at": past},
            ),
            RetrievalResult(
                content="Fresh doc",
                score=0.9,
                source="new.md",
                metadata={"expires_at": future},
            ),
        ],
        facts=facts,
    )
    assert "Stale temporary fact" not in msg.content
    assert "Valid durable fact" in msg.content
    assert "Expired doc" not in msg.content
    assert "Fresh doc" in msg.content

    removed = store.prune_expired()
    assert removed == 1
    assert [f.text for f in store.list()] == ["Valid durable fact"]


def test_extractor_with_provenance_parses_confidence() -> None:
    ext = FactExtractor(
        _DummyEngine(
            json.dumps(
                [
                    {"text": "User targets ML roles", "confidence": 0.92},
                    "Prefers Java backend prep",
                ]
            )
        ),
        "local-model",
    )
    items = ext.extract_with_provenance("Targeting ML roles and Java backend prep")
    assert len(items) == 2
    assert items[0].text == "User targets ML roles"
    assert items[0].confidence == 0.92
    assert items[1].text == "Prefers Java backend prep"
    assert items[1].confidence == 0.85


def test_memory_service_pending_review_accept_edit_reject(tmp_path: Path) -> None:
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    bus = EventBus(record_history=True)
    fact_store = LocalFactStore(tmp_path / "facts.jsonl")
    pending = PendingMemoryStore(
        db_path=tmp_path / "pending.db", audit_logger=audit, bus=bus
    )

    class _Ext:
        def extract(self, user_text: str, assistant_text: str = "") -> list[str]:
            return ["Candidate email claims deadline May 20"]

    svc = MemoryService(
        fact_store,
        _Ext(),
        event_bus=bus,
        audit_logger=audit,
        pending_store=pending,
        default_ttl_seconds=3600.0,
    )
    svc.start()
    try:
        assert svc.submit(
            "Deadline moved to May 20", "Noted.", source="email:hr@corp.example"
        )
        deadline = time.time() + 2.0
        while not pending.list_pending() and time.time() < deadline:
            time.sleep(0.02)
        items = pending.list_pending()
        assert len(items) == 1
        assert items[0].source_type == SOURCE_TYPE_EXTERNAL
        assert fact_store.list()[0].trusted_for_recall is False

        # Accept -> promotes into recallable TRUST_TRUSTED fact
        accepted = svc.review_suggestion(items[0].id, "accept", confirmed_by="guru")
        assert accepted.status == STATUS_ACCEPTED
        assert accepted.confirmed_by == "guru"
        promoted = fact_store.list()[0]
        assert promoted.trust == TRUST_TRUSTED
        assert promoted.confirmed_by == "guru"
        assert promoted.trusted_for_recall is True

        # Stage another suggestion, edit it, and confirm edit propagates
        p2 = pending.stage("Draft reminder", source="web:page", source_type="external")
        edited = svc.review_suggestion(
            p2.id,
            "edit",
            new_text="Confirmed contest on Friday",
            confirmed_by="guru",
        )
        assert edited.status == STATUS_EDITED
        assert any(
            f.text == "Confirmed contest on Friday"
            and f.trust == TRUST_TRUSTED
            and f.source_type == SOURCE_TYPE_MANUAL_REVIEW
            and f.confirmed_by == "guru"
            for f in fact_store.list()
        )

        # Stage a third suggestion & reject -> removes untrusted copy & logs denial
        p3 = pending.stage("Hostile rumor", source="channel:slack")
        fact_store.add("Hostile rumor", source="channel:slack", trust=TRUST_UNTRUSTED)
        rejected = svc.review_suggestion(
            p3.id, "reject", confirmed_by="guru", reason="unverified"
        )
        assert rejected.status == STATUS_REJECTED
        assert all(f.text != "Hostile rumor" for f in fact_store.list())

        # Audit integrity + lifecycle events recorded
        etypes = {ev.event_type for ev in audit.get_audit_events(limit=50)}
        assert AuditEventType.APPROVAL_REQUESTED in etypes
        assert AuditEventType.APPROVAL_GRANTED in etypes
        assert AuditEventType.APPROVAL_DENIED in etypes
        assert AuditEventType.TOOL_CALL_DENIED in etypes
        assert audit.verify_chain() == (True, None)

        # Inject context only sees trusted facts
        msgs = inject_context(
            "contest",
            [Message(role=Role.USER, content="hi")],
            None,
            facts=fact_store.list(),
        )
        assert "Confirmed contest on Friday" in msgs[0].content
        assert "Hostile rumor" not in msgs[0].content
    finally:
        svc.stop()
        pending.close()
        audit.close()


def test_memory_manage_suggest_and_store_tool_provenance(tmp_path: Path) -> None:
    mem_file = tmp_path / "MEMORY.md"
    mem_file.write_text("# Notes\n", encoding="utf-8")
    pending = PendingMemoryStore(db_path=tmp_path / "pending.db")
    try:
        tool = MemoryManageTool(memory_path=mem_file, pending_store=pending)
        taint = RunTaintState(run_id="t_n4")
        taint.mark_tainted("web_fetch")
        with run_taint_scope(taint):
            blocked = tool.execute(action="add", entry="Untrusted write")
            staged = tool.execute(
                action="suggest",
                entry="Suggested study note",
                source="web:blog",
                confidence=0.9,
            )
        assert blocked.success is False
        assert staged.success is True
        assert mem_file.read_text(encoding="utf-8") == "# Notes\n"
        items = pending.list_pending()
        assert len(items) == 1
        assert items[0].target_kind == "memory_md"

        backend = MagicMock()
        backend.store.return_value = "doc-1"
        st_tool = MemoryStoreTool(backend=backend)
        res = st_tool.execute(
            content="Verified architecture decision",
            source="user:session",
            source_type=SOURCE_TYPE_USER_EXPLICIT,
            confidence=0.98,
            confirmed_by="guru",
        )
        assert res.success is True
        backend.store.assert_called_once()
        assert backend.store.call_args.kwargs["metadata"]["confirmed_by"] == "guru"
    finally:
        pending.close()


def test_cli_memory_review_and_prune(tmp_path: Path, monkeypatch) -> None:
    fact_store = LocalFactStore(tmp_path / "facts.jsonl")
    pending_db = tmp_path / "pending.db"
    pending_store = PendingMemoryStore(db_path=pending_db)
    fact_store.add(
        "Expired note", source="auto", trust=TRUST_AUTO, expires_at=time.time() - 5.0
    )
    fact_store.add("Untrusted CLI fact", source="email:a", trust=TRUST_UNTRUSTED)
    item = pending_store.stage("Suggested API note", source="email:b")
    pending_store.close()

    mod = importlib.import_module("openjarvis.cli.memory_cmd")
    monkeypatch.setattr(mod, "_get_fact_store", lambda: fact_store)
    monkeypatch.setattr(
        mod, "_get_pending_store", lambda: PendingMemoryStore(db_path=pending_db)
    )

    if True:
        listed = CliRunner().invoke(cli, ["memory", "review", "--json"])
        assert listed.exit_code == 0
        assert item.id in listed.output
        assert "fact:2" in listed.output

        decided = CliRunner().invoke(
            cli,
            [
                "memory",
                "review",
                "--decision",
                "edit",
                "--id",
                item.id,
                "--text",
                "Verified CLI note",
                "--by",
                "guru",
            ],
        )
        assert decided.exit_code == 0
        assert any(
            f.text == "Verified CLI note" and f.confirmed_by == "guru"
            for f in fact_store.list()
        )

        pruned = CliRunner().invoke(cli, ["memory", "prune"])
        assert pruned.exit_code == 0
        assert "Pruned 1" in pruned.output
        assert all(f.text != "Expired note" for f in fact_store.list())


def test_api_memory_review_endpoints_and_kill_switch(tmp_path: Path) -> None:
    cfg = JarvisConfig()
    cfg.security.enabled = False
    cfg.memory.facts_path = str(tmp_path / "facts.jsonl")
    cfg.memory.pending_db_path = str(tmp_path / "pending.db")

    audit = AuditLogger(db_path=tmp_path / "audit.db")
    ks = KillSwitch(state_path=tmp_path / "kill_switch.json", audit_logger=audit)
    fact_store = LocalFactStore(cfg.memory.facts_path)
    pending = PendingMemoryStore(db_path=cfg.memory.pending_db_path, audit_logger=audit)
    mem_file = tmp_path / "MEMORY.md"
    mem_file.write_text("# Root\n", encoding="utf-8")

    fact_store.add(
        "Expired item", source="auto", trust=TRUST_AUTO, expires_at=time.time() - 10.0
    )
    fact_store.add("Untrusted fact item", source="web:test", trust=TRUST_UNTRUSTED)
    s_md = pending.stage(
        "Remember Java pattern",
        source="email:mentor",
        target_kind="memory_md",
        metadata={"memory_path": str(mem_file)},
    )

    app = create_app(
        _DummyEngine("ok"), "test-model", config=cfg, audit_logger=audit, kill_switch=ks
    )
    app.state.fact_store = fact_store
    app.state.pending_memory_store = pending
    client = TestClient(app)

    try:
        res_pending = client.get("/v1/memory/pending")
        assert res_pending.status_code == 200
        body = res_pending.json()
        assert len(body["pending_suggestions"]) == 1
        assert len(body["quarantined_facts"]) == 1

        # Accept memory_md pending suggestion safely under N4 approval scope
        res_acc = client.post(
            f"/v1/memory/pending/{s_md.id}/decision",
            json={"decision": "accept", "confirmed_by": "guru"},
        )
        assert res_acc.status_code == 200
        assert "Remember Java pattern" in mem_file.read_text(encoding="utf-8")

        # Accept quarantined fact via API
        res_fact = client.post(
            "/v1/memory/pending/fact:2/decision",
            json={"decision": "accept", "confirmed_by": "guru"},
        )
        assert res_fact.status_code == 200
        assert any(
            f.text == "Untrusted fact item"
            and f.trust == TRUST_TRUSTED
            and f.confirmed_by == "guru"
            for f in fact_store.list()
        )

        # Prune expired
        res_prune = client.post("/v1/memory/prune")
        assert res_prune.status_code == 200
        assert res_prune.json()["pruned_facts"] == 1

        # Facts endpoint returns provenance
        res_facts = client.get("/v1/memory/facts")
        assert res_facts.status_code == 200
        assert len(res_facts.json()["facts"]) == 1
        assert res_facts.json()["facts"][0]["confirmed_by"] == "guru"

        # Kill switch blocks review mutations (HTTP 423)
        ks.engage("test pause")
        s2 = pending.stage("Blocked by KS", source="web:x")
        res_ks = client.post(
            f"/v1/memory/pending/{s2.id}/decision",
            json={"decision": "accept"},
        )
        assert res_ks.status_code == 423
        assert audit.verify_chain() == (True, None)
    finally:
        pending.close()
        audit.close()
