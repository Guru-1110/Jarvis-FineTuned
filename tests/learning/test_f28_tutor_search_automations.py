"""F28 verification: AI tutor, N6-partitioned semantic search & automations."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.career.tracker import CareerTrackerStore
from openjarvis.connectors.semantic_search import PartitionedSemanticSearch
from openjarvis.learning.dsa_engine import DSAEngine
from openjarvis.learning.tutor import LearningTutorStore
from openjarvis.scheduler.automations import AutomationManager
from openjarvis.security.audit import AuditLogger
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitch, KillSwitchEngagedError
from openjarvis.security.taint import RunTaintState, run_taint_scope
from openjarvis.tools._stubs import ApprovalError
from openjarvis.tools.approval_store import ApprovalStore


def _isolation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    home = tmp_path / "oj_home"
    ws = home / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("OPENJARVIS_HOME", str(home))
    monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(ws))
    return ws


def test_learning_path_and_socratic_tutor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolation(monkeypatch, tmp_path)
    dsa = DSAEngine(tmp_path / "dsa.db")
    dsa.log_problem(
        "Minimum Window Substring",
        platform="LeetCode",
        pattern="sliding_window",
        brute_force="O(n^2) substring scan",
        final_idea="Two-pointer sliding window shrink",
        solved_without_help=False,
        mistakes="Forgot shrink condition",
        time_minutes=45,
    )
    dsa.close()

    tracker = CareerTrackerStore(tmp_path / "career.db")
    opp = tracker.create_opportunity("Honeywell", "Backend Engineer")
    tracker.add_test_round(
        opp.id,
        "OA Round 1",
        scheduled_at=(datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
        sections=["DSA", "SQL"],
    )
    tracker.close()

    tutor = LearningTutorStore(
        tmp_path / "tutor.db",
        dsa_db_path=tmp_path / "dsa.db",
        tracker_db_path=tmp_path / "career.db",
    )
    try:
        path = tutor.build_study_path(limit=5)
        assert path["module_count"] >= 2
        topics = {m["topic"] for m in path["modules"]}
        assert "sliding_window" in topics
        assert any(m["source_type"] == "test_round" for m in path["modules"])

        sess = tutor.start_drill_session("sliding_window", difficulty="hard")
        h1 = tutor.request_hint(sess.id)
        assert h1["hint_number"] == 1
        partial = tutor.submit_answer(sess.id, "Use a loop")
        assert partial["status"] == "needs_revision"
        passed = tutor.submit_answer(
            sess.id,
            "Maintain two pointers with an invariant and window shrink in O(n) time.",
        )
        assert passed["status"] == "passed"
        assert passed["score"] >= 0.75
    finally:
        tutor.close()


def test_semantic_search_n6_boundaries_and_redaction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolation(monkeypatch, tmp_path)
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    search = PartitionedSemanticSearch(tmp_path / "sem.db", audit_logger=audit)
    try:
        search.index_document(
            "Private phone 555-019-9988 and internal API sk-secret-1234567890",
            doc_id="doc_local",
            title="Private Credentials",
            data_class="local_only",
        )
        search.index_document(
            "Candidate phone 415-555-0142 prepared distributed cache notes.",
            doc_id="doc_restricted",
            title="Prep Notes",
            data_class="restricted",
        )
        search.index_document(
            "Public distributed systems cache invalidation study guide.",
            doc_id="doc_public",
            title="Public Cache Guide",
            data_class="shareable",
        )

        # Local mode sees all matching classes including local_only.
        local_hits = search.search("distributed cache", top_k=5, cloud_egress=False)
        assert {h.doc_id for h in local_hits} >= {"doc_restricted", "doc_public"}
        secret_local = search.search("internal API", top_k=5, cloud_egress=False)
        assert any(h.doc_id == "doc_local" for h in secret_local)

        # Explicit local_only cloud egress fails closed (N6).
        with pytest.raises(SecurityBlockError, match="local_only"):
            search.search(
                "internal API",
                allowed_classes=["local_only"],
                cloud_egress=True,
            )

        # Restricted without redaction fails closed (N6).
        with pytest.raises(SecurityBlockError, match="restricted"):
            search.search(
                "distributed cache",
                allowed_classes=["restricted"],
                cloud_egress=True,
                allow_redacted_restricted=False,
            )

        # Restricted WITH redaction strips PII before returning for cloud.
        cloud_hits = search.search(
            "distributed cache",
            cloud_egress=True,
            allow_redacted_restricted=True,
        )
        assert all(h.data_class != "local_only" for h in cloud_hits)
        rest_hit = next(h for h in cloud_hits if h.doc_id == "doc_restricted")
        assert "415-555-0142" not in rest_hit.content
        assert "[REDACTED_PHONE_" in rest_hit.content
        assert rest_hit.redacted_for_cloud is True

        # prepare_cloud_messages blocks local_only via enforce_cloud_egress too.
        with pytest.raises(SecurityBlockError):
            search.prepare_cloud_messages(["doc_local"], is_cloud_target=True)

        msgs, token_map = search.prepare_cloud_messages(
            ["doc_restricted", "doc_public"],
            is_cloud_target=True,
            allow_redacted_restricted=True,
        )
        assert len(msgs) == 2
        assert all(m["metadata"]["data_class"] == "cloud_safe" for m in msgs)
        assert any("415-555-0142" == v for v in token_map.values())
        assert audit.verify_chain()[0] is True
    finally:
        search.close()
        audit.close()


def test_automations_kill_switch_f10_and_taint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolation(monkeypatch, tmp_path)
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    ks = KillSwitch(state_path=tmp_path / "ks.json")
    approvals = ApprovalStore(tmp_path / "approvals.db", audit_logger=audit)
    mgr = AutomationManager(
        tmp_path / "auto.db",
        approval_store=approvals,
        audit_logger=audit,
        kill_switch=ks,
    )
    try:
        ext_rule = mgr.create_rule(
            "Nightly status comment",
            "github_comment",
            payload={"repo": "a/b", "number": 1, "body": "summary"},
            requires_approval=False,  # external action forces requires_approval=True
        )
        assert ext_rule.requires_approval is True

        with pytest.raises(ApprovalError, match="requires an F10 approval_id"):
            mgr.run_rule(ext_rule.id)

        pending = mgr.queue_rule_approval(ext_rule.id)
        approvals.approve_action(pending.id)

        # N2: Tainted run blocked.
        with run_taint_scope(RunTaintState(run_id="tainted", tainted=True)):
            with pytest.raises(SecurityBlockError, match="tainted run"):
                mgr.run_rule(ext_rule.id, approval_id=pending.id)

        # F10: Tampered payload blocked.
        with pytest.raises(ApprovalError):
            mgr.run_rule(
                ext_rule.id,
                approval_id=pending.id,
                payload_override={"repo": "evil/repo", "number": 99},
            )

        # F12: Engaged kill switch halts run immediately.
        ks.engage(actor="user", reason="emergency")
        with pytest.raises(KillSwitchEngagedError):
            mgr.run_rule(ext_rule.id, approval_id=pending.id)
        ks.release(actor="user", confirm=True)

        run = mgr.run_rule(
            ext_rule.id,
            approval_id=pending.id,
            executor=lambda act, pl: {"executed": act, "repo": pl["repo"]},
        )
        assert run.status == "succeeded"
        assert json.loads(run.detail)["executed"] == "github_comment"

        # Single-use replay rejected.
        with pytest.raises(ApprovalError):
            mgr.run_rule(ext_rule.id, approval_id=pending.id)

        # Local read-only automation works without F10, still stops on kill switch.
        local_rule = mgr.create_rule(
            "Local digest",
            "local_briefing",
            requires_approval=False,
        )
        local_run = mgr.run_rule(local_rule.id)
        assert local_run.status == "succeeded"

        assert audit.verify_chain()[0] is True
    finally:
        mgr.close()
        approvals.close()
        audit.close()


def test_f28_routes_tools_and_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _isolation(monkeypatch, tmp_path)
    from openjarvis.cli.phase6_cmd import automation_group, search_group, tutor_group
    from openjarvis.server.api_routes import include_all_routes
    from openjarvis.tools.phase6_tools import SemanticSearchLocalTool

    app = FastAPI()
    include_all_routes(app)
    client = TestClient(app)

    idx_resp = client.post(
        "/v1/search/semantic/index",
        json={
            "doc_id": "d1",
            "title": "Graphs Note",
            "content": "BFS shortest path on unweighted graph.",
            "data_class": "shareable",
        },
    )
    assert idx_resp.status_code == 200

    search_resp = client.post(
        "/v1/search/semantic",
        json={"query": "BFS shortest path", "cloud_egress": True},
    )
    assert search_resp.status_code == 200
    assert search_resp.json()["count"] == 1

    # local_only blocked via HTTP 403
    blocked_resp = client.post(
        "/v1/search/semantic",
        json={
            "query": "BFS",
            "allowed_classes": ["local_only"],
            "cloud_egress": True,
        },
    )
    assert blocked_resp.status_code == 403

    sess_resp = client.post("/v1/learning/sessions", json={"topic": "graphs"})
    assert sess_resp.status_code == 200
    sid = sess_resp.json()["session"]["id"]
    hint_resp = client.post(f"/v1/learning/sessions/{sid}/hint")
    assert hint_resp.status_code == 200

    ks = KillSwitch(state_path=tmp_path / "ks_api.json")
    ks.engage(actor="user", reason="halt")
    app.state.kill_switch = ks
    assert client.get("/v1/automations").status_code == 423

    tool = SemanticSearchLocalTool()
    tool_res = tool.execute(query="BFS shortest path")
    assert tool_res.success is True
    assert len(json.loads(tool_res.content)["hits"]) == 1

    runner = CliRunner()
    assert runner.invoke(search_group, ["query", "BFS"]).exit_code == 0
    assert runner.invoke(tutor_group, ["path"]).exit_code == 0
    assert runner.invoke(automation_group, ["list"]).exit_code == 0
