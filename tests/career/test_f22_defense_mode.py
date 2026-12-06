"""F22 tests: Interview-defense explain-it mode, resume flags & N8 gate."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.career.defense import DefenseRequiredError, DefenseStore
from openjarvis.career.jd_analyzer import JDAnalyzer
from openjarvis.career.master_resume import MasterResumeStore
from openjarvis.career.tailoring import TailoringEngine
from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig, SecurityConfig
from openjarvis.security.audit import AuditLogger
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.app import create_app


def test_f22_defense_session_probes_fail_flag_and_tailor_annotation(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "career.db"
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    master = MasterResumeStore(db_path=db_path, audit_logger=audit)
    analyzer = JDAnalyzer(db_path=db_path, audit_logger=audit)
    tailorer = TailoringEngine(db_path=db_path, audit_logger=audit)
    defense = DefenseStore(db_path=db_path, audit_logger=audit)
    try:
        proj = master.add_item(
            "project",
            "Order Matching Engine",
            organization="Personal Project",
            skills=["Python", "FastAPI", "SQLite"],
            base_variants=["sde_fullstack"],
            bullets=["Built FastAPI matching engine processing 500 orders/s."],
            actor="user",
            user_confirmed=True,
        )
        exp = master.add_item(
            "experience",
            "API Intern",
            organization="Acme Labs",
            skills=["Python", "Docker"],
            base_variants=["sde_fullstack"],
            bullets=["Containerized Flask microservice with Docker cutting boot 30%."],
            actor="user",
            user_confirmed=True,
        )

        # Start check for proj -> yields 4 probing questions (why/breaks/scale).
        chk = defense.start_check("project", proj.id, master_store=master)
        cats = {q.category for q in chk.questions}
        assert cats == {"overview", "design_why", "failure_mode", "scaling"}

        # Empty explanation cannot pass even by user confirmation.
        with pytest.raises(DefenseRequiredError):
            defense.grade_check(chk.id, passed=True, actor="user", user_confirmed=True)

        defense.submit_explanation(
            chk.id,
            explanation="Single-writer queue serializes price-time priority FIFO.",
            follow_up_answers={
                "q_design_why": "SQLite WAL removes external broker overhead.",
                "q_failure_mode": "Idempotency keys prevent double fills on retry.",
                "q_scaling": "Shard book by ticker symbol across worker processes.",
            },
        )
        passed = defense.grade_check(
            chk.id, passed=True, actor="user", user_confirmed=True
        )
        assert passed.status == "passed"
        defense.mark_interview_ready(
            "project", proj.id, actor="user", user_confirmed=True
        )

        # exp was graded failed -> flagged "not defended yet" in tailored draft.
        chk_exp = defense.start_check("experience", exp.id, master_store=master)
        defense.submit_explanation(
            chk_exp.id,
            explanation="Ran Docker build.",
            follow_up_answers={"q_failure_mode": "Unsure on OOM limits."},
        )
        failed_exp = defense.grade_check(
            chk_exp.id, passed=False, actor="user", user_confirmed=True
        )
        assert failed_exp.defense_flag == "not defended yet"

        jd = analyzer.ingest_jd(
            source_kind="paste",
            raw_text="Looking for Python, FastAPI, Docker backend engineer.",
        )
        draft = tailorer.create_tailored_draft(
            master, jd, base_variant="sde_fullstack", defense_store=defense
        )
        assert draft.defense_summary["item_flags"][proj.id] == "defended"
        assert draft.defense_summary["item_flags"][exp.id] == "not defended yet"
        assert "API Intern" in draft.defense_summary["not_defended_yet"]
    finally:
        defense.close()
        tailorer.close()
        analyzer.close()
        master.close()
        audit.close()


def test_f22_routes_and_cli_with_kill_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "career.db"
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    ks = KillSwitch(state_path=tmp_path / "kill_switch.json", audit_logger=audit)
    cfg = JarvisConfig(
        security=SecurityConfig(audit_log_path=str(tmp_path / "app_audit.db"))
    )
    mock_engine = MagicMock()
    mock_engine.engine_id = "local"
    mock_engine.is_cloud = False
    mock_engine.health.return_value = True
    app = create_app(mock_engine, "qwen2.5:7b", config=cfg, audit_logger=audit)
    app.state.career_db_path = str(db_path)
    app.state.audit_logger = audit
    app.state.kill_switch = ks

    master = MasterResumeStore(db_path=db_path, audit_logger=audit)
    item = master.add_item(
        "project",
        "Log Aggregator",
        skills=["Python"],
        bullets=["Collected structured JSON logs."],
        actor="user",
        user_confirmed=True,
    )
    master.close()

    client = TestClient(app)
    s_res = client.post(
        "/v1/career/defense/start",
        json={"subject_type": "project", "subject_id": item.id},
    )
    assert s_res.status_code == 200
    chk_id = s_res.json()["check"]["id"]

    # Premature interview-ready -> 403
    r_block = client.post(
        "/v1/career/defense/interview-ready",
        json={
            "subject_type": "project",
            "subject_id": item.id,
            "actor": "user",
            "user_confirmed": True,
        },
    )
    assert r_block.status_code == 403

    sub_res = client.post(
        f"/v1/career/defense/{chk_id}/submit",
        json={
            "explanation": "Streams JSON lines into SQLite FTS.",
            "follow_up_answers": {"q_scaling": "Rotate daily shards."},
        },
    )
    assert sub_res.status_code == 200

    g_res = client.post(
        f"/v1/career/defense/{chk_id}/grade",
        json={"passed": True, "actor": "user", "user_confirmed": True},
    )
    assert g_res.status_code == 200
    assert g_res.json()["check"]["status"] == "passed"

    r_ok = client.post(
        "/v1/career/defense/interview-ready",
        json={
            "subject_type": "project",
            "subject_id": item.id,
            "actor": "user",
            "user_confirmed": True,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["check"]["interview_ready"] is True

    # Kill switch -> 423 Locked
    ks.engage(actor="user", reason="halt defense test")
    r_ks = client.post(
        "/v1/career/defense/start",
        json={"subject_type": "skill", "subject_id": "Python"},
    )
    assert r_ks.status_code == 423
    ks.release(actor="user", confirm=True)

    # CLI workflow for skill "SQL"
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_defense",
        lambda: DefenseStore(db_path=db_path),
    )
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_master",
        lambda: MasterResumeStore(db_path=db_path),
    )
    runner = CliRunner()
    c_start = runner.invoke(cli, ["career", "defense-start", "skill", "SQL"])
    assert c_start.exit_code == 0, c_start.output
    cli_chk_id = json.loads(c_start.output)["id"]

    # Unpassed ready via CLI fails non-zero
    c_bad = runner.invoke(cli, ["career", "defense-ready", "skill", "SQL"])
    assert c_bad.exit_code != 0

    c_sub = runner.invoke(
        cli,
        [
            "career",
            "defense-submit",
            cli_chk_id,
            "--explanation",
            "Used composite indexes and EXPLAIN QUERY PLAN.",
            "--scale",
            "Partition read replicas.",
        ],
    )
    assert c_sub.exit_code == 0, c_sub.output
    c_grd = runner.invoke(cli, ["career", "defense-grade", cli_chk_id, "--pass"])
    assert c_grd.exit_code == 0, c_grd.output
    c_rdy = runner.invoke(cli, ["career", "defense-ready", "skill", "SQL"])
    assert c_rdy.exit_code == 0, c_rdy.output
    assert json.loads(c_rdy.output)["interview_ready"] is True
    audit.close()
