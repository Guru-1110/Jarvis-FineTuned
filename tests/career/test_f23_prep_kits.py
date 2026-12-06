"""F23 tests: One-page company assessment prep kits reusing TestRound & DSA."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.career.prep_kits import PrepKitStore, render_one_page_markdown
from openjarvis.career.tracker import CareerTrackerStore
from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig, SecurityConfig
from openjarvis.learning.dsa_engine import DSAEngine
from openjarvis.security.audit import AuditLogger
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.app import create_app


def test_f23_prep_kit_reuses_test_round_dsa_and_renders_one_page(
    tmp_path: Path,
) -> None:
    career_db = tmp_path / "career.db"
    dsa_db = tmp_path / "dsa.db"
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    tracker = CareerTrackerStore(
        db_path=career_db,
        scheduler_db_path=tmp_path / "scheduler.db",
        audit_logger=audit,
    )
    dsa = DSAEngine(db_path=dsa_db)
    kits = PrepKitStore(db_path=career_db, audit_logger=audit)
    try:
        now = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        test_dt = (now + timedelta(days=3, hours=5)).isoformat()

        opp = tracker.create_opportunity(
            "Accenture",
            "Associate Software Engineer",
            link="https://careers.accenture.com/ase",
        )
        rnd = tracker.add_test_round(
            opp.id,
            "Round 1 Cognitive + Coding",
            scheduled_at=test_dt,
            mode="online",
            sections=[
                "pseudocode",
                "networking",
                "coding",
                "communication",
                "interview",
            ],
            syllabus_link="https://accenture.example/syllabus-pdf",
        )

        # Seed weak DSA pattern in SQL/Trees
        dsa.log_problem(
            "Department Top Three Salaries",
            platform="leetcode",
            pattern="sql",
            brute_force="Subquery rank",
            final_idea="DENSE_RANK() window",
            solved_without_help=False,
            logged_date="2026-12-08",
        )

        # Blocked SSRF / unsafe URL scheme fail closed
        with pytest.raises(SecurityBlockError):
            kits.build_kit(
                "Accenture",
                past_question_links=["http://169.254.169.254/latest/meta-data"],
            )
        with pytest.raises(SecurityBlockError):
            kits.build_kit("Accenture", past_question_links=["javascript:alert(1)"])

        kit = kits.build_kit(
            "Accenture",
            tracker=tracker,
            dsa_engine=dsa,
            timing_minutes=95,
            past_question_links=["https://leetcode.com/discuss/accenture-oa"],
            checklist_notes="Review bitwise pseudocode operators.",
            now=now,
        )
        assert kit.opportunity_id == opp.id
        assert kit.round_id == rnd.id
        assert kit.sections == [
            "pseudocode",
            "networking",
            "coding",
            "communication",
            "interview",
        ]
        assert kit.countdown_label == "3d 5h remaining"
        assert "https://accenture.example/syllabus-pdf" in kit.past_question_links
        assert "https://leetcode.com/discuss/accenture-oa" in kit.past_question_links
        assert any(p["pattern"] == "sql" for p in kit.weak_dsa_patterns)

        kits.add_past_question_link(kit.id, "https://github.com/prep/accenture-notes")
        refreshed = kits.get_kit(kit.id)
        assert refreshed is not None
        assert len(refreshed.past_question_links) == 3

        md = render_one_page_markdown(refreshed, now=now)
        assert "# Prep Kit: Accenture" in md
        assert "pseudocode, networking, coding, communication, interview" in md
        assert "**Timing:** 95 minutes" in md
        assert "3d 5h remaining" in md
        assert "**sql**" in md
    finally:
        kits.close()
        dsa.close()
        tracker.close()
        audit.close()


def test_f23_routes_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    career_db = tmp_path / "career.db"
    dsa_db = tmp_path / "dsa.db"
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
    app.state.career_db_path = str(career_db)
    app.state.scheduler_db_path = str(tmp_path / "scheduler.db")
    app.state.dsa_db_path = str(dsa_db)
    app.state.audit_logger = audit
    app.state.kill_switch = ks

    client = TestClient(app)
    res_opp = client.post(
        "/v1/career/opportunities",
        json={"company": "Mphasis", "role": "Associate Eng"},
    )
    opp_id = res_opp.json()["opportunity"]["id"]
    client.post(
        f"/v1/career/opportunities/{opp_id}/rounds",
        json={
            "round_name": "SVAR + Coding",
            "scheduled_at": "2026-12-20T10:00:00+00:00",
            "sections": ["svars", "coding"],
            "syllabus_link": "https://mphasis.example/pattern",
        },
    )

    k_res = client.post(
        "/v1/career/prep-kits",
        json={"company": "Mphasis", "timing_minutes": 75},
    )
    assert k_res.status_code == 200
    kit = k_res.json()["prep_kit"]
    assert kit["sections"] == ["svars", "coding"]
    kit_id = kit["id"]

    l_res = client.post(
        f"/v1/career/prep-kits/{kit_id}/links",
        json={"url": "https://example.com/mphasis-questions"},
    )
    assert l_res.status_code == 200
    md_res = client.get(f"/v1/career/prep-kits/{kit_id}/markdown")
    assert md_res.status_code == 200
    assert "# Prep Kit: Mphasis" in md_res.json()["markdown"]

    ks.engage(actor="user", reason="halt prep kit")
    halted = client.post("/v1/career/prep-kits", json={"company": "BlockedCo"})
    assert halted.status_code == 423
    ks.release(actor="user", confirm=True)

    # CLI check
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_prep_kits",
        lambda: PrepKitStore(db_path=career_db),
    )
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_tracker",
        lambda: CareerTrackerStore(
            db_path=career_db, scheduler_db_path=tmp_path / "scheduler.db"
        ),
    )
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_dsa",
        lambda: DSAEngine(db_path=dsa_db),
    )
    runner = CliRunner()
    c_build = runner.invoke(cli, ["career", "prep-kit", "Mphasis", "--minutes", "60"])
    assert c_build.exit_code == 0, c_build.output
    cli_kit_id = json.loads(c_build.output)["id"]
    c_show = runner.invoke(cli, ["career", "prep-show", cli_kit_id])
    assert c_show.exit_code == 0
    assert "# Prep Kit: Mphasis" in c_show.output
    audit.close()
