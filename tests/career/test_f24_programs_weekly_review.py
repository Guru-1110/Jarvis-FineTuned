"""F24 tests: Programs tracker (pause reason/resume sync) & grounded Weekly Review."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.career.defense import DefenseStore
from openjarvis.career.master_resume import MasterResumeStore
from openjarvis.career.programs import ProgramTrackerStore, build_weekly_review
from openjarvis.career.tracker import CareerTrackerStore
from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig, SecurityConfig
from openjarvis.learning.dsa_engine import DSAEngine
from openjarvis.scheduler.scheduler import TaskScheduler
from openjarvis.scheduler.store import SchedulerStore
from openjarvis.security.audit import AuditLogger
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.app import create_app


def _freeze_utc_now(
    monkeypatch: pytest.MonkeyPatch, fixed_now: datetime, *targets: str
) -> None:
    """Freeze module ``datetime.now`` calls to *fixed_now* in tests."""

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: Optional[tzinfo] = None) -> datetime:
            if tz is None:
                return fixed_now.replace(tzinfo=None)
            return fixed_now.astimezone(tz)

    for target in targets:
        monkeypatch.setattr(target, _FrozenDatetime)


def test_f24_program_pause_resume_reminders_and_weekly_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    career_db = tmp_path / "career.db"
    dsa_db = tmp_path / "dsa.db"
    sched_db = tmp_path / "scheduler.db"
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    t_store = SchedulerStore(db_path=str(sched_db))
    scheduler = TaskScheduler(store=t_store, audit_logger=audit)
    tracker = CareerTrackerStore(
        db_path=career_db, scheduler=scheduler, audit_logger=audit
    )
    master = MasterResumeStore(db_path=career_db, audit_logger=audit)
    defense = DefenseStore(db_path=career_db, audit_logger=audit)
    dsa = DSAEngine(db_path=dsa_db)
    progs = ProgramTrackerStore(
        db_path=career_db, scheduler=scheduler, audit_logger=audit
    )
    try:
        now = datetime.now(timezone.utc).replace(
            hour=9, minute=0, second=0, microsecond=0
        )
        _freeze_utc_now(
            monkeypatch,
            now,
            "openjarvis.scheduler.scheduler.datetime",
            "openjarvis.career.programs.datetime",
            "openjarvis.career.tracker.datetime",
            "openjarvis.learning.dsa_engine.datetime",
        )
        deadline_iso = (now + timedelta(days=5)).isoformat()
        resume_iso = (now + timedelta(days=3)).isoformat()

        # Pausing without reason or resume date fails closed.
        with pytest.raises(ValueError):
            progs.add_program(
                "Amazon ML Summer School",
                status="paused",
                pause_reason="",
                resume_at=resume_iso,
            )

        p1 = progs.add_program(
            "Amazon ML Summer School",
            provider="Amazon",
            category="fellowship",
            status="active",
            deadline_at=deadline_iso,
            next_step="Complete module 3 math quiz",
        )
        p2 = progs.add_program(
            "Infosys Springboard",
            provider="Infosys",
            category="course",
            status="active",
            next_step="Finish Java microservices lab",
        )
        assert p1.deadline_task_id

        with pytest.raises(ValueError):
            progs.pause_program(p2.id, pause_reason="   ", resume_at=resume_iso)
        with pytest.raises(ValueError):
            progs.pause_program(p2.id, pause_reason="College exams", resume_at="")

        paused = progs.pause_program(
            p2.id, pause_reason="End-sem exam prep", resume_at=resume_iso
        )
        assert paused.status == "paused"
        assert paused.pause_reason == "End-sem exam prep"
        assert paused.resume_task_id
        # Auto-created F16 resume reminders exist cleanly.
        rem_rows = t_store.list_reminders(task_id=paused.resume_task_id)
        assert rem_rows

        # Seed applications, test rounds, DSA & defense states.
        opp1 = tracker.create_opportunity("Stripe", "Backend Intern")
        tracker.transition_status(opp1.id, "Applied", actor="user", user_confirmed=True)
        opp2 = tracker.create_opportunity("Accenture", "ASE")
        tracker.add_test_round(
            opp2.id,
            "Round 1",
            scheduled_at=(now + timedelta(days=2)).isoformat(),
            sections=["pseudocode", "coding"],
        )
        rnd2 = tracker.add_test_round(
            opp1.id,
            "OA",
            scheduled_at=(now - timedelta(days=1)).isoformat(),
        )
        tracker.update_test_round(rnd2.id, result="passed")

        prob = dsa.log_problem(
            "Binary Tree Level Order",
            platform="leetcode",
            pattern="trees",
            brute_force="DFS depth map",
            final_idea="BFS queue",
            solved_without_help=False,
            logged_date=now.date().isoformat(),
        )
        rev_rows = dsa.list_revisions(problem_id=prob.id)
        dsa.complete_revision(
            rev_rows[0].id,
            solved_without_help=True,
            done_date=now.date().isoformat(),
        )

        m_proj = master.add_item(
            "project",
            "API Rate Limiter",
            skills=["Python"],
            actor="user",
            user_confirmed=True,
        )
        defense.start_check("project", m_proj.id, master_store=master)

        review = build_weekly_review(
            as_of=now.date(),
            tracker=tracker,
            dsa_engine=dsa,
            defense_store=defense,
            program_store=progs,
        )
        assert review.applications_sent == 1
        assert review.total_opportunities == 2
        assert review.tests_done == 1
        assert review.tests_upcoming == 1
        assert review.dsa_problems_solved == 1
        assert review.dsa_hint_free_rate == 100.0
        assert review.active_programs == 1
        assert review.paused_programs == 1
        assert len(review.resuming_programs) == 1
        assert review.resuming_programs[0]["id"] == p2.id
        assert "trees" in review.adjustment_for_next_week.lower()

        resumed = progs.resume_program(p2.id, next_step="Start Spring Cloud unit")
        assert resumed.status == "active"
        assert resumed.pause_reason == ""
        assert resumed.next_step == "Start Spring Cloud unit"
    finally:
        progs.close()
        dsa.close()
        defense.close()
        master.close()
        tracker.close()
        t_store.close()
        audit.close()


def test_f24_routes_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    career_db = tmp_path / "career.db"
    dsa_db = tmp_path / "dsa.db"
    sched_db = tmp_path / "scheduler.db"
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
    app.state.scheduler_db_path = str(sched_db)
    app.state.dsa_db_path = str(dsa_db)
    app.state.audit_logger = audit
    app.state.kill_switch = ks

    base_now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    deadline_iso = (base_now + timedelta(days=4)).replace(hour=12, minute=0).isoformat()
    resume_iso = (base_now + timedelta(days=5)).replace(hour=9, minute=0).isoformat()

    client = TestClient(app)
    r_add = client.post(
        "/v1/career/programs",
        json={
            "name": "Google STEP",
            "provider": "Google",
            "deadline_at": deadline_iso,
        },
    )
    assert r_add.status_code == 200
    prog_id = r_add.json()["program"]["id"]

    # Pause without reason -> 400 / 422
    r_bad = client.post(
        f"/v1/career/programs/{prog_id}/pause",
        json={"pause_reason": "", "resume_at": resume_iso},
    )
    assert r_bad.status_code == 400

    r_pause = client.post(
        f"/v1/career/programs/{prog_id}/pause",
        json={
            "pause_reason": "Focus on Honeywell OA",
            "resume_at": resume_iso,
        },
    )
    assert r_pause.status_code == 200
    assert r_pause.json()["program"]["status"] == "paused"

    r_rev = client.get("/v1/career/weekly-review")
    assert r_rev.status_code == 200
    assert r_rev.json()["weekly_review"]["paused_programs"] == 1

    ks.engage(actor="user", reason="halt programs")
    r_ks = client.post("/v1/career/programs", json={"name": "Kaggle Course"})
    assert r_ks.status_code == 423
    ks.release(actor="user", confirm=True)

    # CLI check
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_programs",
        lambda: ProgramTrackerStore(db_path=career_db, scheduler_db_path=sched_db),
    )
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_tracker",
        lambda: CareerTrackerStore(db_path=career_db, scheduler_db_path=sched_db),
    )
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_dsa",
        lambda: DSAEngine(db_path=dsa_db),
    )
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_defense",
        lambda: DefenseStore(db_path=career_db),
    )
    runner = CliRunner()
    c_add = runner.invoke(cli, ["career", "program-add", "OpenAI Student Collective"])
    assert c_add.exit_code == 0, c_add.output
    c_rev = runner.invoke(cli, ["career", "weekly-review"])
    assert c_rev.exit_code == 0, c_rev.output
    out = json.loads(c_rev.output)
    assert out["active_programs"] == 1
    assert out["paused_programs"] == 1
    audit.close()
