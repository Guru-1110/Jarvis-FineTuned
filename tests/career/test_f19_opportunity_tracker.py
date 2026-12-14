"""F19 tests: Opportunity tracker, 13-stage pipeline & TestRound integration."""

from __future__ import annotations

import importlib
import json
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.agents.planner import PlannerStore
from openjarvis.career.tracker import PIPELINE_STAGES, CareerTrackerStore
from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig, SchedulerConfig, SecurityConfig
from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolCall
from openjarvis.scheduler.scheduler import QuietHoursConfig, TaskScheduler
from openjarvis.scheduler.store import SchedulerStore
from openjarvis.security.audit import AuditLogger
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.capabilities import CapabilityPolicy
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.app import create_app
from openjarvis.tools._stubs import ToolExecutor
from openjarvis.tools.career_tools import (
    CareerListTool,
    CareerTrackTool,
)


def test_f19_pipeline_stages_and_manual_applied_enforcement(tmp_path: Path) -> None:
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    store = CareerTrackerStore(
        db_path=tmp_path / "career.db",
        scheduler_db_path=tmp_path / "scheduler.db",
        audit_logger=audit,
    )
    try:
        assert len(PIPELINE_STAGES) == 13
        assert PIPELINE_STAGES[0] == "Discovered"
        assert PIPELINE_STAGES[-1] == "Closed"

        # Agent cannot create directly in Applied or mark Applied.
        with pytest.raises(SecurityBlockError):
            store.create_opportunity(
                "Accenture",
                "ASE",
                status="Applied",
                actor="agent",
                user_confirmed=True,
            )

        opp = store.create_opportunity(
            "Accenture",
            "Associate Software Engineer",
            location="Bengaluru",
            eligibility="B.Tech CSE/IT >= 7.0 CGPA",
            graduation_year=2027,
            link="https://careers.accenture.com/jobs/123/",
            source="campus_portal",
        )
        stages = (
            "Interested",
            "Preparing",
            "Awaiting approval",
            "Ready to submit",
        )
        for stage in stages:
            opp = store.transition_status(opp.id, stage, actor="agent")
            assert opp.status == stage

        # Agent blocked on Applied -> audited in Merkle chain.
        with pytest.raises(SecurityBlockError):
            store.transition_status(
                opp.id, "Applied", actor="agent", user_confirmed=False
            )
        with pytest.raises(SecurityBlockError):
            store.transition_status(
                opp.id, "Applied", actor="user", user_confirmed=False
            )

        assert audit.verify_chain() == (True, None)
        events = audit.get_audit_events(limit=20)
        assert any(ev.reason == "manual_applied_required" for ev in events)

        # User explicit action succeeds.
        opp = store.transition_status(
            opp.id, "Applied", actor="user", user_confirmed=True
        )
        assert opp.status == "Applied"
        assert opp.applied_by == "user"
        assert opp.applied_at is not None

        for stage in (
            "Assessment pending",
            "Interview scheduled",
            "Shortlisted",
            "Selected",
            "Rejected",
            "Withdrawn",
            "Closed",
        ):
            opp = store.transition_status(opp.id, stage, actor="user")
            assert opp.status == stage
    finally:
        store.close()
        audit.close()


def test_f19_duplicate_warning_and_fts_search(tmp_path: Path) -> None:
    store = CareerTrackerStore(
        db_path=tmp_path / "career.db",
        scheduler_db_path=tmp_path / "scheduler.db",
    )
    try:
        first = store.create_opportunity(
            "Honeywell",
            "Software Engineer",
            location="Hyderabad",
            link="https://careers.honeywell.com/jobs/42/",
            notes="Spring Boot Java backend track",
        )
        assert first.duplicate_warnings == []

        # Duplicate by normalized company + role AND link.
        dup_both = store.create_opportunity(
            "  honeywell ",
            "software engineer",
            link="http://www.careers.honeywell.com/jobs/42",
        )
        assert len(dup_both.duplicate_warnings) == 1
        assert dup_both.duplicate_warnings[0]["reason"] == "company_role_and_link"
        assert dup_both.duplicate_warnings[0]["existing_id"] == first.id

        # Duplicate by link alone on slightly renamed role.
        dup_link = store.create_opportunity(
            "Honeywell Technology",
            "Backend Developer",
            link="https://careers.honeywell.com/jobs/42",
        )
        assert any(w["existing_id"] == first.id for w in dup_link.duplicate_warnings)

        found = store.search_opportunities("Spring")
        assert any(o.id == first.id for o in found)
    finally:
        store.close()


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


def test_f19_test_round_auto_tasks_quiet_hours_and_briefing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t_store = SchedulerStore(db_path=str(tmp_path / "scheduler.db"))
    scheduler = TaskScheduler(
        store=t_store,
        quiet_hours=QuietHoursConfig(enabled=True, start="22:00", end="07:00"),
    )
    tracker = CareerTrackerStore(db_path=tmp_path / "career.db", scheduler=scheduler)
    planner = PlannerStore(db_path=tmp_path / "planner.db")
    try:
        now = datetime.now(timezone.utc).replace(
            hour=10, minute=0, second=0, microsecond=0
        )
        _freeze_utc_now(
            monkeypatch,
            now,
            "openjarvis.scheduler.scheduler.datetime",
            "openjarvis.career.tracker.datetime",
            "openjarvis.agents.planner.datetime",
        )
        deadline = (now + timedelta(days=3)).replace(hour=0, minute=0).isoformat()
        opp = tracker.create_opportunity(
            "Accenture",
            "SDE Intern",
            deadline_at=deadline,
            link="https://accenture.example/sde",
        )
        assert opp.deadline_task_id

        # 00:00 UTC test -> 2h reminder at 22:00 UTC hits 22:00-07:00 quiet hours.
        test_time = (now + timedelta(days=2)).replace(hour=0, minute=0).isoformat()
        rnd = tracker.add_test_round(
            opp.id,
            "Round 1 Cognitive & Coding",
            scheduled_at=test_time,
            mode="online",
            sections=[
                "pseudocode",
                "networking",
                "coding",
                "communication",
                "interview",
            ],
            syllabus_link="https://accenture.example/syllabus",
        )
        assert rnd.task_id
        assert rnd.sections == [
            "pseudocode",
            "networking",
            "coding",
            "communication",
            "interview",
        ]

        reminders = t_store.list_reminders(task_id=rnd.task_id)
        offsets = {r["offset_label"] for r in reminders}
        assert offsets.issubset({"7d", "1d", "2h"})
        assert "1d" in offsets and "2h" in offsets
        # Non-urgent 2h reminder at 22:00 defers deliver_after to 07:00.
        rem_2h = next(r for r in reminders if r["offset_label"] == "2h")
        rem_2h_trigger = datetime.fromisoformat(rem_2h["remind_at"])
        dispatched = scheduler.evaluate_reminders(now=rem_2h_trigger)
        assert any(
            d["reminder_id"] == rem_2h["id"] and d["status"] == "deferred"
            for d in dispatched
        )
        updated_2h = next(
            r
            for r in t_store.list_reminders(task_id=rnd.task_id)
            if r["id"] == rem_2h["id"]
        )
        rem_2h_dt = datetime.fromisoformat(updated_2h["deliver_after"])
        assert rem_2h_dt.hour == 7

        briefing = planner.build_grounded_briefing(
            target_date=now.date(),
            scheduler_store=t_store,
        )
        assert any(
            item.source_type == "test_round" and item.source_id == rnd.task_id
            for item in briefing.upcoming_tests
        )
        assert any(
            item.source_id == opp.deadline_task_id for item in briefing.deadlines_7d
        )
    finally:
        planner.close()
        tracker.close()
        t_store.close()


def test_f19_routes_cli_and_tools_with_kill_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = JarvisConfig(
        security=SecurityConfig(audit_log_path=str(tmp_path / "app_audit.db")),
        scheduler=SchedulerConfig(quiet_hours_enabled=True),
    )
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    mock_engine = MagicMock()
    mock_engine.engine_id = "local"
    mock_engine.is_cloud = False
    mock_engine.health.return_value = True
    app = create_app(mock_engine, "qwen2.5:7b", config=cfg, audit_logger=audit)
    app.state.career_db_path = str(tmp_path / "career.db")
    app.state.scheduler_db_path = str(tmp_path / "scheduler.db")
    ks = KillSwitch(state_path=tmp_path / "kill_switch.json", audit_logger=audit)
    app.state.kill_switch = ks

    deadline_iso = (
        (datetime.now(timezone.utc) + timedelta(days=7))
        .replace(hour=12, minute=0, second=0, microsecond=0)
        .isoformat()
    )
    client = TestClient(app)
    res = client.post(
        "/v1/career/opportunities",
        json={
            "company": "Stripe",
            "role": "Backend Intern",
            "link": "https://stripe.com/jobs/1",
            "deadline_at": deadline_iso,
        },
    )
    assert res.status_code == 200
    opp_id = res.json()["opportunity"]["id"]

    # Agent status Applied -> 403
    blocked = client.patch(
        f"/v1/career/opportunities/{opp_id}/status",
        json={"status": "Applied", "actor": "agent", "user_confirmed": True},
    )
    assert blocked.status_code == 403

    # Manual user Applied -> 200
    ok = client.patch(
        f"/v1/career/opportunities/{opp_id}/status",
        json={"status": "Applied", "actor": "user", "user_confirmed": True},
    )
    assert ok.status_code == 200
    assert ok.json()["opportunity"]["status"] == "Applied"

    # Engage kill switch -> 423 Locked
    ks.engage(actor="user", reason="test halt")
    halted = client.post(
        f"/v1/career/opportunities/{opp_id}/rounds",
        json={"round_name": "OA", "sections": ["coding"]},
    )
    assert halted.status_code == 423
    ks.release(actor="user", confirm=True)

    # Built-in agent tools enforce executor + manual Applied guard.
    import openjarvis.tools.career_tools as _career_tools_mod

    if not ToolRegistry.contains("career_list"):
        importlib.reload(_career_tools_mod)
    assert ToolRegistry.contains("career_list")
    assert ToolRegistry.contains("career_track")
    track_tool = CareerTrackTool()
    track_tool._db_path = str(tmp_path / "career_tools.db")
    list_tool = CareerListTool()
    list_tool._db_path = str(tmp_path / "career_tools.db")

    policy = CapabilityPolicy(default_deny=True)
    policy.grant("agent:f19", "memory:read")
    policy.grant("agent:f19", "memory:write")
    policy.grant("agent:f19", "schedule:create")
    executor = ToolExecutor(
        [list_tool, track_tool],
        capability_policy=policy,
        agent_id="agent:f19",
        interactive=False,
    )
    created = executor.execute(
        ToolCall(
            id="c1",
            name="career_track",
            arguments=json.dumps(
                {"action": "create", "company": "Zoho", "role": "Java Dev"}
            ),
        )
    )
    assert created.success is True
    created_id = json.loads(created.content)["id"]
    denied_applied = executor.execute(
        ToolCall(
            id="c2",
            name="career_track",
            arguments=json.dumps(
                {
                    "action": "status",
                    "opportunity_id": created_id,
                    "status": "Applied",
                }
            ),
        )
    )
    assert denied_applied.success is False

    # CLI smoke test
    monkeypatch.setattr(
        "openjarvis.cli.career_cmd._open_tracker",
        lambda: CareerTrackerStore(
            db_path=tmp_path / "cli_career.db",
            scheduler_db_path=tmp_path / "cli_sched.db",
        ),
    )
    runner = CliRunner()
    cli_add = runner.invoke(
        cli, ["career", "add", "Atlassian", "SDE-1", "--link", "https://atl.dev/1"]
    )
    assert cli_add.exit_code == 0, cli_add.output
    cli_list = runner.invoke(cli, ["career", "list", "--json-output"])
    assert cli_list.exit_code == 0
    assert "Atlassian" in cli_list.output
    audit.close()
