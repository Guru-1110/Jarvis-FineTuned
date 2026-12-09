"""Tests for Phase 5 F26: Calendar read, conflict detection & F10 write gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from openjarvis.agents.planner import PlannerStore
from openjarvis.career.tracker import CareerTrackerStore
from openjarvis.cli import cli
from openjarvis.connectors.calendar_sync import CalendarManager
from openjarvis.scheduler.scheduler import TaskScheduler
from openjarvis.scheduler.store import SchedulerStore
from openjarvis.security.audit import AuditLogger
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitch, KillSwitchEngagedError
from openjarvis.security.taint import RunTaintState, run_taint_scope
from openjarvis.tools._stubs import ApprovalError
from openjarvis.tools.approval_store import ApprovalStore
from openjarvis.tools.comms_tools import CalendarCheckConflictsTool


class TestF26CalendarConflictsAndWriteGate:
    """F26: Overlap/TestRound/Deadline/FreeSlot clash detection & F10 writes."""

    def test_detect_conflicts_across_events_test_rounds_tasks_and_free_slots(
        self, tmp_path: Path
    ) -> None:
        mgr = CalendarManager(
            db_path=tmp_path / "calendar_sync.db",
            approval_db_path=tmp_path / "approvals.db",
            kill_switch=KillSwitch(state_path=tmp_path / "ks.json", auto_audit=False),
        )
        # 2026-12-21 is a Monday (weekday=0)
        mgr.upsert_event(
            event_id="ev-1",
            title="College Lab",
            start_at="2026-12-21T10:00:00Z",
            end_at="2026-12-21T11:30:00Z",
        )
        mgr.upsert_event(
            event_id="ev-2",
            title="Team Sync",
            start_at="2026-12-21T11:00:00Z",
            end_at="2026-12-21T12:00:00Z",
        )

        # Career TestRound overlapping ev-1 at 10:30 UTC
        tracker = CareerTrackerStore(
            db_path=str(tmp_path / "career.db"),
            scheduler_db_path=str(tmp_path / "sched.db"),
        )
        opp = tracker.create_opportunity("Acme", "SDE Intern")
        tracker.add_test_round(
            opp.id,
            "Technical Assessment",
            scheduled_at="2026-12-21T10:30:00+00:00",
            sections=["DSA"],
        )
        tracker.close()

        # TodoTask deadline window overlapping ev-2 at 11:45 UTC
        sched_store = SchedulerStore(str(tmp_path / "sched.db"))
        sched = TaskScheduler(sched_store)
        sched.create_deadline_task(
            "Submit Form",
            deadline_at="2026-12-21T11:45:00+00:00",
            estimated_minutes=30,
        )
        sched_store.close()

        # FreeSlot on Monday only in evening 17:00-18:30 -> morning events clash!
        planner = PlannerStore(db_path=str(tmp_path / "planner.db"))
        planner.add_free_slot(0, "17:00", "18:30", slot_type="evening", label="Evening")
        planner.close()

        conflicts = mgr.detect_conflicts(
            career_db_path=tmp_path / "career.db",
            scheduler_db_path=tmp_path / "sched.db",
            planner_db_path=tmp_path / "planner.db",
        )
        kinds = {c.conflict_type for c in conflicts}
        assert "event_overlap" in kinds
        assert "test_round_clash" in kinds
        assert "deadline_clash" in kinds
        assert "busy_hours_clash" in kinds
        mgr.close()

    def test_calendar_write_requires_f10_approval_and_blocks_tamper_taint_replay(
        self, tmp_path: Path
    ) -> None:
        ks = KillSwitch(state_path=tmp_path / "ks.json", auto_audit=False)
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        mgr = CalendarManager(
            db_path=tmp_path / "calendar_sync.db",
            approval_db_path=tmp_path / "approvals.db",
            audit_logger=audit,
            kill_switch=ks,
        )

        prop, action = mgr.queue_event_write(
            "calendar_create",
            title="Mock Interview",
            start_at="2026-12-22T15:00:00Z",
            end_at="2026-12-22T16:00:00Z",
        )
        assert prop.status == "pending_approval"

        # Unapproved fails
        with pytest.raises(ApprovalError):
            mgr.execute_approved_write(action.id)

        ap = ApprovalStore(
            str(tmp_path / "approvals.db"), audit_logger=audit, kill_switch=ks
        )
        try:
            ap.approve_action(action.id, actor="user")
        finally:
            ap.close()

        # Parameter tamper fails (N1)
        with pytest.raises(ApprovalError, match="hash mismatch"):
            mgr.execute_approved_write(
                action.id,
                payload_override={"start_at": "2026-12-23T09:00:00+00:00"},
            )

        # Tainted run fails (N2)
        with run_taint_scope(RunTaintState(run_id="t", tainted=True, sources=["web"])):
            with pytest.raises(SecurityBlockError):
                mgr.execute_approved_write(action.id)

        # Clean approved execution writes event once
        executed = mgr.execute_approved_write(action.id)
        assert executed.status == "executed"
        events = mgr.list_events()
        assert len(events) == 1
        assert events[0].title == "Mock Interview"

        # Replay fails (N1)
        with pytest.raises(ApprovalError, match="already been used"):
            mgr.execute_approved_write(action.id)

        # Kill switch blocks new write queue
        ks.engage(actor="user", reason="emergency stop")
        with pytest.raises(KillSwitchEngagedError):
            mgr.queue_event_write("calendar_accept", event_id="ev-x")

        assert audit.verify_chain() == (True, None)
        mgr.close()

    def test_calendar_tool_routes_and_cli(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("fastapi")
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from openjarvis.server.comms_routes import comms_router

        ks = KillSwitch(state_path=tmp_path / "ks.json", auto_audit=False)
        monkeypatch.setattr("openjarvis.security.kill_switch._DEFAULT_KILL_SWITCH", ks)
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "oj"))

        cal_db = tmp_path / "calendar_sync.db"
        mgr = CalendarManager(
            db_path=cal_db, approval_db_path=tmp_path / "ap.db", kill_switch=ks
        )
        mgr.upsert_event(
            event_id="e1",
            title="A",
            start_at="2026-12-24T09:00:00Z",
            end_at="2026-12-24T10:00:00Z",
        )
        mgr.upsert_event(
            event_id="e2",
            title="B",
            start_at="2026-12-24T09:30:00Z",
            end_at="2026-12-24T10:30:00Z",
        )
        mgr.close()

        tool = CalendarCheckConflictsTool()
        tool._db_path = str(cal_db)
        tool_res = tool.execute()
        assert tool_res.success is True
        assert len(json.loads(tool_res.content)) == 1

        app = FastAPI()
        app.include_router(comms_router)
        app.state.calendar_db_path = str(cal_db)
        app.state.approval_db_path = str(tmp_path / "ap.db")
        client = TestClient(app)

        conf = client.get("/v1/comms/calendar/conflicts")
        assert conf.status_code == 200
        assert len(conf.json()["conflicts"]) == 1

        q_res = client.post(
            "/v1/comms/calendar/writes",
            json={
                "action_type": "calendar_create",
                "title": "Study Block",
                "start_at": "2026-12-25T10:00:00Z",
            },
        )
        assert q_res.status_code == 200
        ap_id = q_res.json()["approval"]["id"]
        assert (
            client.post(
                f"/v1/comms/calendar/writes/{ap_id}/execute", json={}
            ).status_code
            == 403
        )

        cli_res = CliRunner().invoke(cli, ["calendar", "conflicts"])
        assert cli_res.exit_code == 0, cli_res.output
