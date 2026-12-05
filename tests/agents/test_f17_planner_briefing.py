"""F17 tests: FreeSlot map, Today Planner, Grounded Briefing & Check-in."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.agents.planner import PlannerStore
from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig
from openjarvis.memory.pending import PendingMemoryStore
from openjarvis.scheduler.scheduler import TaskScheduler
from openjarvis.scheduler.store import SchedulerStore
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.digest_routes import create_digest_router
from openjarvis.tools.approval_store import ApprovalStore


@dataclass
class _StubRevision:
    id: str
    problem_id: str
    problem_name: str
    interval_day: int
    due_date: str
    estimated_minutes: int = 25


class _StubDSAEngine:
    def __init__(self, revs: dict[str, list[_StubRevision]]) -> None:
        self._revs = revs

    def get_due_revisions(self, *, as_of_date: date | str | None = None):
        key = (
            as_of_date.isoformat() if isinstance(as_of_date, date) else str(as_of_date)
        )
        return list(self._revs.get(key, []))

    def weak_patterns(self, *, limit: int = 1):
        return [{"pattern": "trees", "sample_problem_id": "prob_tree_1"}][:limit]


def test_empty_briefing_has_zero_fabricated_items(tmp_path: Path) -> None:
    planner = PlannerStore(tmp_path / "planner.db")
    sched = SchedulerStore(tmp_path / "sched.db")
    try:
        briefing = planner.build_grounded_briefing(
            date(2026, 6, 1), scheduler_store=sched
        )
        assert briefing.all_items() == []
        assert briefing.verify_grounded() is True
        assert "No scheduled items found" in briefing.summary_text
    finally:
        planner.close()
        sched.close()


def test_short_gap_receives_small_task_without_overflow(tmp_path: Path) -> None:
    planner = PlannerStore(tmp_path / "planner.db")
    sched_store = SchedulerStore(tmp_path / "sched.db")
    sched = TaskScheduler(sched_store)
    try:
        mon = date(2026, 6, 1)  # Monday (weekday=0)
        planner.add_free_slot(
            0, "10:15", "10:35", slot_type="class_gap", label="20m Class Gap"
        )
        planner.add_free_slot(
            0, "17:00", "18:30", slot_type="evening", label="90m Evening Block"
        )

        big = sched.create_deadline_task(
            "Full System Design Mock",
            deadline_at="2026-06-01T18:00:00Z",
            estimated_minutes=60,
            priority=3,
            now=datetime(2026, 6, 1, 7, 0, tzinfo=timezone.utc),
        )
        small = sched.create_deadline_task(
            "Send recruiter follow-up",
            deadline_at="2026-06-01T12:00:00Z",
            source_type="followup",
            source_id="hr_1",
            estimated_minutes=15,
            priority=2,
            now=datetime(2026, 6, 1, 7, 0, tzinfo=timezone.utc),
        )

        plan = planner.build_daily_plan(mon, scheduler_store=sched_store)
        by_slot_id = {}
        for blk in plan.blocks:
            by_slot_id.setdefault(blk.slot_label, []).append(blk)

        gap_titles = [b.title for b in by_slot_id["20m Class Gap"]]
        eve_titles = [b.title for b in by_slot_id["90m Evening Block"]]
        assert gap_titles == ["Send recruiter follow-up"]
        assert big.title in eve_titles
        assert small.id in {b.source_id for b in plan.blocks}
        assert plan.total_planned_minutes <= 110
    finally:
        planner.close()
        sched_store.close()


def test_three_day_fixture_week_plan_briefing_and_evening_rollover(
    tmp_path: Path,
) -> None:
    planner = PlannerStore(tmp_path / "planner.db")
    sched_store = SchedulerStore(tmp_path / "sched.db")
    pending_mem = PendingMemoryStore(tmp_path / "pending.db")
    app_store = ApprovalStore(db_path=str(tmp_path / "approvals.db"))
    sched = TaskScheduler(sched_store)
    try:
        # 3-day fixture week: Mon Jun 1, Tue Jun 2, Wed Jun 3 2026
        day1, day2, day3 = date(2026, 6, 1), date(2026, 6, 2), date(2026, 6, 3)
        planner.add_free_slot("mon", "17:00", "18:30", slot_type="evening")
        planner.add_free_slot("tue", "17:00", "18:30", slot_type="evening")
        planner.add_free_slot("wed", "09:00", "10:00", slot_type="weekend")

        anchor = datetime(2026, 6, 1, 7, 0, tzinfo=timezone.utc)
        t_daily = sched.create_deadline_task(
            "Daily Array Warmup",
            deadline_at="2026-06-01T18:00:00Z",
            recurrence_spec="daily",
            source_type="dsa",
            source_id="warmup",
            estimated_minutes=20,
            priority=3,
            now=anchor,
        )
        t_unfinished = sched.create_deadline_task(
            "Tailor Google SWE Resume",
            deadline_at="2026-06-01T21:00:00Z",
            source_type="opportunity",
            source_id="opp_google",
            estimated_minutes=30,
            priority=3,
            now=anchor,
        )
        t_test = sched.create_deadline_task(
            "Stripe OA Assessment",
            deadline_at="2026-06-05T16:00:00Z",
            source_type="test_round",
            source_id="round_stripe",
            estimated_minutes=45,
            now=anchor,
        )
        t_followup = sched.create_deadline_task(
            "Follow up with AWS recruiter",
            deadline_at="2026-06-03T15:00:00Z",
            source_type="followup",
            source_id="rec_aws",
            estimated_minutes=15,
            now=anchor,
        )

        pm = pending_mem.stage("Email mentions referral deadline", source="email:alum")
        act = app_store.queue_action(
            action_type="channel_send",
            description="Send availability reply",
            payload={"channel": "email", "to": "hr@acme.test"},
            permission_key="channel_send:hr",
            tier="high",
            target="hr@acme.test",
        )

        dsa_stub = _StubDSAEngine(
            {
                day1.isoformat(): [
                    _StubRevision(
                        "rev_1", "p1", "Invert Binary Tree", 1, day1.isoformat()
                    )
                ]
            }
        )

        # Day 1 Morning Briefing & Plan
        b1 = planner.build_grounded_briefing(
            day1,
            scheduler_store=sched_store,
            dsa_engine=dsa_stub,
            pending_memory_store=pending_mem,
            approval_store=app_store,
        )
        assert b1.verify_grounded() is True
        all_ids = {item.source_id for item in b1.all_items()}
        assert {
            t_daily.id,
            t_unfinished.id,
            t_test.id,
            t_followup.id,
            "rev_1",
            pm.id,
            act.id,
        }.issubset(all_ids)

        p1 = planner.build_daily_plan(
            day1,
            scheduler_store=sched_store,
            dsa_engine=dsa_stub,
            pending_memory_store=pending_mem,
        )
        assert p1.total_planned_minutes <= 90
        assert any(b.source_id == "rev_1" for b in p1.blocks)

        # Day 1 Evening Check-in: mark daily done, roll unfinished forward
        chk = planner.evening_checkin(
            day1,
            done_ids=[t_daily.id],
            not_done_ids=[t_unfinished.id],
            scheduler_store=sched_store,
            notes="Good progress",
        )
        assert chk.done_ids == [t_daily.id]
        assert t_unfinished.id in chk.rolled_over_ids
        assert len(chk.spawned_recurring_ids) == 1

        # Verify no duplicates were created and unfinished deadline shifted to Day 2
        rolled = sched_store.get_todo_task(t_unfinished.id)
        assert rolled is not None
        assert rolled["rollover_count"] == 1
        assert rolled["deadline_at"].startswith(day2.isoformat())
        same_title = [
            t
            for t in sched_store.list_todo_tasks()
            if t["title"] == "Tailor Google SWE Resume"
        ]
        assert len(same_title) == 1

        # Day 2 Plan sees both rolled-over task + Day 2 recurring instance
        p2 = planner.build_daily_plan(day2, scheduler_store=sched_store)
        p2_ids = {b.source_id for b in p2.blocks}
        assert t_unfinished.id in p2_ids
        assert chk.spawned_recurring_ids[0] in p2_ids

        # Day 3 Briefing includes follow-up and test
        b3 = planner.build_grounded_briefing(day3, scheduler_store=sched_store)
        assert b3.verify_grounded() is True
        assert any(i.source_id == t_followup.id for i in b3.followups)
        assert any(i.source_id == t_test.id for i in b3.upcoming_tests)
    finally:
        app_store.close()
        pending_mem.close()
        planner.close()
        sched_store.close()


def test_f17_cli_and_server_routes_with_kill_switch(tmp_path: Path) -> None:
    cfg = JarvisConfig()
    cfg.scheduler.db_path = str(tmp_path / "sched.db")
    ks = KillSwitch(state_path=tmp_path / "ks.json")

    sched_store = SchedulerStore(cfg.scheduler.db_path)
    sched = TaskScheduler(sched_store)
    t1 = sched.create_deadline_task(
        "API Planned Task",
        deadline_at="2026-06-08T17:00:00Z",
        estimated_minutes=25,
        now=datetime(2026, 6, 8, 7, 0, tzinfo=timezone.utc),
    )
    sched_store.close()

    app = FastAPI()
    app.include_router(
        create_digest_router(
            db_path=str(tmp_path / "digest.db"),
            planner_db_path=str(tmp_path / "planner.db"),
        )
    )
    client = TestClient(app)

    with (
        patch("openjarvis.server.digest_routes.load_config", return_value=cfg),
        patch("openjarvis.security.kill_switch.get_kill_switch", return_value=ks),
    ):
        r_slot = client.post(
            "/api/digest/slots",
            json={
                "weekday": "mon",
                "start_time": "17:00",
                "end_time": "18:30",
                "slot_type": "evening",
            },
        )
        assert r_slot.status_code == 200
        slot_id = r_slot.json()["slot"]["id"]

        r_plan = client.get("/api/digest/plan?date=2026-06-08")
        assert r_plan.status_code == 200
        assert any(b["source_id"] == t1.id for b in r_plan.json()["blocks"])

        r_brief = client.get("/api/digest/briefing?date=2026-06-08")
        assert r_brief.status_code == 200
        assert r_brief.json()["grounded"] is True

        r_chk = client.post(
            "/api/digest/checkin",
            json={"checkin_date": "2026-06-08", "done_ids": [t1.id]},
        )
        assert r_chk.status_code == 200
        assert t1.id in r_chk.json()["done_ids"]

        ks.engage("stop")
        r_ks = client.post(
            "/api/digest/checkin",
            json={"checkin_date": "2026-06-08", "done_ids": []},
        )
        assert r_ks.status_code == 423
        ks.release("tester", confirm=True)

        r_del = client.delete(f"/api/digest/slots/{slot_id}")
        assert r_del.status_code == 200

    # CLI check
    with patch(
        "openjarvis.cli.plan_cmd._open_stores",
        side_effect=lambda: (
            PlannerStore(tmp_path / "cli_planner.db"),
            SchedulerStore(cfg.scheduler.db_path),
        ),
    ):
        r1 = CliRunner().invoke(
            cli, ["plan", "add-slot", "tue", "17:00", "18:00", "--type", "evening"]
        )
        assert r1.exit_code == 0
        r2 = CliRunner().invoke(
            cli, ["plan", "briefing", "--date", "2026-06-09", "--json"]
        )
        assert r2.exit_code == 0
        assert json.loads(r2.output)["grounded"] is True
