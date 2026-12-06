"""F18 tests: DSA problem log, 1/3/7/21 spaced revisions, rollover, drills & metrics."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.agents.planner import PlannerStore
from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig
from openjarvis.learning.dsa_engine import REVISION_INTERVAL_DAYS, DSAEngine
from openjarvis.security.audit import AuditLogger
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.app import create_app


class _DummyEngine:
    def generate(self, *args, **kwargs):
        return {"content": "ok"}


def test_spaced_revisions_1_3_7_21_and_hint_reset(tmp_path: Path) -> None:
    eng = DSAEngine(tmp_path / "dsa.db")
    try:
        start = date(2026, 6, 1)
        p1 = eng.log_problem(
            "Binary Tree Level Order",
            platform="leetcode",
            pattern="trees",
            brute_force="DFS collecting by depth list",
            final_idea="BFS queue level-by-level",
            mistakes="Forgot empty root guard",
            time_minutes=28,
            solved_without_help=True,
            logged_date=start,
        )
        due_day1 = eng.get_due_revisions(as_of_date=start + timedelta(days=1))
        assert [r.interval_day for r in due_day1] == [1]

        cur_date = start + timedelta(days=1)
        rev = due_day1[0]
        seen_stages = [rev.interval_day]
        for expected_next in REVISION_INTERVAL_DAYS[1:]:
            done_r, next_r = eng.complete_revision(
                rev.id,
                solved_without_help=True,
                time_minutes=15,
                done_date=cur_date,
            )
            assert done_r.status == "completed"
            assert next_r is not None
            assert next_r.interval_day == expected_next
            seen_stages.append(next_r.interval_day)
            cur_date = cur_date + timedelta(days=expected_next)
            rev = next_r
        assert seen_stages == [1, 3, 7, 21]

        # Day-21 solved cleanly completes full cycle (no further pending needed)
        done_21, after_21 = eng.complete_revision(
            rev.id, solved_without_help=True, time_minutes=12, done_date=cur_date
        )
        assert done_21.status == "completed"
        assert after_21 is None

        # Hint used resets back to Day-1 without creating duplicate pending reviews
        p2 = eng.log_problem(
            "Course Schedule",
            platform="leetcode",
            pattern="graphs",
            brute_force="Cycle check every node",
            final_idea="Kahn topological sort",
            mistakes="Missed disconnected components",
            time_minutes=40,
            solved_without_help=False,
            logged_date=start,
        )
        r_p2 = eng.get_due_revisions(as_of_date=start + timedelta(days=1))[0]
        _, repeat_r = eng.complete_revision(
            r_p2.id,
            solved_without_help=False,
            time_minutes=25,
            done_date=start + timedelta(days=1),
        )
        assert repeat_r is not None and repeat_r.interval_day == 1
        assert len(eng.list_revisions(problem_id=p2.id, status="pending")) == 1
        assert p1.id != p2.id
    finally:
        eng.close()


def test_missed_reviews_roll_forward_without_piling_up(tmp_path: Path) -> None:
    eng = DSAEngine(tmp_path / "dsa.db")
    try:
        eng.log_problem(
            "Valid Parentheses",
            platform="leetcode",
            pattern="stacks",
            brute_force="Repeated string replace",
            final_idea="Push expected closing bracket onto stack",
            time_minutes=15,
            solved_without_help=True,
            logged_date=date(2026, 6, 1),
        )
        # Due 2026-06-02; user checks on 2026-06-07 (missed 5 days)
        due = eng.get_due_revisions(as_of_date=date(2026, 6, 7))
        assert len(due) == 1
        assert due[0].due_date == "2026-06-07"
        assert due[0].rollover_count == 1
    finally:
        eng.close()


def test_weak_patterns_weekly_rate_drills_and_f17_integration(
    tmp_path: Path,
) -> None:
    eng = DSAEngine(tmp_path / "dsa.db")
    planner = PlannerStore(tmp_path / "planner.db")
    try:
        d0 = date(2026, 6, 1)
        eng.log_problem(
            "Two Sum",
            platform="leetcode",
            pattern="arrays",
            brute_force="O(n^2) pairs",
            final_idea="Hash map complement lookup",
            time_minutes=12,
            solved_without_help=True,
            logged_date=d0,
        )
        eng.log_problem(
            "Lowest Common Ancestor",
            platform="leetcode",
            pattern="trees",
            brute_force="Path lists compare",
            final_idea="Recursive split check",
            mistakes="Null node return case",
            time_minutes=45,
            solved_without_help=False,
            logged_date=d0,
        )
        weak = eng.weak_patterns()
        assert weak[0]["pattern"] == "trees"

        # Complete revisions on Day 1 (1 hint-free, 1 with hint -> 50% rate)
        revs = eng.get_due_revisions(as_of_date=d0 + timedelta(days=1))
        by_pat = {r.pattern: r for r in revs}
        eng.complete_revision(
            by_pat["arrays"].id,
            solved_without_help=True,
            time_minutes=10,
            done_date=d0 + timedelta(days=1),
        )
        eng.complete_revision(
            by_pat["trees"].id,
            solved_without_help=False,
            time_minutes=30,
            done_date=d0 + timedelta(days=1),
        )
        rate = eng.weekly_hint_free_rate(as_of_date=d0 + timedelta(days=1))
        assert rate["total_resolves"] == 2
        assert rate["hint_free_resolves"] == 1
        assert rate["hint_free_percent"] == 50.0

        # Timed debugging drill
        drill = eng.start_debug_drill(target_minutes=15)
        assert drill.pattern == "trees"
        finished = eng.finish_debug_drill(
            drill.id, fixed_without_help=True, elapsed_minutes=11, notes="Clean"
        )
        assert finished.status == "passed"

        # F17 Today Planner integrates real DSAEngine revisions + weak-pattern drills
        d_next = d0 + timedelta(days=2)  # 2026-06-03 (due for trees repeat Day-1)
        planner.add_free_slot(d_next.weekday(), "17:00", "18:30", slot_type="evening")
        plan = planner.build_daily_plan(d_next, dsa_engine=eng)
        assert any(b.source_type == "dsa_revision" for b in plan.blocks)
        briefing = planner.build_grounded_briefing(d_next, dsa_engine=eng)
        assert briefing.verify_grounded() is True
        assert any(i.source_type == "dsa_revision" for i in briefing.today_tasks)
    finally:
        planner.close()
        eng.close()


def test_dsa_cli_and_api_routes_with_kill_switch(tmp_path: Path) -> None:
    db_path = tmp_path / "dsa.db"
    cfg = JarvisConfig()
    cfg.security.enabled = False
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)

    # CLI commands
    with patch(
        "openjarvis.cli.dsa_cmd._get_engine", side_effect=lambda: DSAEngine(db_path)
    ):
        r_log = CliRunner().invoke(
            cli,
            [
                "dsa",
                "log",
                "SQL Window Rank",
                "--platform",
                "leetcode",
                "--pattern",
                "sql",
                "--brute",
                "Self join",
                "--final",
                "DENSE_RANK() OVER",
                "--date",
                "2026-06-01",
            ],
        )
        assert r_log.exit_code == 0
        r_due = CliRunner().invoke(
            cli, ["dsa", "due", "--date", "2026-06-02", "--json"]
        )
        assert r_due.exit_code == 0
        due_items = json.loads(r_due.output)
        assert len(due_items) == 1
        r_res = CliRunner().invoke(
            cli,
            [
                "dsa",
                "resolve",
                due_items[0]["id"],
                "--minutes",
                "12",
                "--hint-free",
                "--date",
                "2026-06-02",
            ],
        )
        assert r_res.exit_code == 0
        r_stats = CliRunner().invoke(
            cli, ["dsa", "stats", "--date", "2026-06-02", "--json"]
        )
        assert r_stats.exit_code == 0
        assert (
            json.loads(r_stats.output)["weekly_hint_free"]["hint_free_percent"] == 100.0
        )

    # FastAPI endpoints + F12 KillSwitch 423
    app = create_app(
        _DummyEngine(), "test-model", config=cfg, audit_logger=audit, kill_switch=ks
    )
    app.state.dsa_db_path = str(db_path)
    client = TestClient(app)
    try:
        res_post = client.post(
            "/v1/dsa/problems",
            json={
                "name": "Debounce JS",
                "platform": "greatfrontend",
                "pattern": "javascript",
                "brute_force": "Flag reset",
                "final_idea": "clearTimeout + setTimeout wrapper",
                "logged_date": "2026-06-05",
            },
        )
        assert res_post.status_code == 200
        res_dash = client.get("/v1/dsa/dashboard?date=2026-06-05")
        assert res_dash.status_code == 200
        assert len(res_dash.json()["weak_patterns"]) >= 2

        ks.engage("stop")
        res_ks = client.post(
            "/v1/dsa/drills/start",
            json={"pattern": "javascript", "target_minutes": 15},
        )
        assert res_ks.status_code == 423
    finally:
        audit.close()
