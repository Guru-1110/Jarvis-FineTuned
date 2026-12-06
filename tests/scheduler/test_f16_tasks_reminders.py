"""F16 tests: deadline/recurring tasks, 7d/1d/2h reminders, quiet hours, CLI & API."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

from openjarvis.cli import cli
from openjarvis.core.config import JarvisConfig
from openjarvis.core.events import EventBus
from openjarvis.scheduler.scheduler import (
    SCHEDULER_REMINDER_DEFERRED,
    SCHEDULER_REMINDER_DUE,
    QuietHoursConfig,
    TaskScheduler,
)
from openjarvis.scheduler.store import SchedulerStore
from openjarvis.scheduler.tools import (
    CompleteDeadlineTaskTool,
    CreateDeadlineTaskTool,
    ListDeadlineTasksTool,
)
from openjarvis.security.audit import AuditLogger
from openjarvis.security.kill_switch import KillSwitch
from openjarvis.server.app import create_app


class _DummyEngine:
    def generate(self, *args, **kwargs):
        return {"content": "ok"}


def test_deadline_task_creates_7d_1d_2h_reminders_and_source_link(
    tmp_path: Path,
) -> None:
    store = SchedulerStore(tmp_path / "sched.db")
    sched = TaskScheduler(store)
    created_at = datetime(2026, 5, 1, 10, 0, tzinfo=timezone.utc)
    deadline = (created_at + timedelta(days=10)).isoformat()
    try:
        task = sched.create_deadline_task(
            "Submit Goldman Sachs OA",
            deadline_at=deadline,
            source_type="opportunity",
            source_id="opp_gs_1",
            priority=3,
            estimated_minutes=60,
            now=created_at,
        )
        assert task.source_type == "opportunity"
        assert task.source_id == "opp_gs_1"
        rems = sched.list_reminders(task_id=task.id)
        assert [r.offset_label for r in rems] == ["7d", "1d", "2h"]
        # Repeating evaluation before due time triggers zero reminders
        assert sched.evaluate_reminders(now=created_at) == []
    finally:
        store.close()


def test_quiet_hours_defers_non_urgent_and_allows_urgent(tmp_path: Path) -> None:
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    bus = EventBus(record_history=True)
    ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
    store = SchedulerStore(tmp_path / "sched.db")
    qh = QuietHoursConfig(enabled=True, start="22:00", end="07:00", timezone_name="UTC")
    sched = TaskScheduler(
        store, bus=bus, kill_switch=ks, quiet_hours=qh, audit_logger=audit
    )
    try:
        # Quiet hour: 01:30 UTC; task due at 03:00 -> 2h reminder @ 01:00
        due_time = datetime(2026, 5, 5, 3, 0, tzinfo=timezone.utc)
        created_early = datetime(2026, 5, 4, 12, 0, tzinfo=timezone.utc)
        t_normal = sched.create_deadline_task(
            "Revise Graph DP",
            deadline_at=due_time.isoformat(),
            urgent=False,
            reminder_offsets=("2h",),
            now=created_early,
        )
        t_urgent = sched.create_deadline_task(
            "Submit final interview confirmation",
            deadline_at=due_time.isoformat(),
            urgent=True,
            reminder_offsets=("2h",),
            now=created_early,
        )

        quiet_now = datetime(2026, 5, 5, 1, 30, tzinfo=timezone.utc)
        evs = sched.evaluate_reminders(now=quiet_now)
        by_task = {ev["task_id"]: ev for ev in evs}
        assert by_task[t_normal.id]["status"] == "deferred"
        assert by_task[t_normal.id]["deferred_until"] == "2026-05-05T07:00:00+00:00"
        assert by_task[t_urgent.id]["status"] == "sent"

        # Evaluating again during quiet hours does NOT send the deferred item
        assert sched.evaluate_reminders(now=quiet_now) == []

        # After quiet window ends at 07:05 UTC, deferred reminder fires once
        after_quiet = datetime(2026, 5, 5, 7, 5, tzinfo=timezone.utc)
        woken = sched.evaluate_reminders(now=after_quiet)
        assert len(woken) == 1
        assert woken[0]["task_id"] == t_normal.id
        assert woken[0]["status"] == "sent"

        # Never fires a second time
        assert sched.evaluate_reminders(now=after_quiet) == []

        bus_types = {ev.event_type for ev in bus.history}
        assert SCHEDULER_REMINDER_DEFERRED in bus_types
        assert SCHEDULER_REMINDER_DUE in bus_types
        assert audit.verify_chain() == (True, None)
    finally:
        store.close()
        audit.close()


def test_recurring_task_completion_spawns_next_and_cancels_old_reminders(
    tmp_path: Path,
) -> None:
    store = SchedulerStore(tmp_path / "sched.db")
    sched = TaskScheduler(store)
    t0 = datetime(2026, 5, 1, 9, 0, tzinfo=timezone.utc)
    d0 = (t0 + timedelta(days=2)).isoformat()
    try:
        task = sched.create_deadline_task(
            "Daily DSA re-solve",
            deadline_at=d0,
            recurrence_spec="daily",
            source_type="dsa",
            source_id="two_sum",
            now=t0,
        )
        done_item, next_item = sched.complete_deadline_task(task.id, now=t0)
        assert done_item.status == "done"
        assert next_item is not None
        assert next_item.parent_task_id == task.id
        assert next_item.deadline_at == (t0 + timedelta(days=3)).isoformat()
        old_rems = sched.list_reminders(task_id=task.id)
        assert all(r.status == "cancelled" for r in old_rems)
        new_rems = sched.list_reminders(task_id=next_item.id)
        assert len(new_rems) >= 1
    finally:
        store.close()


def test_kill_switch_halts_reminders_and_tools(tmp_path: Path) -> None:
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
    store = SchedulerStore(tmp_path / "sched.db")
    sched = TaskScheduler(store, kill_switch=ks, audit_logger=audit)
    base = datetime(2026, 5, 5, 12, 0, tzinfo=timezone.utc)
    try:
        sched.create_deadline_task(
            "Reminder task",
            deadline_at=(base + timedelta(hours=1)).isoformat(),
            reminder_offsets=("2h",),
            now=base,
        )
        t0 = time.monotonic()
        ks.engage("emergency stop")
        evs = sched.evaluate_reminders(now=base + timedelta(minutes=5))
        ticks = sched.tick(now=base + timedelta(minutes=5))
        assert time.monotonic() - t0 < 2.0
        assert evs == []
        assert ticks == 0

        # Direct MCP scheduler tool also honors F12 kill switch
        tool = CreateDeadlineTaskTool()
        tool._scheduler = sched
        with patch("openjarvis.security.kill_switch.get_kill_switch", return_value=ks):
            res = tool.execute(title="Should be blocked")
        assert res.success is False
        assert "kill switch" in res.content.lower()
    finally:
        store.close()
        audit.close()


def test_scheduler_tools_cli_and_api_f16(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "sched.db"
    cfg = JarvisConfig()
    cfg.security.enabled = False
    cfg.scheduler.db_path = str(db_path)
    cfg.scheduler.quiet_hours_enabled = False

    # Direct MCP tool round-trip
    store = SchedulerStore(db_path)
    sched = TaskScheduler(store, quiet_hours=QuietHoursConfig(enabled=False))
    CreateDeadlineTaskTool._scheduler = sched
    ListDeadlineTasksTool._scheduler = sched
    CompleteDeadlineTaskTool._scheduler = sched
    try:
        res = CreateDeadlineTaskTool().execute(
            title="Tool created task",
            deadline_at="2026-05-10T12:00:00Z",
            recurrence_spec="weekly",
            source_type="manual",
            source_id="src_1",
        )
        assert res.success is True
        created = json.loads(res.content)
        listed = ListDeadlineTasksTool().execute()
        assert listed.success is True
        assert any(t["id"] == created["id"] for t in json.loads(listed.content))
        done_res = CompleteDeadlineTaskTool().execute(task_id=created["id"])
        assert done_res.success is True
        assert json.loads(done_res.content)["next_task"] is not None
    finally:
        CreateDeadlineTaskTool._scheduler = None
        ListDeadlineTasksTool._scheduler = None
        CompleteDeadlineTaskTool._scheduler = None
        store.close()

    # CLI subcommands
    monkeypatch.setattr("openjarvis.core.config.load_config", lambda: cfg)
    res_cli = CliRunner().invoke(
        cli,
        [
            "scheduler",
            "add-task",
            "CLI deadline task",
            "--deadline",
            "2026-05-20T15:00:00Z",
            "--recurrence",
            "daily",
        ],
    )
    assert res_cli.exit_code == 0
    assert "CLI deadline task" in res_cli.output

    # FastAPI endpoints + kill switch 423
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    ks = KillSwitch(state_path=tmp_path / "ks.json", audit_logger=audit)
    app = create_app(
        _DummyEngine(), "test-model", config=cfg, audit_logger=audit, kill_switch=ks
    )
    client = TestClient(app)
    try:
        post_res = client.post(
            "/v1/scheduler/tasks",
            json={
                "title": "API Task",
                "deadline_at": "2026-06-01T10:00:00Z",
                "source_type": "opportunity",
                "source_id": "opp_api",
            },
        )
        assert post_res.status_code == 200
        api_task_id = post_res.json()["task"]["id"]

        get_res = client.get("/v1/scheduler/tasks")
        assert get_res.status_code == 200
        assert any(t["id"] == api_task_id for t in get_res.json()["tasks"])

        comp_res = client.post(f"/v1/scheduler/tasks/{api_task_id}/complete")
        assert comp_res.status_code == 200
        assert comp_res.json()["completed"]["status"] == "done"

        ks.engage("halt")
        blocked_res = client.post(
            "/v1/scheduler/tasks", json={"title": "Blocked by KS"}
        )
        assert blocked_res.status_code == 423
    finally:
        audit.close()
