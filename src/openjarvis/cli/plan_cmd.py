"""``jarvis plan`` — free-slot map, today planner, briefing & evening check-in."""

from __future__ import annotations

import json
from typing import Optional

import click
from rich.console import Console
from rich.table import Table

from openjarvis.agents.planner import PlannerStore
from openjarvis.core.config import DEFAULT_CONFIG_DIR, load_config
from openjarvis.scheduler.store import SchedulerStore


def _open_stores() -> tuple[PlannerStore, SchedulerStore]:
    cfg = load_config()
    sched_db = getattr(getattr(cfg, "scheduler", None), "db_path", "") or str(
        DEFAULT_CONFIG_DIR / "scheduler.db"
    )
    return PlannerStore(), SchedulerStore(sched_db)


def _open_dsa_if_present():
    from openjarvis.learning.dsa_engine import DSAEngine

    dsa_db = DEFAULT_CONFIG_DIR / "dsa.db"
    return DSAEngine(dsa_db) if dsa_db.exists() else None


@click.group()
def plan() -> None:
    """Weekly free-slot map, today planner, grounded briefing, and evening check-in."""


@plan.command("add-slot")
@click.argument("weekday")
@click.argument("start_time")
@click.argument("end_time")
@click.option("--type", "slot_type", default="class_gap")
@click.option("--label", default="")
def plan_add_slot(
    weekday: str, start_time: str, end_time: str, slot_type: str, label: str
) -> None:
    """Register a recurring free slot (e.g. `jarvis plan add-slot mon 17:00 18:30`)."""
    console = Console()
    p_store, s_store = _open_stores()
    try:
        slot = p_store.add_free_slot(
            weekday, start_time, end_time, slot_type=slot_type, label=label
        )
        console.print(
            f"[green]Added slot {slot.id}:[/green] {slot.label} "
            f"({slot.capacity_minutes} min, {slot.slot_type})"
        )
    finally:
        p_store.close()
        s_store.close()


@plan.command("slots")
def plan_list_slots() -> None:
    """List configured weekly free slots."""
    console = Console()
    p_store, s_store = _open_stores()
    try:
        slots = p_store.list_free_slots()
        if not slots:
            console.print("[dim]No free slots configured.[/dim]")
            return
        table = Table(title="Weekly Free Slots")
        table.add_column("ID", style="cyan")
        table.add_column("Day")
        table.add_column("Window")
        table.add_column("Type")
        table.add_column("Mins")
        table.add_column("Label")
        for s in slots:
            table.add_row(
                s.id,
                str(s.weekday),
                f"{s.start_time}-{s.end_time}",
                s.slot_type,
                str(s.capacity_minutes),
                s.label,
            )
        console.print(table)
    finally:
        p_store.close()
        s_store.close()


@plan.command("today")
@click.option("--date", "plan_date", default=None, help="ISO date YYYY-MM-DD.")
@click.option("--json-output", "--json", is_flag=True, default=False)
def plan_today(plan_date: Optional[str], json_output: bool) -> None:
    """Generate today's duration-fitted daily plan."""
    console = Console()
    p_store, s_store = _open_stores()
    dsa = _open_dsa_if_present()
    try:
        daily = p_store.build_daily_plan(
            plan_date, scheduler_store=s_store, dsa_engine=dsa
        )
        if json_output:
            console.print_json(json.dumps(daily.to_dict()))
            return
        if not daily.blocks:
            console.print("[yellow]No blocks scheduled for available slots.[/yellow]")
            return
        table = Table(title=f"Today Plan ({daily.plan_date})")
        table.add_column("Window")
        table.add_column("Kind")
        table.add_column("Title")
        table.add_column("Mins")
        table.add_column("Source")
        for b in daily.blocks:
            table.add_row(
                f"{b.start_time}-{b.end_time}",
                b.block_kind,
                b.title,
                str(b.estimated_minutes),
                f"{b.source_type}:{b.source_id}",
            )
        console.print(table)
    finally:
        if dsa is not None:
            dsa.close()
        p_store.close()
        s_store.close()


@plan.command("briefing")
@click.option("--date", "briefing_date", default=None, help="ISO date YYYY-MM-DD.")
@click.option("--json-output", "--json", is_flag=True, default=False)
def plan_briefing(briefing_date: Optional[str], json_output: bool) -> None:
    """Print the grounded daily briefing (zero fabricated items)."""
    console = Console()
    p_store, s_store = _open_stores()
    dsa = _open_dsa_if_present()
    try:
        briefing = p_store.build_grounded_briefing(
            briefing_date, scheduler_store=s_store, dsa_engine=dsa
        )
        if json_output:
            console.print_json(json.dumps(briefing.to_dict()))
            return
        console.print(briefing.summary_text)
    finally:
        if dsa is not None:
            dsa.close()
        p_store.close()
        s_store.close()


@plan.command("checkin")
@click.option("--date", "checkin_date", default=None, help="ISO date YYYY-MM-DD.")
@click.option("--done", "done_csv", default="", help="Comma-separated done task IDs.")
@click.option(
    "--not-done",
    "not_done_csv",
    default="",
    help="Comma-separated task IDs to roll forward.",
)
@click.option("--notes", default="", help="Check-in notes.")
@click.option("--json-output", "--json", is_flag=True, default=False)
def plan_checkin(
    checkin_date: Optional[str],
    done_csv: str,
    not_done_csv: str,
    notes: str,
    json_output: bool,
) -> None:
    """2-minute evening check-in: mark done and roll unfinished tasks forward."""
    console = Console()
    p_store, s_store = _open_stores()
    try:
        done_ids = [x.strip() for x in done_csv.split(",") if x.strip()]
        not_done_ids = [x.strip() for x in not_done_csv.split(",") if x.strip()]
        res = p_store.evening_checkin(
            checkin_date,
            done_ids=done_ids,
            not_done_ids=not_done_ids,
            scheduler_store=s_store,
            notes=notes,
        )
        if json_output:
            console.print_json(json.dumps(res.to_dict()))
            return
        console.print(
            f"[green]Check-in recorded ({res.checkin_date}):[/green] "
            f"done={len(res.done_ids)}, rolled_over={len(res.rolled_over_ids)}"
        )
    finally:
        p_store.close()
        s_store.close()


__all__ = ["plan"]
