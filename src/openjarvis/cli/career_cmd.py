"""``jarvis career`` — F19–F21 Career tracker, master resume & tailoring CLI."""

from __future__ import annotations

import json
from typing import List, Optional

import click
from rich.console import Console
from rich.table import Table

from openjarvis.career.tracker import PIPELINE_STAGES, CareerTrackerStore
from openjarvis.security.boundary import SecurityBlockError


def _open_tracker() -> CareerTrackerStore:
    return CareerTrackerStore()


@click.group()
def career() -> None:
    """Career tracker, master resume, JD analysis & truthful tailoring."""


@career.command("add")
@click.argument("company")
@click.argument("role")
@click.option("--location", default="")
@click.option("--eligibility", default="")
@click.option("--grad-year", type=int, default=None)
@click.option("--deadline", "deadline_at", default=None)
@click.option("--link", default="")
@click.option("--source", default="manual")
@click.option(
    "--status",
    default="Discovered",
    type=click.Choice(PIPELINE_STAGES, case_sensitive=False),
)
@click.option("--notes", default="")
@click.option("--confirm-applied", is_flag=True, default=False)
def career_add(
    company: str,
    role: str,
    location: str,
    eligibility: str,
    grad_year: Optional[int],
    deadline_at: Optional[str],
    link: str,
    source: str,
    status: str,
    notes: str,
    confirm_applied: bool,
) -> None:
    """Track a new opportunity and auto-schedule deadline reminders."""
    console = Console()
    store = _open_tracker()
    try:
        opp = store.create_opportunity(
            company,
            role,
            location=location,
            eligibility=eligibility,
            graduation_year=grad_year,
            deadline_at=deadline_at,
            link=link,
            source=source,
            status=status,
            notes=notes,
            actor="user",
            user_confirmed=confirm_applied,
        )
        console.print(
            f"[green]Added {opp.id}:[/green] {opp.company} — {opp.role} [{opp.status}]"
        )
        if opp.duplicate_warnings:
            for w in opp.duplicate_warnings:
                console.print(
                    f"[yellow]Duplicate warning ({w['reason']}):[/yellow] "
                    f"matches {w['existing_id']}"
                )
    except SecurityBlockError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("list")
@click.option("--status", default=None)
@click.option("--json-output", "as_json", is_flag=True, default=False)
def career_list(status: Optional[str], as_json: bool) -> None:
    """List tracked opportunities."""
    console = Console()
    store = _open_tracker()
    try:
        opps = store.list_opportunities(status=status)
        if as_json:
            click.echo(json.dumps([o.to_dict() for o in opps], indent=2))
            return
        table = Table(title="Tracked Opportunities")
        table.add_column("ID")
        table.add_column("Company")
        table.add_column("Role")
        table.add_column("Status")
        table.add_column("Deadline")
        for o in opps:
            table.add_row(o.id, o.company, o.role, o.status, o.deadline_at or "-")
        console.print(table)
    finally:
        store.close()


@career.command("search")
@click.argument("query")
def career_search(query: str) -> None:
    """Search opportunities using FTS5."""
    store = _open_tracker()
    try:
        opps = store.search_opportunities(query)
        click.echo(json.dumps([o.to_dict() for o in opps], indent=2))
    finally:
        store.close()


@career.command("status")
@click.argument("opp_id")
@click.argument("new_status", type=click.Choice(PIPELINE_STAGES, case_sensitive=False))
@click.option(
    "--confirm-applied",
    is_flag=True,
    default=False,
    help="Required explicit confirmation when marking status as Applied.",
)
@click.option("--notes", default=None)
def career_status(
    opp_id: str, new_status: str, confirm_applied: bool, notes: Optional[str]
) -> None:
    """Transition an opportunity pipeline status."""
    console = Console()
    store = _open_tracker()
    try:
        opp = store.transition_status(
            opp_id,
            new_status,
            actor="user",
            user_confirmed=confirm_applied,
            notes=notes,
        )
        console.print(f"[green]{opp.id} -> {opp.status}[/green]")
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("add-round")
@click.argument("opp_id")
@click.argument("round_name")
@click.option("--at", "scheduled_at", default=None)
@click.option("--mode", default="online")
@click.option("--section", "sections", multiple=True)
@click.option("--syllabus", "syllabus_link", default="")
@click.option("--notes", default="")
def career_add_round(
    opp_id: str,
    round_name: str,
    scheduled_at: Optional[str],
    mode: str,
    sections: tuple[str, ...],
    syllabus_link: str,
    notes: str,
) -> None:
    """Add an assessment or interview round to an opportunity."""
    console = Console()
    store = _open_tracker()
    try:
        sec_list: List[str] = list(sections)
        rnd = store.add_test_round(
            opp_id,
            round_name,
            scheduled_at=scheduled_at,
            mode=mode,
            sections=sec_list,
            syllabus_link=syllabus_link,
            notes=notes,
        )
        console.print(
            f"[green]Added round {rnd.id}:[/green] {rnd.round_name} ({rnd.mode}) "
            f"sections={','.join(rnd.sections) or '-'}"
        )
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("rounds")
@click.argument("opp_id", required=False)
def career_rounds(opp_id: Optional[str]) -> None:
    """List scheduled test/interview rounds."""
    store = _open_tracker()
    try:
        items = store.list_test_rounds(opportunity_id=opp_id)
        click.echo(json.dumps([r.to_dict() for r in items], indent=2))
    finally:
        store.close()
