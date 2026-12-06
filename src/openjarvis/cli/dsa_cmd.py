"""``jarvis dsa`` — F18 DSA problem log, spaced revisions, drills & stats."""

from __future__ import annotations

import json
from typing import Optional

import click
from rich.console import Console
from rich.table import Table

from openjarvis.learning.dsa_engine import DSAEngine


def _get_engine() -> DSAEngine:
    return DSAEngine()


@click.group()
def dsa() -> None:
    """DSA revision engine: problem log, 1/3/7/21 reviews & weak patterns."""


@dsa.command("log")
@click.argument("name")
@click.option("--platform", default="leetcode")
@click.option("--pattern", required=True)
@click.option("--brute", "brute_force", default="Brute force scan")
@click.option("--final", "final_idea", default="Optimal approach")
@click.option("--mistakes", default="")
@click.option("--minutes", "time_minutes", default=30, type=int)
@click.option("--hint-free/--hint", "solved_without_help", default=False)
@click.option("--date", "logged_date", default=None)
def dsa_log(
    name: str,
    platform: str,
    pattern: str,
    brute_force: str,
    final_idea: str,
    mistakes: str,
    time_minutes: int,
    solved_without_help: bool,
    logged_date: Optional[str],
) -> None:
    """Log a DSA problem and schedule its Day-1 blank re-solve."""
    console = Console()
    eng = _get_engine()
    try:
        prob = eng.log_problem(
            name,
            platform=platform,
            pattern=pattern,
            brute_force=brute_force,
            final_idea=final_idea,
            mistakes=mistakes,
            time_minutes=time_minutes,
            solved_without_help=solved_without_help,
            logged_date=logged_date,
        )
        console.print(f"[green]Logged {prob.id}:[/green] {prob.name} [{prob.pattern}]")
    finally:
        eng.close()


@dsa.command("due")
@click.option("--date", "as_of_date", default=None)
@click.option("--json-output", "--json", is_flag=True, default=False)
def dsa_due(as_of_date: Optional[str], json_output: bool) -> None:
    """Show due DSA spaced revisions (rolls missed reviews forward cleanly)."""
    console = Console()
    eng = _get_engine()
    try:
        revs = eng.get_due_revisions(as_of_date=as_of_date)
        if json_output:
            console.print_json(json.dumps([r.to_dict() for r in revs]))
            return
        if not revs:
            console.print("[dim]No DSA revisions due.[/dim]")
            return
        table = Table(title="Due DSA Revisions")
        table.add_column("ID", style="cyan")
        table.add_column("Problem")
        table.add_column("Pattern")
        table.add_column("Stage")
        table.add_column("Due")
        for r in revs:
            table.add_row(
                r.id, r.problem_name, r.pattern, f"Day {r.interval_day}", r.due_date
            )
        console.print(table)
    finally:
        eng.close()


@dsa.command("resolve")
@click.argument("revision_id")
@click.option("--minutes", "time_minutes", default=20, type=int)
@click.option("--hint-free/--hint", "solved_without_help", default=True)
@click.option("--mistakes", default="")
@click.option("--date", "done_date", default=None)
def dsa_resolve(
    revision_id: str,
    time_minutes: int,
    solved_without_help: bool,
    mistakes: str,
    done_date: Optional[str],
) -> None:
    """Complete a spaced revision and schedule the next interval."""
    console = Console()
    eng = _get_engine()
    try:
        done_rev, next_rev = eng.complete_revision(
            revision_id,
            solved_without_help=solved_without_help,
            time_minutes=time_minutes,
            mistakes=mistakes,
            done_date=done_date,
        )
        console.print(f"[green]Completed {done_rev.id}[/green]")
        if next_rev is not None:
            console.print(
                f"  Next: {next_rev.id} (Day {next_rev.interval_day}, "
                f"due {next_rev.due_date})"
            )
    finally:
        eng.close()


@dsa.command("stats")
@click.option("--date", "as_of_date", default=None)
@click.option("--json-output", "--json", is_flag=True, default=False)
def dsa_stats(as_of_date: Optional[str], json_output: bool) -> None:
    """Show weak-pattern dashboard and weekly hint-free re-solve rate."""
    console = Console()
    eng = _get_engine()
    try:
        payload = {
            "weekly_hint_free": eng.weekly_hint_free_rate(as_of_date=as_of_date),
            "weak_patterns": eng.weak_patterns(),
        }
        if json_output:
            console.print_json(json.dumps(payload))
            return
        rate = payload["weekly_hint_free"]
        console.print(
            f"[bold]Weekly hint-free re-solve rate:[/bold] "
            f"{rate['hint_free_percent']}% "
            f"({rate['hint_free_resolves']}/{rate['total_resolves']})"
        )
    finally:
        eng.close()


__all__ = ["dsa"]
