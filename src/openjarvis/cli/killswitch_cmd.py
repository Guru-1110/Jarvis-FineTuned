"""``jarvis killswitch`` (and fast ``jarvis halt`` / ``jarvis ks``) commands."""

from __future__ import annotations

import getpass
import json
from typing import Optional

import click
from rich.console import Console
from rich.markup import escape

from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditWriteError


def _default_cli_actor() -> str:
    try:
        user = getpass.getuser() or "operator"
    except Exception:
        user = "operator"
    return f"cli:{user}"


class _KillSwitchGroup(click.Group):
    """Click group supporting single-key emergency aliases (e/r/s)."""

    _ALIASES = {
        "e": "engage",
        "stop": "engage",
        "halt": "engage",
        "r": "release",
        "s": "status",
    }

    def get_command(self, ctx: click.Context, cmd_name: str) -> Optional[click.Command]:
        resolved = self._ALIASES.get(cmd_name, cmd_name)
        return super().get_command(ctx, resolved)


def _run_engage(actor: Optional[str], reason: str, as_json: bool) -> None:
    ks = get_kill_switch()
    resolved_actor = (actor or "").strip() or _default_cli_actor()
    result = ks.engage(actor=resolved_actor, reason=reason)
    if as_json:
        click.echo(json.dumps(result, sort_keys=True))
        return
    console = Console()
    console.print(
        f"[bold red]KILL SWITCH {escape(str(result['state']))}[/bold red] "
        f"(actor={escape(str(result.get('activated_by', '')))}, "
        f"at={escape(str(result.get('activated_at', '')))})"
    )
    if result.get("reason"):
        console.print(f"  reason: {escape(str(result['reason']))}")


@click.group(cls=_KillSwitchGroup, help="Control the global emergency kill switch.")
def killswitch() -> None:
    """Control the global kill switch (engage, release, status)."""


@killswitch.command("engage")
@click.option(
    "--actor",
    default=None,
    help="Operator/source label (defaults to cli:<current-user>).",
)
@click.option(
    "--reason",
    "-r",
    default="",
    help="Optional reason recorded in durable state and audit log.",
)
@click.option("--json", "as_json", is_flag=True, help="Output status JSON.")
def killswitch_engage(actor: Optional[str], reason: str, as_json: bool) -> None:
    """Engage the global kill switch immediately (alias: ``e``, ``halt``)."""
    _run_engage(actor, reason, as_json)


@killswitch.command("release")
@click.option(
    "--actor",
    required=True,
    help="Explicit operator/actor identifier authorizing release.",
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Required explicit confirmation flag to release the kill switch.",
)
@click.option("--json", "as_json", is_flag=True, help="Output status JSON.")
def killswitch_release(actor: str, confirm: bool, as_json: bool) -> None:
    """Release the global kill switch (requires --actor and --confirm)."""
    if not confirm:
        click.echo(
            "Error: explicit --confirm flag is required to release the kill switch.",
            err=True,
        )
        raise SystemExit(1)
    if not actor.strip():
        click.echo(
            "Error: explicit non-empty --actor is required to release.",
            err=True,
        )
        raise SystemExit(1)

    ks = get_kill_switch()
    try:
        result = ks.release(actor=actor.strip(), confirm=True)
    except (AuditWriteError, ValueError) as exc:
        click.echo(f"Error: {exc}", err=True)
        raise SystemExit(1) from exc

    if as_json:
        click.echo(json.dumps(result, sort_keys=True))
        return
    console = Console()
    console.print(
        f"[bold green]KILL SWITCH {escape(str(result['state']))}[/bold green] "
        f"(released_by={escape(str(result.get('released_by', '')))}, "
        f"at={escape(str(result.get('released_at', '')))})"
    )


@killswitch.command("status")
@click.option("--json", "as_json", is_flag=True, help="Output status JSON.")
def killswitch_status(as_json: bool) -> None:
    """Display the current kill switch state."""
    ks = get_kill_switch()
    result = ks.status()
    if as_json:
        click.echo(json.dumps(result, sort_keys=True))
        return
    console = Console()
    color = "red" if result.get("engaged") else "green"
    console.print(
        f"Kill switch state: [{color}]{escape(str(result['state']))}[/{color}]"
    )
    if result.get("engaged"):
        console.print(f"  activated_by: {escape(str(result.get('activated_by', '')))}")
        console.print(f"  activated_at: {escape(str(result.get('activated_at', '')))}")
        if result.get("reason"):
            console.print(f"  reason: {escape(str(result['reason']))}")
    elif result.get("released_at"):
        console.print(f"  released_by: {escape(str(result.get('released_by', '')))}")
        console.print(f"  released_at: {escape(str(result.get('released_at', '')))}")


@click.command(
    "halt", help="Keyboard-friendly emergency shortcut to engage kill switch."
)
@click.option("--actor", default=None, help="Operator/source label.")
@click.option("--reason", "-r", default="emergency_halt", help="Reason to record.")
@click.option("--json", "as_json", is_flag=True, help="Output status JSON.")
def halt_cmd(actor: Optional[str], reason: str, as_json: bool) -> None:
    """One-word keyboard-friendly shortcut for ``jarvis killswitch engage``."""
    _run_engage(actor, reason, as_json)


__all__ = ["halt_cmd", "killswitch"]
