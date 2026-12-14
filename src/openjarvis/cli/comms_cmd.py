"""CLI commands for Phase 5 read-only Email triage (F25) & Calendar conflicts (F26)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from openjarvis.connectors.calendar_sync import CalendarManager
from openjarvis.connectors.email_triage import EmailMessageInput, EmailTriageEngine
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitchEngagedError
from openjarvis.tools._stubs import ApprovalError


@click.group("email")
def email_group() -> None:
    """Read-only Gmail triage, draft-only replies, and F10-gated sending."""


@email_group.command("triage")
@click.option("--id", "message_id", required=True, help="Message identifier.")
@click.option("--from", "sender", default="", help="Sender email address.")
@click.option("--subject", required=True, help="Email subject.")
@click.option("--body", default="", help="Email body text.")
@click.option(
    "--body-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Optional path to plain-text email body.",
)
def email_triage_cmd(
    message_id: str,
    sender: str,
    subject: str,
    body: str,
    body_file: Path | None,
) -> None:
    """Categorize an untrusted email and stage detected deadlines (N2/N4)."""
    text = body
    if body_file is not None:
        text = body_file.read_text(encoding="utf-8")
    engine = EmailTriageEngine()
    try:
        res = engine.triage_message(
            EmailMessageInput(
                message_id=message_id,
                sender=sender,
                subject=subject,
                body=text,
            )
        )
        click.echo(json.dumps(res.to_dict(), indent=2))
    except KillSwitchEngagedError as exc:
        click.echo(f"Blocked: {exc}")
        sys.exit(1)
    finally:
        engine.close()


@email_group.command("draft")
@click.option("--to", required=True, help="Recipient email address.")
@click.option("--subject", required=True, help="Email subject.")
@click.option("--body", required=True, help="Reply draft body.")
@click.option("--thread-id", default="", help="Optional thread ID.")
def email_draft_cmd(to: str, subject: str, body: str, thread_id: str) -> None:
    """Create a local reply draft (never sends automatically)."""
    engine = EmailTriageEngine()
    try:
        draft = engine.create_draft(
            to=to, subject=subject, body=body, thread_id=thread_id
        )
        click.echo(f"Draft saved {draft.id} (status={draft.status}, not sent)")
    except (KillSwitchEngagedError, ValueError) as exc:
        click.echo(f"Draft failed: {exc}")
        sys.exit(1)
    finally:
        engine.close()


@email_group.command("queue-send")
@click.argument("draft_id")
def email_queue_send_cmd(draft_id: str) -> None:
    """Queue an F10 hash-bound approval request for an email draft."""
    engine = EmailTriageEngine()
    try:
        draft, action = engine.queue_send_approval(draft_id)
        click.echo(
            f"Queued approval {action.id} for draft {draft.id} -> {draft.to} "
            f"(hash={action.action_hash[:12]}...)"
        )
    except (KillSwitchEngagedError, KeyError, ValueError) as exc:
        click.echo(f"Queue failed: {exc}")
        sys.exit(1)
    finally:
        engine.close()


@email_group.command("confirm-deadline")
@click.argument("pending_id")
@click.option("--yes", "confirmed", is_flag=True, help="Confirm human review (N4).")
def email_confirm_deadline_cmd(pending_id: str, confirmed: bool) -> None:
    """Accept a staged email deadline into TaskScheduler after review."""
    engine = EmailTriageEngine()
    try:
        out = engine.confirm_staged_deadline(
            pending_id, actor="user", user_confirmed=confirmed
        )
        click.echo(
            f"Confirmed deadline task {out['task']['id']}: {out['task']['title']}"
        )
    except (KillSwitchEngagedError, SecurityBlockError, KeyError, ValueError) as exc:
        click.echo(f"Confirmation blocked: {exc}")
        sys.exit(1)
    finally:
        engine.close()


@email_group.command("drafts")
def email_list_drafts_cmd() -> None:
    """List saved email reply drafts."""
    engine = EmailTriageEngine()
    try:
        for draft in engine.list_drafts():
            click.echo(
                f"{draft.id} [{draft.status}] to={draft.to} subj={draft.subject}"
            )
    finally:
        engine.close()


@click.group("calendar")
def calendar_group() -> None:
    """Calendar read, conflict detection, and F10 approval-gated writes."""


@calendar_group.command("add-event")
@click.option("--title", required=True)
@click.option("--start", "start_at", required=True, help="ISO-8601 start timestamp.")
@click.option("--end", "end_at", default=None, help="ISO-8601 end timestamp.")
@click.option("--calendar-id", default="primary")
def calendar_add_event_cmd(
    title: str, start_at: str, end_at: str | None, calendar_id: str
) -> None:
    """Record a read/synced calendar event locally."""
    mgr = CalendarManager()
    try:
        ev = mgr.upsert_event(
            title=title, start_at=start_at, end_at=end_at, calendar_id=calendar_id
        )
        click.echo(f"Saved event {ev.id}: {ev.title} ({ev.start_at} -> {ev.end_at})")
    except ValueError as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)
    finally:
        mgr.close()


@calendar_group.command("conflicts")
def calendar_conflicts_cmd() -> None:
    """Show calendar clashes against events, tests, tasks, and free slots."""
    mgr = CalendarManager()
    try:
        conflicts = mgr.detect_conflicts()
        click.echo(json.dumps([c.to_dict() for c in conflicts], indent=2))
    finally:
        mgr.close()


@calendar_group.command("queue-write")
@click.argument("action_type")
@click.option("--calendar-id", default="primary")
@click.option("--event-id", default="")
@click.option("--title", default="")
@click.option("--start", "start_at", default="")
@click.option("--end", "end_at", default="")
def calendar_queue_write_cmd(
    action_type: str,
    calendar_id: str,
    event_id: str,
    title: str,
    start_at: str,
    end_at: str,
) -> None:
    """Queue an F10 hash-bound approval for a calendar mutation."""
    mgr = CalendarManager()
    try:
        prop, action = mgr.queue_event_write(
            action_type,
            calendar_id=calendar_id,
            event_id=event_id,
            title=title,
            start_at=start_at,
            end_at=end_at,
        )
        click.echo(f"Queued approval {action.id} for {prop.action_type} ({prop.id})")
    except (KillSwitchEngagedError, ValueError) as exc:
        click.echo(f"Queue failed: {exc}")
        sys.exit(1)
    finally:
        mgr.close()


@calendar_group.command("execute-write")
@click.argument("approval_id")
def calendar_execute_write_cmd(approval_id: str) -> None:
    """Execute a pre-approved single-use calendar mutation (N1)."""
    mgr = CalendarManager()
    try:
        prop = mgr.execute_approved_write(approval_id)
        click.echo(f"Executed {prop.action_type} ({prop.id}) status={prop.status}")
    except (KillSwitchEngagedError, SecurityBlockError, ApprovalError) as exc:
        click.echo(f"Execution refused: {exc}")
        sys.exit(1)
    finally:
        mgr.close()


__all__ = ["calendar_group", "email_group"]
