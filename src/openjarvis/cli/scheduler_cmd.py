"""``jarvis scheduler`` -- task scheduling commands."""

from __future__ import annotations

import signal
import sys
from typing import Optional

import click
from rich.console import Console
from rich.table import Table


def _get_store() -> "SchedulerStore":  # noqa: F821
    """Build a SchedulerStore from user config."""
    from openjarvis.core.config import DEFAULT_CONFIG_DIR, load_config
    from openjarvis.scheduler.store import SchedulerStore

    config = load_config()
    db_path = getattr(getattr(config, "scheduler", None), "db_path", None) or str(
        DEFAULT_CONFIG_DIR / "scheduler.db"
    )
    return SchedulerStore(db_path)


def _get_scheduler(store: "SchedulerStore") -> "TaskScheduler":  # noqa: F821
    """Build a TaskScheduler configured with quiet hours from user config."""
    from openjarvis.core.config import load_config
    from openjarvis.scheduler.scheduler import QuietHoursConfig, TaskScheduler

    cfg = getattr(load_config(), "scheduler", None)
    qh = QuietHoursConfig(
        enabled=bool(getattr(cfg, "quiet_hours_enabled", True)),
        start=str(getattr(cfg, "quiet_hours_start", "22:00")),
        end=str(getattr(cfg, "quiet_hours_end", "07:00")),
        timezone_name=str(getattr(cfg, "quiet_hours_timezone", "UTC")),
    )
    return TaskScheduler(store, quiet_hours=qh)


@click.group()
def scheduler() -> None:
    """Manage scheduled tasks."""


@scheduler.command("create")
@click.argument("prompt")
@click.option(
    "--type",
    "schedule_type",
    required=True,
    type=click.Choice(["cron", "interval", "once"]),
    help="Schedule type.",
)
@click.option(
    "--value",
    "schedule_value",
    required=True,
    help="Schedule value (cron expr, seconds, or ISO datetime).",
)
@click.option("--agent", default="simple", help="Agent to use for execution.")
@click.option("--tools", default="", help="Comma-separated tool names.")
def scheduler_create(
    prompt: str,
    schedule_type: str,
    schedule_value: str,
    agent: str,
    tools: str,
) -> None:
    """Create a new scheduled task."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        task = sched.create_task(
            prompt=prompt,
            schedule_type=schedule_type,
            schedule_value=schedule_value,
            agent=agent,
            tools=tools,
        )
        console.print(f"[green]Created task {task.id}[/green]")
        console.print(f"  Type: {task.schedule_type}")
        console.print(f"  Value: {task.schedule_value}")
        console.print(f"  Next run: {task.next_run or 'N/A'}")
        console.print(f"  Agent: {task.agent}")
        if task.tools:
            console.print(f"  Tools: {task.tools}")
    finally:
        store.close()


@scheduler.command("list")
@click.option(
    "--status",
    default=None,
    type=click.Choice(["active", "paused", "completed", "cancelled"]),
    help="Filter by status.",
)
def scheduler_list(status: Optional[str]) -> None:
    """List scheduled tasks."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        tasks = sched.list_tasks(status=status)

        if not tasks:
            console.print("[dim]No scheduled tasks found.[/dim]")
            return

        table = Table(title="Scheduled Tasks")
        table.add_column("ID", style="cyan")
        table.add_column("Prompt", max_width=40)
        table.add_column("Type", style="blue")
        table.add_column("Status", style="green")
        table.add_column("Next Run")
        table.add_column("Agent")

        for t in tasks:
            prompt_short = t.prompt[:37] + "..." if len(t.prompt) > 40 else t.prompt
            status_style = {
                "active": "green",
                "paused": "yellow",
                "completed": "dim",
                "cancelled": "red",
            }.get(t.status, "white")
            table.add_row(
                t.id,
                prompt_short,
                t.schedule_type,
                f"[{status_style}]{t.status}[/{status_style}]",
                t.next_run or "N/A",
                t.agent,
            )
        console.print(table)
    finally:
        store.close()


@scheduler.command("pause")
@click.argument("task_id")
def scheduler_pause(task_id: str) -> None:
    """Pause a scheduled task."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        sched.pause_task(task_id)
        console.print(f"[yellow]Task {task_id} paused[/yellow]")
    except KeyError:
        console.print(f"[red]Task not found: {task_id}[/red]")
    finally:
        store.close()


@scheduler.command("resume")
@click.argument("task_id")
def scheduler_resume(task_id: str) -> None:
    """Resume a paused task."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        sched.resume_task(task_id)
        console.print(f"[green]Task {task_id} resumed[/green]")
    except KeyError:
        console.print(f"[red]Task not found: {task_id}[/red]")
    finally:
        store.close()


@scheduler.command("cancel")
@click.argument("task_id")
def scheduler_cancel(task_id: str) -> None:
    """Cancel a scheduled task."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        sched.cancel_task(task_id)
        console.print(f"[red]Task {task_id} cancelled[/red]")
    except KeyError:
        console.print(f"[red]Task not found: {task_id}[/red]")
    finally:
        store.close()


@scheduler.command("logs")
@click.argument("task_id")
@click.option("-n", "--limit", default=10, type=int, help="Number of logs to show.")
def scheduler_logs(task_id: str, limit: int) -> None:
    """Show run logs for a scheduled task."""
    console = Console()
    store = _get_store()
    try:
        logs = store.get_run_logs(task_id, limit=limit)
        if not logs:
            console.print(f"[dim]No run logs for task {task_id}[/dim]")
            return

        table = Table(title=f"Run Logs for {task_id}")
        table.add_column("ID", justify="right")
        table.add_column("Started")
        table.add_column("Finished")
        table.add_column("Success")
        table.add_column("Result", max_width=40)
        table.add_column("Error", max_width=30)

        for log in logs:
            success_str = "[green]yes[/green]" if log["success"] else "[red]no[/red]"
            result_text = log["result"]
            result_short = (
                (result_text[:37] + "...") if len(result_text) > 40 else result_text
            )
            table.add_row(
                str(log["id"]),
                log["started_at"],
                log.get("finished_at") or "N/A",
                success_str,
                result_short,
                log.get("error", ""),
            )
        console.print(table)
    finally:
        store.close()


@scheduler.command("run-task")
@click.argument("agent_name")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Print what would run without executing.",
)
def scheduler_run_task(agent_name: str, dry_run: bool) -> None:
    """Immediately execute the active task for AGENT_NAME.

    Finds the first active scheduled task whose agent matches AGENT_NAME
    and runs it right now — useful for testing and for launchd invocation
    when OpenJarvis is not running as a persistent daemon.

    Example (launchd plist ProgramArguments):
        jarvis scheduler run-task proactive
    """
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        tasks = sched.list_tasks(status="active")
        match = next((t for t in tasks if t.agent == agent_name), None)

        if match is None:
            console.print(
                f"[yellow]No active task found for agent '{agent_name}'. "
                "Register it first with 'jarvis scheduler create'.[/yellow]"
            )
            return

        if dry_run:
            console.print("[dim]Dry run — would execute:[/dim]")
            console.print(f"  Task : {match.id}")
            console.print(f"  Agent: {match.agent}")
            console.print(f"  Prompt: {match.prompt[:80]}")
            return

        console.print(f"Running task [cyan]{match.id}[/cyan] (agent: {match.agent})…")

        from openjarvis.core.config import load_config
        from openjarvis.system import SystemBuilder

        system = SystemBuilder(load_config()).build()
        result = system.ask(match.prompt, agent=match.agent)

        # Log the run result in the scheduler store
        from datetime import datetime, timezone

        if isinstance(result, (dict, list)):
            import json as _json

            result_str = _json.dumps(result, default=str)
        else:
            result_str = str(result) if result is not None else ""

        now = datetime.now(timezone.utc).isoformat()
        store.log_run(
            task_id=match.id,
            started_at=now,
            finished_at=now,
            success=True,
            result=result_str,
            error="",
        )

        console.print("[green]Done.[/green]")
        if result:
            console.print(result)
    except Exception as exc:
        console.print(f"[red]Error: {exc}[/red]")
        raise SystemExit(1)
    finally:
        store.close()


@scheduler.command("start")
@click.option(
    "--poll-interval",
    default=60,
    type=int,
    help="Seconds between poll cycles.",
)
def scheduler_start(poll_interval: int) -> None:
    """Start the scheduler daemon (foreground)."""
    console = Console()
    store = _get_store()

    from openjarvis.scheduler.scheduler import TaskScheduler

    sched = TaskScheduler(store, poll_interval=poll_interval)
    sched.start()
    console.print(
        f"[green]Scheduler running (poll every {poll_interval}s). "
        "Press Ctrl+C to stop.[/green]"
    )

    def _handle_signal(signum: int, frame: object) -> None:
        sched.stop()
        store.close()
        console.print("\n[yellow]Scheduler stopped.[/yellow]")
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    # Block main thread until the daemon thread dies
    try:
        signal.pause()
    except AttributeError:
        # signal.pause() not available on Windows
        import time

        while True:
            time.sleep(1)


@scheduler.command("add-task")
@click.argument("title")
@click.option("--deadline", default=None, help="ISO-8601 deadline timestamp.")
@click.option(
    "--recurrence", default="", help="daily | weekly | every N days | cron:..."
)
@click.option("--source-type", default="user", help="Origin record type.")
@click.option("--source-id", default="", help="Origin record identifier.")
@click.option("--minutes", default=30, type=int, help="Estimated duration in minutes.")
@click.option("--priority", default=2, type=int, help="Priority (1=low..3=high).")
@click.option("--urgent", is_flag=True, default=False, help="Bypass quiet hours.")
def scheduler_add_task(
    title: str,
    deadline: Optional[str],
    recurrence: str,
    source_type: str,
    source_id: str,
    minutes: int,
    priority: int,
    urgent: bool,
) -> None:
    """Create a deadline/recurring todo task with 7d/1d/2h reminders."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        item = sched.create_deadline_task(
            title,
            deadline_at=deadline,
            recurrence_spec=recurrence,
            source_type=source_type,
            source_id=source_id,
            estimated_minutes=minutes,
            priority=priority,
            urgent=urgent,
        )
        console.print(f"[green]Created task {item.id}:[/green] {item.title}")
        if item.deadline_at:
            console.print(f"  Deadline: {item.deadline_at}")
    finally:
        store.close()


@scheduler.command("tasks")
@click.option("--status", default=None, help="Filter by status.")
@click.option("--pending-only", is_flag=True, default=False)
def scheduler_tasks(status: Optional[str], pending_only: bool) -> None:
    """List deadline/recurring tasks."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        items = sched.list_deadline_tasks(status=status, include_done=not pending_only)
        if not items:
            console.print("[dim]No deadline tasks found.[/dim]")
            return
        table = Table(title="Tasks")
        table.add_column("ID", style="cyan")
        table.add_column("Title")
        table.add_column("Deadline")
        table.add_column("Recurrence")
        table.add_column("Status")
        table.add_column("Source")
        for t in items:
            table.add_row(
                t.id,
                t.title,
                t.deadline_at or "-",
                t.recurrence_spec or "-",
                t.status,
                f"{t.source_type}:{t.source_id}" if t.source_id else t.source_type,
            )
        console.print(table)
    finally:
        store.close()


@scheduler.command("complete-task")
@click.argument("task_id")
def scheduler_complete_task(task_id: str) -> None:
    """Complete a task and spawn next recurring occurrence if configured."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        done_item, next_item = sched.complete_deadline_task(task_id)
        console.print(f"[green]Completed {done_item.id}[/green]")
        if next_item is not None:
            console.print(
                f"  Spawned next recurrence {next_item.id} due {next_item.deadline_at}"
            )
    except KeyError:
        console.print(f"[red]Task not found: {task_id}[/red]")
        raise SystemExit(1)
    finally:
        store.close()


@scheduler.command("reminders")
@click.option("--evaluate", is_flag=True, default=False, help="Evaluate due reminders.")
def scheduler_reminders(evaluate: bool) -> None:
    """List or evaluate task reminders (respects quiet hours)."""
    console = Console()
    store = _get_store()
    try:
        sched = _get_scheduler(store)
        if evaluate:
            events = sched.evaluate_reminders()
            console.print(f"Evaluated {len(events)} reminder event(s).")
            return
        rems = sched.list_reminders()
        if not rems:
            console.print("[dim]No reminders scheduled.[/dim]")
            return
        table = Table(title="Task Reminders")
        table.add_column("ID", style="cyan")
        table.add_column("Task ID")
        table.add_column("Offset")
        table.add_column("Deliver After")
        table.add_column("Status")
        for r in rems:
            table.add_row(r.id, r.task_id, r.offset_label, r.deliver_after, r.status)
        console.print(table)
    finally:
        store.close()
