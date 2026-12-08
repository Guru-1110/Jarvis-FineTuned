"""``jarvis memory`` — memory management subcommands."""

from __future__ import annotations

import time
from pathlib import Path

import click
from rich.console import Console
from rich.progress import track
from rich.table import Table

from openjarvis.core.config import load_config
from openjarvis.core.registry import MemoryRegistry
from openjarvis.tools.storage.chunking import ChunkConfig
from openjarvis.tools.storage.ingest import ingest_path


def _get_backend(backend_key: str | None = None):
    """Instantiate the configured (or overridden) memory backend."""
    config = load_config()
    key = backend_key or config.memory.default_backend

    # Ensure backends are registered
    import openjarvis.tools.storage  # noqa: F401

    if not MemoryRegistry.contains(key):
        raise click.ClickException(
            f"Memory backend '{key}' not found. "
            f"Available: {', '.join(MemoryRegistry.keys())}"
        )

    if key == "sqlite":
        return MemoryRegistry.create(key, db_path=config.memory.db_path)
    return MemoryRegistry.create(key)


@click.group()
def memory() -> None:
    """Manage the memory store."""


@memory.command()
@click.argument("path")
@click.option(
    "--backend",
    "-b",
    default=None,
    help="Override the default memory backend.",
)
@click.option(
    "--chunk-size",
    default=512,
    type=click.IntRange(min=1),
    help="Chunk size in tokens.",
)
@click.option(
    "--chunk-overlap",
    default=64,
    type=click.IntRange(min=0),
    help="Overlap between chunks in tokens.",
)
@click.option(
    "--allow-outside-workspace",
    is_flag=True,
    default=False,
    help="Explicitly allow indexing paths outside security.allowed_dirs.",
)
def index(
    path: str,
    backend: str | None,
    chunk_size: int,
    chunk_overlap: int,
    allow_outside_workspace: bool,
) -> None:
    """Index documents from a file or directory."""
    from openjarvis.security.file_policy import is_sensitive_file
    from openjarvis.security.path_guard import check_path_allowed
    from openjarvis.tools._paths import resolve_path_policy

    console = Console(stderr=True)
    target = Path(path)

    allowed_dirs, allow_unrestricted = resolve_path_policy(
        None, True if allow_outside_workspace else None
    )
    if err := check_path_allowed(
        target,
        allowed_dirs,
        allow_unrestricted=allow_unrestricted,
    ):
        console.print(f"[red]{err}[/red]")
        raise SystemExit(1)

    if target.is_file() and is_sensitive_file(target):
        console.print(f"[red]Access denied:[/red] {path} is a sensitive file.")
        raise SystemExit(1)

    if not target.exists():
        console.print(f"[red]Path not found:[/red] {path}")
        raise SystemExit(1)

    t0 = time.time()
    cfg = ChunkConfig(
        chunk_size=chunk_size,
        chunk_overlap=chunk_overlap,
    )

    console.print(f"[cyan]Indexing[/cyan] {path} ...")
    chunks = ingest_path(
        target,
        config=cfg,
        allowed_dirs=allowed_dirs,
        allow_unrestricted_paths=allow_unrestricted,
    )

    if not chunks:
        console.print("[yellow]No indexable content found.[/yellow]")
        return

    mem = _get_backend(backend)
    try:
        replace_source = getattr(mem, "replace_source", None)
        if callable(replace_source):
            documents_by_source = {}
            for chunk in chunks:
                documents_by_source.setdefault(chunk.source, []).append(
                    (
                        chunk.content,
                        {
                            "offset": chunk.offset,
                            "index": chunk.index,
                        },
                    )
                )
            for source, documents in track(
                documents_by_source.items(),
                description="Replacing sources...",
                console=console,
            ):
                replace_source(source, documents)
        else:
            for chunk in track(
                chunks,
                description="Storing chunks...",
                console=console,
            ):
                mem.store(
                    chunk.content,
                    source=chunk.source,
                    metadata={
                        "offset": chunk.offset,
                        "index": chunk.index,
                    },
                )
    finally:
        if hasattr(mem, "close"):
            mem.close()

    elapsed = time.time() - t0
    sources = {c.source for c in chunks}
    console.print(
        f"[green]Indexed {len(chunks)} chunks "
        f"from {len(sources)} file(s) "
        f"in {elapsed:.1f}s.[/green]"
    )


@memory.command()
@click.argument("query", nargs=-1, required=True)
@click.option(
    "--top-k",
    "-k",
    default=5,
    type=int,
    help="Number of results to return.",
)
@click.option(
    "--backend",
    "-b",
    default=None,
    help="Override the default memory backend.",
)
def search(
    query: tuple[str, ...],
    top_k: int,
    backend: str | None,
) -> None:
    """Search the memory store."""
    console = Console()
    query_text = " ".join(query)

    mem = _get_backend(backend)
    try:
        results = mem.retrieve(query_text, top_k=top_k)
    finally:
        if hasattr(mem, "close"):
            mem.close()

    if not results:
        console.print("[yellow]No results found.[/yellow]")
        return

    table = Table(title=f"Search: {query_text}")
    table.add_column("#", style="dim", width=3)
    table.add_column("Score", width=8)
    table.add_column("Source", style="cyan")
    table.add_column("Content")

    for i, r in enumerate(results, 1):
        # Truncate content for display
        preview = r.content[:200]
        if len(r.content) > 200:
            preview += "..."
        table.add_row(
            str(i),
            f"{r.score:.4f}",
            r.source or "-",
            preview,
        )

    console.print(table)


def _get_fact_store():
    """Instantiate the automatic-memory fact store from config."""
    from openjarvis.memory.store import create_fact_store

    config = load_config()
    mem = config.memory
    return create_fact_store(
        getattr(mem, "backend", "local"),
        path=getattr(mem, "facts_path", "~/.openjarvis/memory_facts.jsonl"),
        max_facts=getattr(mem, "max_facts", 1000),
    )


def _get_pending_store():
    """Instantiate the SQLite pending-memory review queue from config."""
    from openjarvis.memory.pending import PendingMemoryStore

    config = load_config()
    mem = config.memory
    return PendingMemoryStore(db_path=getattr(mem, "pending_db_path", None))


def _format_expiry(expires_at: float | None) -> str:
    if expires_at is None:
        return "-"
    from datetime import datetime, timezone

    dt = datetime.fromtimestamp(float(expires_at), tz=timezone.utc)
    suffix = " (expired)" if float(expires_at) <= time.time() else ""
    return dt.strftime("%Y-%m-%d %H:%MZ") + suffix


@memory.command(name="list")
def list_facts() -> None:
    """List durable facts captured by the automatic memory service."""
    console = Console()

    store = _get_fact_store()
    facts = store.list()
    if not facts:
        console.print("[yellow]No memory facts stored yet.[/yellow]")
        return

    table = Table(title=f"Memory Facts ({len(facts)})")
    table.add_column("#", style="dim", width=4)
    table.add_column("Fact")
    table.add_column("Source", style="cyan")
    table.add_column("Type")
    table.add_column("Conf", width=5)
    table.add_column("Expires")
    table.add_column("Confirmed By")
    table.add_column("Trust")
    any_quarantined = False
    for i, fact in enumerate(facts, 1):
        is_exp = fact.is_expired() if hasattr(fact, "is_expired") else False
        quarantined = (not fact.trusted_for_recall) and not is_exp
        any_quarantined = any_quarantined or quarantined
        if is_exp:
            trust_disp = "[yellow]expired[/yellow]"
        elif quarantined:
            trust_disp = "[red]⚠ quarantined[/red]"
        else:
            trust_disp = f"[green]{fact.trust or 'legacy'}[/green]"
        table.add_row(
            str(i),
            fact.text,
            fact.source or "-",
            getattr(fact, "source_type", "") or "-",
            f"{float(getattr(fact, 'confidence', 1.0)):.2f}",
            _format_expiry(getattr(fact, "expires_at", None)),
            getattr(fact, "confirmed_by", "") or "-",
            trust_disp,
        )
    console.print(table)
    if any_quarantined:
        console.print(
            "[red]⚠ quarantined[/red] facts are retained for audit but excluded "
            "from model recall because they may contain hostile input. Review "
            "one and run [bold]jarvis memory trust <#>[/bold] or "
            "[bold]jarvis memory review[/bold] to allow recall."
        )


@memory.command(name="trust")
@click.argument("index", type=int)
@click.option(
    "--confirmed-by",
    default="user",
    help="Reviewer identity recorded on the promoted fact.",
)
def trust_fact(index: int, confirmed_by: str) -> None:
    """Promote quarantined fact INDEX (as shown by `memory list`) to trusted.

    Only do this after reading the fact: a quarantined fact matched an
    injection pattern, and promoting it puts its text into future prompts.
    """
    console = Console()

    store = _get_fact_store()
    facts = store.list()
    if not 1 <= index <= len(facts):
        console.print(
            f"[red]No fact #{index}.[/red] "
            f"{len(facts)} fact(s) stored — see [bold]jarvis memory list[/bold]."
        )
        raise SystemExit(1)

    fact = facts[index - 1]
    if fact.trusted_for_recall:
        console.print(f"[yellow]Fact #{index} is already recallable.[/yellow]")
        return
    if not store.promote_reviewed(index - 1, fact.text, confirmed_by=confirmed_by):
        console.print(f"[red]Could not update fact #{index}.[/red]")
        raise SystemExit(1)
    console.print(f"[green]Fact #{index} is now trusted for recall:[/green]")
    console.print(f"  {fact.text}")


@memory.command(name="prune")
def prune_memories() -> None:
    """Remove expired facts and expired pending suggestions."""
    console = Console()
    store = _get_fact_store()
    removed_facts = store.prune_expired() if hasattr(store, "prune_expired") else 0
    pending = _get_pending_store()
    try:
        removed_pending = pending.prune_expired()
    finally:
        pending.close()
    total = removed_facts + removed_pending
    console.print(
        f"[green]Pruned {total} expired memory item(s)[/green] "
        f"(facts={removed_facts}, pending={removed_pending})."
    )


@memory.command(name="review")
@click.option(
    "--decision",
    type=click.Choice(["accept", "edit", "reject"], case_sensitive=False),
    default=None,
    help="Decision to apply non-interactively.",
)
@click.option(
    "--id",
    "item_id",
    default=None,
    help="Pending suggestion id (pm_...) or fact index (fact:<#> or <#>).",
)
@click.option("--text", "new_text", default=None, help="Replacement text when editing.")
@click.option("--by", "confirmed_by", default="user", help="Reviewer identifier.")
@click.option("--reason", default="", help="Reason for rejection.")
@click.option("--json-output", "--json", is_flag=True, default=False)
def review_memories(
    decision: str | None,
    item_id: str | None,
    new_text: str | None,
    confirmed_by: str,
    reason: str,
    json_output: bool,
) -> None:
    """Review, accept, edit, or reject external/tainted memory proposals."""
    import json as _json

    from openjarvis.memory.store import TRUST_TRUSTED

    console = Console()
    fact_store = _get_fact_store()
    pending_store = _get_pending_store()
    try:
        suggestions = pending_store.list_pending()
        facts = fact_store.list()
        quarantined_facts = [
            (idx + 1, f)
            for idx, f in enumerate(facts)
            if not f.trusted_for_recall
            and not (hasattr(f, "is_expired") and f.is_expired())
        ]

        if decision is None and item_id is None:
            if json_output:
                payload = {
                    "pending_suggestions": [s.to_dict() for s in suggestions],
                    "quarantined_facts": [
                        {
                            "id": f"fact:{idx}",
                            "text": f.text,
                            "source": f.source,
                            "source_type": getattr(f, "source_type", ""),
                            "confidence": getattr(f, "confidence", 1.0),
                            "expires_at": getattr(f, "expires_at", None),
                        }
                        for idx, f in quarantined_facts
                    ],
                }
                console.print_json(_json.dumps(payload))
                return
            if not suggestions and not quarantined_facts:
                console.print("[yellow]No pending memories awaiting review.[/yellow]")
                return
            table = Table(title="Pending Memories Awaiting Review")
            table.add_column("ID", style="cyan")
            table.add_column("Text")
            table.add_column("Source")
            table.add_column("Type")
            table.add_column("Conf", width=5)
            for item in suggestions:
                table.add_row(
                    item.id,
                    item.text,
                    item.source or "-",
                    item.source_type,
                    f"{item.confidence:.2f}",
                )
            for idx, fact in quarantined_facts:
                table.add_row(
                    f"fact:{idx}",
                    fact.text,
                    fact.source or "-",
                    getattr(fact, "source_type", "") or "external",
                    f"{float(getattr(fact, 'confidence', 1.0)):.2f}",
                )
            console.print(table)
            return

        if item_id is None:
            raise click.ClickException("--id is required when --decision is provided.")

        act = (decision or "accept").strip().lower()
        if item_id.startswith("pm_"):
            if act == "accept":
                resolved = pending_store.accept(item_id, confirmed_by=confirmed_by)
                fact_store.add(
                    resolved.text,
                    source=resolved.source or "review",
                    trust=TRUST_TRUSTED,
                    source_type="manual_review",
                    confidence=resolved.confidence,
                    expires_at=resolved.expires_at,
                    confirmed_by=confirmed_by,
                )
            elif act == "edit":
                if not new_text or not new_text.strip():
                    raise click.ClickException(
                        "--text is required when --decision edit"
                    )
                resolved = pending_store.edit(
                    item_id, new_text.strip(), confirmed_by=confirmed_by
                )
                fact_store.add(
                    resolved.text,
                    source=resolved.source or "review",
                    trust=TRUST_TRUSTED,
                    source_type="manual_review",
                    confidence=resolved.confidence,
                    expires_at=resolved.expires_at,
                    confirmed_by=confirmed_by,
                )
            else:
                resolved = pending_store.reject(
                    item_id, confirmed_by=confirmed_by, reason=reason
                )
            if json_output:
                console.print_json(_json.dumps(resolved.to_dict()))
            else:
                console.print(f"[green]Suggestion {item_id} {resolved.status}.[/green]")
            return

        raw_idx = item_id[5:] if item_id.startswith("fact:") else item_id
        try:
            idx_num = int(raw_idx)
        except ValueError as exc:
            raise click.ClickException(f"Unknown review item id: {item_id}") from exc
        if not 1 <= idx_num <= len(facts):
            raise click.ClickException(f"No fact #{idx_num}.")
        target_fact = facts[idx_num - 1]
        if act == "reject":
            if not fact_store.reject_fact(idx_num - 1, target_fact.text):
                raise click.ClickException(f"Failed to reject fact #{idx_num}.")
            console.print(f"[green]Rejected and removed fact #{idx_num}.[/green]")
            return
        if act == "edit" and (not new_text or not new_text.strip()):
            raise click.ClickException("--text is required when --decision edit")
        ok = fact_store.promote_reviewed(
            idx_num - 1,
            target_fact.text,
            confirmed_by=confirmed_by,
            new_text=new_text.strip() if act == "edit" else None,
        )
        if not ok:
            raise click.ClickException(f"Failed to update fact #{idx_num}.")
        console.print(
            f"[green]Fact #{idx_num} promoted to trusted ({confirmed_by}).[/green]"
        )
    finally:
        pending_store.close()


@memory.command()
@click.option(
    "--yes",
    "-y",
    is_flag=True,
    default=False,
    help="Skip the confirmation prompt.",
)
def clear(yes: bool) -> None:
    """Remove all durable facts captured by the automatic memory service."""
    console = Console()

    store = _get_fact_store()
    count = store.count()
    if count == 0:
        console.print("[yellow]No memory facts to clear.[/yellow]")
        return

    if not yes:
        if not click.confirm(f"Remove all {count} stored memory fact(s)?"):
            console.print("[dim]Aborted.[/dim]")
            return

    removed = store.clear()
    console.print(f"[green]Cleared {removed} memory fact(s).[/green]")


@memory.command()
@click.option(
    "--backend",
    "-b",
    default=None,
    help="Override the default memory backend.",
)
def stats(backend: str | None) -> None:
    """Show memory store statistics."""
    console = Console()

    mem = _get_backend(backend)
    try:
        count = 0
        if hasattr(mem, "count"):
            count = mem.count()

        table = Table(title="Memory Statistics")
        table.add_column("Property", style="cyan")
        table.add_column("Value")
        table.add_row("Backend", mem.backend_id)
        table.add_row("Documents", str(count))

        if hasattr(mem, "_db_path"):
            db_path = Path(mem._db_path)
            if db_path.exists():
                size_kb = db_path.stat().st_size / 1024
                table.add_row(
                    "Database size",
                    f"{size_kb:.1f} KB",
                )
            table.add_row("Database path", str(db_path))

        console.print(table)
    finally:
        if hasattr(mem, "close"):
            mem.close()
