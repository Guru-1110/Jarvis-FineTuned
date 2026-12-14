"""CLI commands for Phase 6 discovery, GitHub, tutor, semantic search & automations."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import click

from openjarvis.career.discovery import DiscoveryStore
from openjarvis.connectors.github_assistant import GitHubAssistant
from openjarvis.connectors.semantic_search import PartitionedSemanticSearch
from openjarvis.learning.tutor import LearningTutorStore
from openjarvis.scheduler.automations import AutomationManager
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitchEngagedError
from openjarvis.tools._stubs import ApprovalError


@click.group("discover")
def discover_group() -> None:
    """Sanctioned opportunity discovery (allowlist + SSRF + robots + N2)."""


@discover_group.command("register-source")
@click.option("--id", "source_id", required=True, help="Short source identifier.")
@click.option("--name", required=True, help="Human-readable source name.")
@click.option("--url", "base_url", required=True, help="Allowed base URL.")
@click.option("--terms-ok", is_flag=True, help="Explicitly confirm source terms.")
def discover_register_cmd(
    source_id: str, name: str, base_url: str, terms_ok: bool
) -> None:
    """Register an allowlisted job discovery source."""
    store = DiscoveryStore()
    try:
        src = store.register_source(
            source_id, name, base_url, terms_acknowledged=terms_ok
        )
        click.echo(json.dumps(src.to_dict(), indent=2))
    except (KillSwitchEngagedError, SecurityBlockError, ValueError) as exc:
        click.echo(f"Blocked: {exc}")
        sys.exit(1)
    finally:
        store.close()


@discover_group.command("list")
@click.option("--status", default=None, help="Filter by status.")
def discover_list_cmd(status: Optional[str]) -> None:
    """List discovered opportunities awaiting or after review."""
    store = DiscoveryStore()
    try:
        items = [d.to_dict() for d in store.list_discoveries(status=status)]
        click.echo(json.dumps({"items": items}, indent=2))
    finally:
        store.close()


@discover_group.command("promote")
@click.argument("discovery_id")
@click.option("--confirm", is_flag=True, help="Confirm adding to CareerTrackerStore.")
def discover_promote_cmd(discovery_id: str, confirm: bool) -> None:
    """Promote a quarantined discovery into CareerTrackerStore."""
    store = DiscoveryStore()
    try:
        disc, opp_id = store.promote_to_tracker(discovery_id, user_confirmed=confirm)
        click.echo(f"Promoted {disc.id} -> {opp_id}")
    except (KillSwitchEngagedError, SecurityBlockError, KeyError) as exc:
        click.echo(f"Blocked: {exc}")
        sys.exit(1)
    finally:
        store.close()


@click.group("github")
def github_group() -> None:
    """Read-first GitHub triage, workspace status & F10-gated comment drafts."""


@github_group.command("repo-status")
@click.argument("repo_path", type=click.Path(path_type=Path))
def github_repo_status_cmd(repo_path: Path) -> None:
    """Inspect git status of an allowlisted workspace repository."""
    gh = GitHubAssistant()
    try:
        res = gh.inspect_workspace_repo(repo_path)
        click.echo(json.dumps(res, indent=2))
    except (KillSwitchEngagedError, SecurityBlockError, FileNotFoundError) as exc:
        click.echo(f"Blocked: {exc}")
        sys.exit(1)
    finally:
        gh.close()


@github_group.command("draft-comment")
@click.option("--repo", required=True, help="Repository slug owner/name.")
@click.option("--number", "target_number", required=True, type=int)
@click.option("--body", required=True, help="Draft comment body.")
def github_draft_comment_cmd(repo: str, target_number: int, body: str) -> None:
    """Save a local GitHub reply draft without posting."""
    gh = GitHubAssistant()
    try:
        draft = gh.create_comment_draft(repo, target_number, body)
        click.echo(f"Draft saved {draft.id} (status={draft.status}, not posted)")
    except (KillSwitchEngagedError, ValueError) as exc:
        click.echo(f"Failed: {exc}")
        sys.exit(1)
    finally:
        gh.close()


@click.group("tutor")
def tutor_group() -> None:
    """Learning paths and Socratic AI tutor drills."""


@tutor_group.command("path")
@click.option("--limit", default=8, type=int)
def tutor_path_cmd(limit: int) -> None:
    """Show prioritized study path built from DSA & test rounds."""
    store = LearningTutorStore()
    try:
        click.echo(json.dumps(store.build_study_path(limit=limit), indent=2))
    finally:
        store.close()


@tutor_group.command("start")
@click.option("--topic", required=True, help="Topic to drill.")
@click.option("--difficulty", default="medium")
def tutor_start_cmd(topic: str, difficulty: str) -> None:
    """Start a Socratic tutor drill session."""
    store = LearningTutorStore()
    try:
        sess = store.start_drill_session(topic, difficulty=difficulty)
        click.echo(json.dumps(sess.to_dict(), indent=2))
    finally:
        store.close()


@click.group("search")
def search_group() -> None:
    """Hybrid FTS5 + cosine semantic search with N6 classification bounds."""


@search_group.command("query")
@click.argument("query")
@click.option("--top-k", default=5, type=int)
@click.option("--cloud-egress", is_flag=True)
@click.option("--allow-redacted-restricted", is_flag=True)
def search_query_cmd(
    query: str,
    top_k: int,
    cloud_egress: bool,
    allow_redacted_restricted: bool,
) -> None:
    """Search indexed documents under local/cloud N6 enforcement."""
    store = PartitionedSemanticSearch()
    try:
        hits = store.search(
            query,
            top_k=top_k,
            cloud_egress=cloud_egress,
            allow_redacted_restricted=allow_redacted_restricted,
        )
        click.echo(json.dumps({"hits": [h.to_dict() for h in hits]}, indent=2))
    except (KillSwitchEngagedError, SecurityBlockError) as exc:
        click.echo(f"Blocked: {exc}")
        sys.exit(1)
    finally:
        store.close()


@click.group("automation")
def automation_group() -> None:
    """Scheduled automations gated by F12 kill switch and F10 approvals."""


@automation_group.command("list")
def automation_list_cmd() -> None:
    """List configured automation rules."""
    mgr = AutomationManager()
    try:
        click.echo(
            json.dumps({"rules": [r.to_dict() for r in mgr.list_rules()]}, indent=2)
        )
    finally:
        mgr.close()


@automation_group.command("run")
@click.argument("rule_id")
@click.option("--approval-id", default=None)
def automation_run_cmd(rule_id: str, approval_id: Optional[str]) -> None:
    """Run an automation rule (requires F10 approval_id for gated rules)."""
    mgr = AutomationManager()
    try:
        run = mgr.run_rule(rule_id, approval_id=approval_id)
        click.echo(json.dumps(run.to_dict(), indent=2))
    except (
        KillSwitchEngagedError,
        SecurityBlockError,
        ApprovalError,
        KeyError,
    ) as exc:
        click.echo(f"Blocked: {exc}")
        sys.exit(1)
    finally:
        mgr.close()


__all__ = [
    "automation_group",
    "discover_group",
    "github_group",
    "search_group",
    "tutor_group",
]
