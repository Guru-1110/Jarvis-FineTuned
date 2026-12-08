"""Bare-`jarvis` first-run guard.

When the user types ``jarvis`` with no subcommand, route them to the
chat command if a config exists, otherwise into the init wizard with
the ``--from-bare-jarvis`` flag (which lets init suppress the
launch-chat prompt and auto-confirm downstream questions).

On an interactive terminal, bare ``jarvis`` opens the model picker first
(unless ``JARVIS_SKIP_MODEL_PICK=1``). Use ``jarvis --pick-model`` to
force the picker even when that env is set.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click

from openjarvis.core import config as _cfg


def confirm_state_location(
    config_dir: Path,
    config_path: Path,
    *,
    confirm_default_home: bool = False,
) -> None:
    """Announce where state will live and confirm unconfigured default-home creation.

    When ``OPENJARVIS_HOME`` and ``XDG_DATA_HOME`` are unset and no existing
    state/config is present, refuses to silently create ``~/.openjarvis`` unless
    confirmed interactively or enabled via ``--confirm-default-home`` /
    ``OPENJARVIS_ACCEPT_DEFAULT_HOME=1``.
    """
    explicit_home = bool(
        os.environ.get("OPENJARVIS_HOME", "").strip()
        or os.environ.get("XDG_DATA_HOME", "").strip()
    )
    click.echo(f"State directory: {config_dir}")
    click.echo(f"Config file    : {config_path}")
    if not explicit_home:
        click.echo(
            "To store OpenJarvis state elsewhere, set OPENJARVIS_HOME=<directory> "
            "(and OPENJARVIS_WORKSPACE=<workspace>)."
        )

    has_existing_state = config_path.exists()
    if not has_existing_state and config_dir.exists():
        try:
            has_existing_state = any(config_dir.iterdir())
        except OSError:
            has_existing_state = False

    if explicit_home or has_existing_state:
        return

    env_accept = os.environ.get("OPENJARVIS_ACCEPT_DEFAULT_HOME", "").strip().lower()
    if confirm_default_home or env_accept in {"1", "true", "yes", "on"}:
        return

    try:
        confirmed = click.confirm(
            f"Create OpenJarvis state directory at {config_dir}?",
            default=False,
        )
    except click.Abort:
        confirmed = False
    if not confirmed:
        raise click.ClickException(
            f"Refused to create state directory at {config_dir} without "
            "confirmation. Set OPENJARVIS_HOME=<directory>, confirm at the prompt, "
            "pass --confirm-default-home, or set OPENJARVIS_ACCEPT_DEFAULT_HOME=1."
        )


def check_and_route(ctx: click.Context) -> None:
    """Called from the root group when no subcommand is invoked.

    Returns None and does nothing if a subcommand is being invoked
    (the user typed something specific like ``jarvis ask``).
    """
    if ctx.invoked_subcommand is not None:
        return

    # Late imports to avoid circular import with cli/__init__.py.
    from openjarvis.cli.chat_cmd import chat as chat_cmd
    from openjarvis.cli.init_cmd import init as init_cmd

    if _cfg.DEFAULT_CONFIG_PATH.exists():
        pick_bare = bool(getattr(ctx, "obj", None) and ctx.obj.get("pick_model_bare"))
        skip = (os.environ.get("JARVIS_SKIP_MODEL_PICK", "") or "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        use_pick = pick_bare or (sys.stdin.isatty() and not skip)
        ctx.invoke(chat_cmd, pick_model=use_pick)
    else:
        ctx.invoke(init_cmd, from_bare_jarvis=True)
