"""CLI commands for Cloudflare Tunnel management."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import click
import tomllib

from openjarvis.core.config import DEFAULT_CONFIG_PATH
from openjarvis.core.paths import get_config_dir
from openjarvis.security.path_guard import detect_personal_root, normalize_path

_IMPORTED_DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_PATH


def _resolve_tunnel_config_path() -> Path:
    """Return the active ``config.toml`` path without creating state on disk."""
    custom = os.environ.get("OPENJARVIS_CONFIG", "").strip()
    if custom:
        return Path(custom).expanduser().resolve()
    if DEFAULT_CONFIG_PATH != _IMPORTED_DEFAULT_CONFIG_PATH:
        return Path(DEFAULT_CONFIG_PATH)
    return get_config_dir() / "config.toml"


def _validate_allowlist_entry(entry: str) -> str | None:
    """Return an error reason if *entry* is not an explicit safe workspace path."""
    cleaned = entry.strip()
    if not cleaned:
        return "Workspace allowlist contains an empty entry."
    expanded = Path(os.path.expanduser(cleaned))
    if not expanded.is_absolute():
        return (
            f"Workspace allowlist entry {cleaned!r} must be an explicit "
            "absolute path (not relative or '.')."
        )
    norm = normalize_path(expanded)
    if norm.parent == norm:
        return f"Workspace allowlist entry {cleaned!r} cannot be a filesystem root."
    personal = detect_personal_root(norm)
    if personal is not None:
        label, _ = personal
        return f"Workspace allowlist entry {cleaned!r} points to your {label}."
    return None


def validate_tunnel_preflight() -> list[str]:
    """Verify API auth and an explicit workspace allowlist before starting a tunnel."""
    reasons: list[str] = []
    cfg_path = _resolve_tunnel_config_path()
    parsed: dict[str, Any] = {}
    if cfg_path.exists():
        try:
            parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return [f"Cannot parse configuration {cfg_path}: {exc}"]

    server_sec = parsed.get("server")
    auth_sec = server_sec.get("auth") if isinstance(server_sec, dict) else None
    cfg_key = (
        auth_sec.get("api_key", "")
        if isinstance(auth_sec, dict) and isinstance(auth_sec.get("api_key"), str)
        else ""
    )
    env_key = os.environ.get("OPENJARVIS_API_KEY", "").strip()
    if not env_key and not cfg_key.strip():
        reasons.append(
            "API auth is not configured. Set OPENJARVIS_API_KEY or "
            "[server.auth].api_key in config.toml before starting a tunnel."
        )

    security_sec = parsed.get("security")
    if not isinstance(security_sec, dict):
        security_sec = {}

    if security_sec.get("allow_unrestricted_paths") is True:
        reasons.append(
            "[security].allow_unrestricted_paths = true is enabled; "
            "refusing to expose unrestricted filesystem access."
        )

    entries: list[str] | None = None
    if "allowed_dirs" in security_sec:
        raw_allowed = security_sec["allowed_dirs"]
        if (
            not isinstance(raw_allowed, list)
            or not raw_allowed
            or any(
                not isinstance(item, str) or not item.strip() for item in raw_allowed
            )
        ):
            reasons.append(
                "[security].allowed_dirs is empty or invalid; configure at least "
                "one explicit workspace directory."
            )
        else:
            entries = [item.strip() for item in raw_allowed]
    else:
        raw_ws = os.environ.get("OPENJARVIS_WORKSPACE", "").strip()
        if raw_ws:
            parts = [part.strip() for part in raw_ws.split(os.pathsep) if part.strip()]
            if parts:
                entries = parts

    if entries is None and "allowed_dirs" not in security_sec:
        reasons.append(
            "No explicit workspace allowlist is configured. Set OPENJARVIS_WORKSPACE "
            "or [security].allowed_dirs to an explicit absolute workspace directory."
        )
    elif entries is not None:
        for entry in entries:
            err = _validate_allowlist_entry(entry)
            if err:
                reasons.append(err)

    return reasons


@click.group("tunnel", invoke_without_command=True)
@click.option("--port", default=8000, help="Local port to tunnel.")
@click.pass_context
def tunnel(ctx: click.Context, port: int) -> None:
    """Start a Cloudflare tunnel or manage config."""
    if ctx.invoked_subcommand is not None:
        return
    issues = validate_tunnel_preflight()
    if issues:
        click.echo("Refusing to start Cloudflare tunnel:")
        for issue in issues:
            click.echo(f"  - {issue}")
        sys.exit(1)

    # Default behavior: start the tunnel
    if not shutil.which("cloudflared"):
        click.echo("Error: cloudflared is not installed.")
        click.echo(
            "Install it from: "
            "https://developers.cloudflare.com/"
            "cloudflare-one/connections/"
            "connect-networks/downloads/"
        )
        sys.exit(1)

    click.echo(f"Starting Cloudflare tunnel to localhost:{port}...")
    click.echo("Press Ctrl+C to stop.\n")

    try:
        subprocess.run(
            [
                "cloudflared",
                "tunnel",
                "--url",
                f"http://localhost:{port}",
            ],
            check=True,
        )
    except KeyboardInterrupt:
        click.echo("\nTunnel stopped.")
    except subprocess.CalledProcessError as e:
        click.echo(f"Tunnel failed: {e}")
        sys.exit(1)


@tunnel.command("status")
def status() -> None:
    """Show current tunnel configuration."""
    config_path = DEFAULT_CONFIG_PATH
    if not config_path.exists():
        click.echo("No config file found.")
        return

    content = config_path.read_text(encoding="utf-8")
    if "public_url" in content:
        for line in content.splitlines():
            if "public_url" in line:
                click.echo(f"Configured tunnel URL: {line.split('=', 1)[1].strip()}")
                return
    click.echo("No tunnel URL configured.")

    if shutil.which("cloudflared"):
        click.echo("cloudflared: installed")
    else:
        click.echo("cloudflared: not installed")
