"""Default directory allow-list for the filesystem tools."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, List, Optional, Sequence


def validate_allowed_dirs(allowed_dirs: object) -> List[str]:
    """Validate an active policy without interpreting None as an ambient default."""
    if not isinstance(allowed_dirs, (list, tuple)) or any(
        not isinstance(directory, (str, os.PathLike))
        or not isinstance(os.fspath(directory), str)
        or not os.fspath(directory).strip()
        for directory in allowed_dirs
    ):
        raise ValueError("security.allowed_dirs must be a list of non-empty paths")
    return [os.fspath(directory) for directory in allowed_dirs]


def file_tool_kwargs(name: str, config: Any = None) -> dict[str, List[str]]:
    """Bind native file tools to the caller's config when one was supplied."""
    if name not in {"file_read", "file_write"} or config is None:
        return {}
    return {"allowed_dirs": validate_allowed_dirs(config.security.allowed_dirs)}


def resolve_allowed_dirs(allowed_dirs: Optional[List[str]]) -> List[str]:
    """Return *allowed_dirs*, or ``[security] allowed_dirs`` from the config.

    An explicit empty list keeps the historical unrestricted behaviour. Invalid
    or unreadable configuration must never silently remove a restriction.
    """
    if allowed_dirs is None:
        from openjarvis.core.config import load_config

        allowed_dirs = load_config().security.allowed_dirs
    return validate_allowed_dirs(allowed_dirs)


def resolve_workspace_dirs(
    workspace_dirs: Optional[Sequence[Path | str]] = None,
) -> List[Path]:
    """Resolve trusted workspace roots (defaults to configured allowed_dirs or cwd)."""
    if workspace_dirs is not None:
        return [Path(d).expanduser().resolve() for d in workspace_dirs]
    try:
        from openjarvis.core.config import load_config

        configured = load_config().security.allowed_dirs
        if configured:
            return [Path(d).expanduser().resolve() for d in configured]
    except Exception:
        pass
    return [Path.cwd().resolve()]


def is_path_outside_workspace(
    path: Path | str,
    workspace_dirs: Optional[Sequence[Path | str]] = None,
) -> bool:
    """Return True if *path* resolves outside all trusted workspace directories."""
    try:
        resolved = Path(path).expanduser().resolve()
        roots = resolve_workspace_dirs(workspace_dirs)
        if not roots:
            return True
        return not any(
            resolved == root or resolved.is_relative_to(root) for root in roots
        )
    except Exception:
        # Fail closed: treat unreadable/unresolvable path as external.
        return True
