"""Default directory allow-list for the filesystem tools."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, List, Optional, Sequence

if TYPE_CHECKING:
    from openjarvis.core.types import ToolResult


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


def validate_allow_unrestricted_paths(value: object) -> bool:
    """Validate the explicit opt-in flag for unrestricted path access."""
    if not isinstance(value, bool):
        raise ValueError("security.allow_unrestricted_paths must be a boolean")
    return value


def file_tool_kwargs(name: str, config: Any = None) -> dict[str, Any]:
    """Bind path-guarded native tools to the caller's config when one was supplied."""
    from openjarvis.security.path_guard import PATH_GUARDED_TOOLS

    if name not in PATH_GUARDED_TOOLS or config is None:
        return {}
    kwargs: dict[str, Any] = {
        "allowed_dirs": validate_allowed_dirs(config.security.allowed_dirs),
    }
    unrestricted = validate_allow_unrestricted_paths(
        getattr(config.security, "allow_unrestricted_paths", False)
    )
    if unrestricted:
        kwargs["allow_unrestricted_paths"] = True
    return kwargs


def init_path_policy(
    allowed_dirs: Optional[List[str]] = None,
    allow_unrestricted_paths: Optional[bool] = None,
) -> tuple[List[Path], bool]:
    """Return ``(resolved_allowed_dirs, allow_unrestricted)`` for a tool constructor."""
    dirs, unrestricted = resolve_path_policy(allowed_dirs, allow_unrestricted_paths)
    return [Path(d).expanduser().resolve() for d in dirs], unrestricted


def guard_tool_path(
    tool_name: str,
    path: Path | str,
    allowed_dirs: Sequence[Path | str],
    *,
    allow_unrestricted: bool = False,
    base_dir: Optional[Path | str] = None,
) -> Optional["ToolResult"]:
    """Return a denied ``ToolResult`` if *path* is outside *allowed_dirs*."""
    from openjarvis.core.types import ToolResult
    from openjarvis.security.path_guard import check_path_allowed

    err = check_path_allowed(
        path,
        allowed_dirs,
        allow_unrestricted=allow_unrestricted,
        base_dir=base_dir,
    )
    if err is None:
        return None
    return ToolResult(tool_name=tool_name, content=err, success=False)


def resolve_path_policy(
    allowed_dirs: Optional[List[str]],
    allow_unrestricted_paths: Optional[bool] = None,
) -> tuple[List[str], bool]:
    """Resolve ``(allowed_dirs, allow_unrestricted_paths)`` without silent widening.

    An explicit empty ``allowed_dirs = []`` denies all paths unless
    ``allow_unrestricted_paths`` is explicitly ``True``. When both arguments are
    ``None``, loads ``[security]`` from config. Invalid or unreadable
    configuration raises rather than relaxing restrictions.
    """
    if allow_unrestricted_paths is not None:
        allow_unrestricted = validate_allow_unrestricted_paths(allow_unrestricted_paths)
    else:
        allow_unrestricted = False

    if allowed_dirs is None:
        if allow_unrestricted_paths is True:
            return [], True
        from openjarvis.core.config import load_config

        security = load_config().security
        allowed_dirs = security.allowed_dirs
        if allow_unrestricted_paths is None:
            allow_unrestricted = validate_allow_unrestricted_paths(
                getattr(security, "allow_unrestricted_paths", False)
            )
    return validate_allowed_dirs(allowed_dirs), allow_unrestricted


def resolve_allowed_dirs(allowed_dirs: Optional[List[str]]) -> List[str]:
    """Return *allowed_dirs*, or ``[security] allowed_dirs`` from the config.

    An explicit empty list keeps zero allowed directories (deny-all unless
    ``allow_unrestricted_paths`` is explicitly enabled). Invalid or unreadable
    configuration never silently removes a restriction.
    """
    dirs, _ = resolve_path_policy(allowed_dirs, False)
    return dirs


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
