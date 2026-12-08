"""Shared filesystem boundary and safe-startup path guards."""

from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path
from typing import Optional, Sequence

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_PERSONAL_SUBFOLDERS = ("Desktop", "Documents", "Downloads")

PATH_GUARDED_TOOLS: frozenset[str] = frozenset(
    {
        "file_read",
        "file_write",
        "memory_index",
        "pdf_extract",
        "git_status",
        "git_diff",
        "git_log",
        "git_commit",
        "audio_transcribe",
        "apply_patch",
        "db_query",
        "browser_screenshot",
        "shell_exec",
    }
)


def normalize_path(path: Path | str) -> Path:
    """Expand ``~``, resolve symlinks/junctions and ``..``, and normalise case."""
    expanded = os.path.expanduser(os.fspath(path))
    resolved = Path(expanded).resolve()
    return Path(os.path.normcase(os.path.abspath(str(resolved))))


def _home_candidates() -> list[Path]:
    """Return resolved candidate user home directories without listing them."""
    candidates: list[Path] = []
    try:
        candidates.append(Path.home())
    except RuntimeError:
        pass
    for env_key in ("HOME", "USERPROFILE"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            candidates.append(Path(raw))

    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        norm = normalize_path(candidate)
        key = str(norm)
        if key not in seen:
            seen.add(key)
            unique.append(norm)
    return unique


def detect_personal_root(
    cwd: Optional[Path | str] = None,
) -> tuple[str, Path] | None:
    """Return ``(label, resolved_path)`` if *cwd* is a profile or personal root folder.

    Matches exact personal roots (user home, Desktop, Documents, Downloads,
    and OneDrive roots) while permitting nested subdirectories such as a
    project checkout inside ``~/Downloads/OpenJarvis``.
    """
    target = normalize_path(cwd if cwd is not None else Path.cwd())
    target_key = str(target)

    for od_var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        raw = os.environ.get(od_var, "").strip()
        if raw and target_key == str(normalize_path(raw)):
            return (f"{od_var} root directory", Path(raw).expanduser().resolve())

    for home in _home_candidates():
        if target_key == str(home):
            return ("user home directory", target)
        for sub in _PERSONAL_SUBFOLDERS:
            if target_key == str(normalize_path(home / sub)):
                return (f"personal {sub} folder", target)
        if target_key == str(normalize_path(home / "OneDrive")):
            return ("OneDrive root directory", target)
        if str(target.parent) == str(home) and target.name.lower().startswith(
            "onedrive"
        ):
            return ("OneDrive root directory", target)

    return None


def _safe_workspace_hint() -> str:
    """Return a human-readable workspace path suggestion without side effects."""
    raw_ws = os.environ.get("OPENJARVIS_WORKSPACE", "").strip()
    if raw_ws:
        first = raw_ws.split(os.pathsep)[0].strip()
        if first:
            return str(Path(first).expanduser().resolve())
    try:
        from openjarvis.core.paths import get_workspace_dir

        return str(get_workspace_dir())
    except Exception:
        return "<OPENJARVIS_HOME>/workspace"


def is_personal_cwd_override_enabled() -> bool:
    """Return True if ``OPENJARVIS_ALLOW_PERSONAL_CWD`` permits a personal cwd."""
    raw = os.environ.get("OPENJARVIS_ALLOW_PERSONAL_CWD", "").strip().lower()
    return raw in _TRUTHY


def ensure_safe_startup_cwd(
    *,
    cwd: Optional[Path | str] = None,
    allow_override: bool = False,
) -> Optional[str]:
    """Return an error message if *cwd* is an unsafe personal root, else ``None``."""
    if allow_override or is_personal_cwd_override_enabled():
        return None
    match = detect_personal_root(cwd)
    if match is None:
        return None
    label, resolved = match
    safe_ws = _safe_workspace_hint()
    return (
        f"Refusing to start from {label} ({resolved}). "
        f"Switch to a dedicated workspace directory such as '{safe_ws}' "
        "(configured via OPENJARVIS_WORKSPACE or OPENJARVIS_HOME/workspace), "
        "or explicitly override with '--allow-personal-cwd' / "
        "'OPENJARVIS_ALLOW_PERSONAL_CWD=1'."
    )


def _resolve_candidate(
    path: Path | str,
    *,
    base_dir: Optional[Path | str] = None,
) -> Path:
    """Resolve *path* (expanding ``~``, joining *base_dir* when relative)."""
    expanded = Path(os.path.expanduser(os.fspath(path)))
    if not expanded.is_absolute() and base_dir is not None:
        base = Path(os.path.expanduser(os.fspath(base_dir)))
        expanded = base / expanded
    return normalize_path(expanded)


def is_path_within(
    path: Path | str,
    allowed_dirs: Sequence[Path | str],
    *,
    allow_unrestricted: bool = False,
    base_dir: Optional[Path | str] = None,
) -> bool:
    """Return True if *path* stays within at least one directory in *allowed_dirs*.

    Resolves symlinks, Windows NTFS junctions, and ``..`` segments, and
    normalises case on Windows. An empty *allowed_dirs* denies all paths unless
    *allow_unrestricted* is explicitly ``True``.
    """
    if allow_unrestricted:
        return True
    if not allowed_dirs:
        return False
    try:
        resolved = _resolve_candidate(path, base_dir=base_dir)
    except OSError:
        return False
    for root_raw in allowed_dirs:
        try:
            root = normalize_path(root_raw)
        except OSError:
            continue
        if resolved == root or resolved.is_relative_to(root):
            return True
    return False


def check_path_allowed(
    path: Path | str,
    allowed_dirs: Sequence[Path | str],
    *,
    allow_unrestricted: bool = False,
    base_dir: Optional[Path | str] = None,
) -> Optional[str]:
    """Return an ``Access denied`` error message if *path* is outside *allowed_dirs*."""
    if is_path_within(
        path,
        allowed_dirs,
        allow_unrestricted=allow_unrestricted,
        base_dir=base_dir,
    ):
        return None
    if not allowed_dirs and not allow_unrestricted:
        return (
            f"Access denied: {path} is outside allowed directories "
            "(allowed_dirs is empty)."
        )
    return f"Access denied: {path} is outside allowed directories."


_URL_PREFIXES = ("http://", "https://", "mailto:", "ws://", "wss://")
_INLINE_CODE_FLAGS = frozenset({"-c", "-e", "--command", "-command", "-encodedcommand"})
_HOME_ENV_PATH_RE = re.compile(
    r"(?:%USERPROFILE%|%HOME%|%OneDrive(?:Consumer|Commercial)?%|"
    r"\$env:(?:USERPROFILE|HOME)|\$(?:HOME|USERPROFILE)\b)",
    re.IGNORECASE,
)
_EMBEDDED_PATH_RE = re.compile(
    r"(?:"
    r"[A-Za-z]:[\\/][^\s'\"`;,|&<>()]+"
    r"|\\\\[^\s'\"`;,|&<>()]+"
    r"|(?:~|\.\.)[\\/][^\s'\"`;,|&<>()]*"
    r"|(?<=['\"])/(?:[^\s'\"`;,|&<>()]+)"
    r")"
)


def _check_shell_token_path(
    token: str,
    allowed_dirs: Sequence[Path | str],
    *,
    allow_unrestricted: bool,
    base_dir: Optional[Path | str],
) -> Optional[str]:
    """Return an error string if *token* refers to a path outside *allowed_dirs*."""
    tok = token.strip().strip("\"'")
    if not tok or tok.lower().startswith(_URL_PREFIXES):
        return None
    if _HOME_ENV_PATH_RE.search(tok):
        expanded = os.path.expandvars(tok)
        if _HOME_ENV_PATH_RE.search(expanded):
            return (
                f"Access denied: {tok} resolves to user home "
                "outside allowed directories."
            )
        return check_path_allowed(
            expanded,
            allowed_dirs,
            allow_unrestricted=allow_unrestricted,
            base_dir=base_dir,
        )

    is_windows_drive = bool(re.match(r"^[A-Za-z]:", tok))
    is_win_switch = os.name == "nt" and bool(re.match(r"^/[A-Za-z]{1,2}$", tok))
    is_posix_abs = tok.startswith("/") and len(tok) > 1 and not is_win_switch
    is_tilde_or_parent = (
        tok in {"~", ".."}
        or tok.startswith(("~/", "~\\", "../", "..\\"))
        or ".." in Path(tok).parts
    )
    has_sep = "/" in tok or "\\" in tok

    if (
        is_windows_drive
        or tok.startswith("\\\\")
        or is_posix_abs
        or is_tilde_or_parent
        or has_sep
    ):
        return check_path_allowed(
            tok,
            allowed_dirs,
            allow_unrestricted=allow_unrestricted,
            base_dir=base_dir,
        )

    # Bare filename/symlink inside base_dir that links outside allowed_dirs.
    if base_dir is not None and not tok.startswith("-"):
        candidate = Path(os.path.expanduser(os.fspath(base_dir))) / tok
        try:
            if candidate.is_symlink() or candidate.exists():
                return check_path_allowed(
                    candidate,
                    allowed_dirs,
                    allow_unrestricted=allow_unrestricted,
                )
        except OSError:
            return None
    return None


def _is_sys_executable(token: str) -> bool:
    """Return True if *token* resolves to the running Python interpreter binary."""
    try:
        return normalize_path(token.strip().strip("\"'")) == normalize_path(
            sys.executable
        )
    except OSError:
        return False


def detect_shell_outside_path(
    command: str,
    allowed_dirs: Sequence[Path | str],
    *,
    allow_unrestricted: bool = False,
    base_dir: Optional[Path | str] = None,
) -> Optional[str]:
    """Best-effort check for shell arguments or paths escaping *allowed_dirs*."""
    if allow_unrestricted:
        return None
    if not allowed_dirs:
        return (
            f"Access denied: command rejected because allowed_dirs is empty "
            f"({command!r})."
        )
    if not isinstance(command, str) or not command.strip():
        return None

    # 1. Catch embedded absolute, home, or traversal paths inside inline code/strings.
    for home_match in _HOME_ENV_PATH_RE.finditer(command):
        if err := _check_shell_token_path(
            home_match.group(0),
            allowed_dirs,
            allow_unrestricted=False,
            base_dir=base_dir,
        ):
            return err

    for match in _EMBEDDED_PATH_RE.finditer(command):
        lit = match.group(0)
        if _is_sys_executable(lit):
            continue
        if err := check_path_allowed(
            lit,
            allowed_dirs,
            allow_unrestricted=False,
            base_dir=base_dir,
        ):
            return err

    # 2. Parse shell tokens per pipeline/command segment.
    try:
        tokens = shlex.split(command, posix=(os.name != "nt"))
    except ValueError:
        tokens = command.split()

    expect_command = True
    expect_inline_code = False
    expect_redirect_target = False
    for raw_tok in tokens:
        tok = raw_tok.strip().strip("\"'")
        if not tok:
            continue
        if tok in {"&&", "||", ";", "|", "&"}:
            expect_command = True
            expect_inline_code = False
            expect_redirect_target = False
            continue
        if tok in {">", ">>", "<", "2>", "2>>", "&>", "1>"}:
            expect_redirect_target = True
            continue
        if redir := re.match(r"^(?:>>?|<<?|2>>?|&>|1>)(.+)$", tok):
            if err := _check_shell_token_path(
                redir.group(1),
                allowed_dirs,
                allow_unrestricted=False,
                base_dir=base_dir,
            ):
                return err
            expect_redirect_target = False
            continue
        if expect_inline_code:
            # Inline code already scanned by regex above; do not treat entire
            # script snippet as a single path token.
            expect_inline_code = False
            continue
        if expect_redirect_target:
            if err := _check_shell_token_path(
                tok,
                allowed_dirs,
                allow_unrestricted=False,
                base_dir=base_dir,
            ):
                return err
            expect_redirect_target = False
            continue
        if expect_command:
            expect_command = False
            if tok == ".." or tok.startswith(("~/", "~\\", "../", "..\\")):
                if err := _check_shell_token_path(
                    tok,
                    allowed_dirs,
                    allow_unrestricted=False,
                    base_dir=base_dir,
                ):
                    return err
            continue

        if tok.lower() in _INLINE_CODE_FLAGS:
            expect_inline_code = True
            continue

        if "=" in tok and not tok.startswith("="):
            _, _, rhs = tok.partition("=")
            if rhs:
                if err := _check_shell_token_path(
                    rhs,
                    allowed_dirs,
                    allow_unrestricted=False,
                    base_dir=base_dir,
                ):
                    return err
            continue

        if not _is_sys_executable(tok):
            if err := _check_shell_token_path(
                tok,
                allowed_dirs,
                allow_unrestricted=False,
                base_dir=base_dir,
            ):
                return err

    return None
