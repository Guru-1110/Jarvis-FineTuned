"""File sensitivity policy — block access to secrets, credentials, and keys."""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Union

DEFAULT_SENSITIVE_PATTERNS: frozenset[str] = frozenset(
    {
        ".env",
        ".env.*",
        "*.env",
        ".secret",
        "*.secrets",
        "credentials.*",
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        "*.jks",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "id_ecdsa_sk",
        "id_ed25519_sk",
        "*.kdbx",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        ".pgpass",
        ".netrc",
        ".git-credentials",
        "credentials",
        "shadow",
        "gshadow",
        "pass.txt",
        "password.txt",
        "passwords.txt",
    }
)


def is_sensitive_file(path: Union[str, Path]) -> bool:
    """Return ``True`` if *path* matches a sensitive file pattern.

    Checks the original path, symlink targets, and resolved path against
    ``DEFAULT_SENSITIVE_PATTERNS``. A symlink must not bypass the policy by
    hiding a sensitive name anywhere in its chain.
    Uses the Rust implementation when available, falls back to Python.
    """
    try:
        from openjarvis._rust_bridge import get_rust_module

        _rust = get_rust_module()
        check = _rust.is_sensitive_file
    except ImportError:
        check = _is_sensitive_file_py

    return any(check(str(candidate)) for candidate in _paths_for_policy(Path(path)))


def _paths_for_policy(path: Path) -> Iterator[Path]:
    """Keep sensitive names that full resolution would discard."""
    yield path
    candidate = path
    for _ in range(40):
        try:
            target = candidate.readlink()
        except OSError:
            break
        candidate = target if target.is_absolute() else candidate.parent / target
        yield candidate

    try:
        # Also resolve symlinks in parent directories and normalize the target.
        yield path.resolve(strict=False)
    except (OSError, RuntimeError):
        # Missing files and loops retain the checks above. The filesystem
        # operation will report its own error when a path is not usable.
        return


def _is_sensitive_file_py(path_str: str) -> bool:
    """Pure-Python fallback for sensitive file detection."""
    import fnmatch

    # Compare case-insensitively: on macOS and Windows ".ENV" or "Id_Rsa" name
    # the same file as ".env" / "id_rsa". The patterns are all lowercase.
    p = Path(path_str)
    name = p.name.lower()
    # Match both the literal name and its Win32-compatible basename. NTFS
    # streams and trailing dots/spaces must not hide a credential filename.
    alias = name.partition(":")[0].rstrip(" .")
    full = str(p).lower()
    for pattern in DEFAULT_SENSITIVE_PATTERNS:
        if any(fnmatch.fnmatchcase(value, pattern) for value in (name, alias, full)):
            return True
    return False


def filter_sensitive_paths(paths: Iterable[Union[str, Path]]) -> List[Path]:
    """Return only non-sensitive paths from *paths*."""
    return [Path(p) for p in paths if not is_sensitive_file(p)]


# ---------------------------------------------------------------------------
# N5: Non-disableable self-modification protection
# ---------------------------------------------------------------------------

_PACKAGE_ROOT = Path(os.path.realpath(Path(__file__).resolve().parent.parent))

_PROTECTED_SECURITY_FILENAMES: frozenset[str] = frozenset(
    {
        "audit.db",
        "audit.db-wal",
        "audit.db-shm",
        "audit.db-journal",
        "kill_switch.json",
        "approvals.db",
        "approvals.db-wal",
        "approvals.db-shm",
        "approvals.db-journal",
        "config.toml",
        ".vault_key",
    }
)

_REGISTERED_POLICY_PATHS: set[str] = set()

_SHELL_MUTATING_COMMANDS: frozenset[str] = frozenset(
    {
        "rm",
        "rmdir",
        "del",
        "erase",
        "unlink",
        "mv",
        "move",
        "ren",
        "rename",
        "cp",
        "copy",
        "xcopy",
        "robocopy",
        "touch",
        "truncate",
        "chmod",
        "chown",
        "chgrp",
        "ln",
        "mklink",
        "install",
        "patch",
        "sed",
        "tee",
        "dd",
        "sqlite3",
        "set-content",
        "add-content",
        "out-file",
        "copy-item",
        "move-item",
        "remove-item",
        "new-item",
        "clear-content",
        "rename-item",
    }
)

_SHELL_INLINE_INTERPRETERS: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "py",
        "perl",
        "ruby",
        "node",
        "bash",
        "sh",
        "zsh",
        "dash",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)

_SHELL_INLINE_FLAGS: frozenset[str] = frozenset(
    {"-c", "-e", "/c", "/k", "-command", "-encodedcommand"}
)

_SHELL_WRITE_HINTS: tuple[str, ...] = (
    ">",
    "write",
    "open(",
    "unlink",
    "remove",
    "rmtree",
    "rmdir",
    "rename",
    "replace",
    "shutil",
    "sed ",
    "touch",
    "truncate",
    "set-content",
    "add-content",
    "out-file",
    "remove-item",
    "copy-item",
    "move-item",
    "sqlite3",
    "attach",
    "insert ",
    "update ",
    "delete ",
    "drop ",
    "alter ",
)


def _norm_key(path: Union[str, Path]) -> str:
    """Normalize a path case-insensitively (on Windows) after realpath."""
    raw = os.path.abspath(str(path))
    resolved = os.path.realpath(raw)
    return os.path.normcase(os.path.normpath(resolved))


def register_protected_policy_path(path: Union[str, Path]) -> None:
    """Register an active policy JSON file path as protected from agent edits."""
    text = str(path).strip()
    if not text:
        return
    _REGISTERED_POLICY_PATHS.add(_norm_key(text))


def _all_candidate_paths(
    raw_path: Union[str, Path],
    *,
    working_dir: Optional[Union[str, Path]] = None,
) -> List[Path]:
    """Expand raw, cwd-relative, symlink-chain, and ancestor-resolved paths."""
    text = str(raw_path).strip()
    if not text:
        return []
    bases: List[Path] = []
    base = Path(text)
    bases.append(base)
    if working_dir is not None and not base.is_absolute():
        bases.append(Path(working_dir) / base)

    candidates: List[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    for b in bases:
        for p in _paths_for_policy(b):
            _add(p)
        try:
            abs_p = Path(os.path.abspath(str(b)))
            _add(abs_p)
            _add(Path(os.path.realpath(str(abs_p))))
        except OSError:
            pass
        # Resolve through symlinked parent dirs for non-existent child paths.
        cur = Path(os.path.abspath(str(b)))
        tail_parts: List[str] = []
        while not os.path.lexists(str(cur)):
            parent = cur.parent
            if parent == cur:
                break
            tail_parts.append(cur.name)
            cur = parent
        if tail_parts:
            try:
                anc_real = Path(os.path.realpath(str(cur)))
                _add(anc_real.joinpath(*reversed(tail_parts)))
            except OSError:
                pass
    return candidates


def _is_under_src_openjarvis(candidate: Path) -> bool:
    """Return True if *candidate* falls inside ``src/openjarvis/**``."""
    pkg_norm = _norm_key(_PACKAGE_ROOT).rstrip(os.sep)
    cand_norm = _norm_key(candidate).rstrip(os.sep)
    if cand_norm == pkg_norm or cand_norm.startswith(pkg_norm + os.sep):
        return True
    parts = [p.lower() for p in Path(os.path.normpath(str(candidate))).parts]
    for i in range(len(parts) - 1):
        if parts[i] == "src" and parts[i + 1] == "openjarvis":
            return True
    return False


def protected_path_reason(
    path: Union[str, Path],
    *,
    working_dir: Optional[Union[str, Path]] = None,
) -> Optional[str]:
    """Return a denial reason if *path* targets protected source or security state."""
    for candidate in _all_candidate_paths(path, working_dir=working_dir):
        if _norm_key(candidate) in _REGISTERED_POLICY_PATHS:
            return "protected capability policy file"
        for part in candidate.parts:
            lower = part.lower().partition(":")[0].rstrip(" .")
            if lower in _PROTECTED_SECURITY_FILENAMES:
                return f"protected security state file ({lower})"
        if _is_under_src_openjarvis(candidate):
            return "protected package source (src/openjarvis)"
    return None


def is_protected_system_path(
    path: Union[str, Path],
    *,
    working_dir: Optional[Union[str, Path]] = None,
) -> bool:
    """Return ``True`` if *path* resolves to protected source or security state."""
    return protected_path_reason(path, working_dir=working_dir) is not None


def extract_patch_paths(patch_text: str) -> List[str]:
    """Extract target/source file paths referenced in a unified diff patch."""
    paths: List[str] = []
    for raw_line in patch_text.splitlines():
        line = raw_line.strip()
        if line.startswith(("--- ", "+++ ")):
            path_part = line[4:].split("\t", 1)[0].strip()
            if path_part.startswith(("a/", "b/", "a\\", "b\\")):
                path_part = path_part[2:]
            if path_part and path_part != "/dev/null":
                paths.append(path_part)
        elif line.startswith(("rename from ", "rename to ", "copy to ")):
            path_part = line.split(" ", 2)[2].strip()
            if path_part:
                paths.append(path_part)
    return paths


def _tokenize_shell_fragments(command: str) -> List[str]:
    """Split a shell command into candidate tokens while preserving Windows paths."""
    tokens: List[str] = []
    try:
        raw_tokens = shlex.split(command, posix=False)
    except ValueError:
        raw_tokens = command.split()

    for tok in raw_tokens:
        cleaned = tok.strip().strip("\"'")
        if cleaned:
            tokens.append(cleaned)
        for sub in re.split(r"[;|&<>\s=(),`]+", tok):
            sub_clean = sub.strip("\"'")
            if sub_clean and sub_clean not in tokens:
                tokens.append(sub_clean)
    return tokens


def detect_protected_shell_write(
    command: str,
    *,
    working_dir: Optional[Union[str, Path]] = None,
) -> Optional[str]:
    """Return a denial reason if *command* attempts shell modification of N5 paths."""
    if not isinstance(command, str) or not command.strip():
        return None

    lowered_cmd = command.lower()
    has_redirect = bool(re.search(r"(?:^|[\s\w])(?:>>|>\||[0-9&]?>)", command))
    tokens = _tokenize_shell_fragments(command)
    lower_tokens = [Path(t).name.lower() for t in tokens]

    has_mutating_cmd = any(t in _SHELL_MUTATING_COMMANDS for t in lower_tokens)
    has_sed_inplace = "sed" in lower_tokens and any(
        t == "-i" or t.startswith("-i") for t in tokens
    )
    has_git_write = "git" in lower_tokens and any(
        t
        in {
            "checkout",
            "reset",
            "clean",
            "restore",
            "rm",
            "mv",
            "apply",
            "am",
            "commit",
        }
        for t in lower_tokens
    )
    has_inline_code = any(t in _SHELL_INLINE_INTERPRETERS for t in lower_tokens) and (
        any(t.lower() in _SHELL_INLINE_FLAGS for t in tokens)
        or any(hint in lowered_cmd for hint in _SHELL_WRITE_HINTS)
        or "<<" in command
    )

    if not (
        has_redirect
        or has_mutating_cmd
        or has_sed_inplace
        or has_git_write
        or has_inline_code
    ):
        return None

    for tok in tokens:
        reason = protected_path_reason(tok, working_dir=working_dir)
        if reason is not None:
            return reason

    for reg_path in _REGISTERED_POLICY_PATHS:
        reg_name = Path(reg_path).name.lower()
        if reg_name and reg_name in lowered_cmd:
            return "protected capability policy file"
    return None


_ATTACH_SQL_RE = re.compile(
    r"\b(?:ATTACH(?:\s+DATABASE)?|VACUUM\s+INTO)\s+['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


def check_tool_self_modification(
    tool_name: str,
    params: Dict[str, Any],
    *,
    working_dir: Optional[Union[str, Path]] = None,
) -> Optional[str]:
    """Check whether invoking *tool_name* with *params* would modify N5 targets."""
    effective_wd = params.get("working_dir") or working_dir

    def _check(val: Any) -> Optional[str]:
        if isinstance(val, (str, Path)) and str(val).strip():
            return protected_path_reason(val, working_dir=effective_wd)
        return None

    if tool_name in {"file_write", "browser_screenshot"}:
        return _check(params.get("path"))

    if tool_name == "apply_patch":
        patch = params.get("patch", "")
        if isinstance(patch, str):
            for p in extract_patch_paths(patch):
                if reason := _check(p):
                    return reason
                if reason := _check(f"{p}.bak"):
                    return reason
        return None

    if tool_name in {"shell_exec", "docker_shell_exec"}:
        cmd = params.get("command", "")
        if isinstance(cmd, str):
            if reason := detect_protected_shell_write(cmd, working_dir=effective_wd):
                return reason
        return _check(params.get("workspace"))

    if tool_name == "db_query":
        query = params.get("query", "")
        if isinstance(query, str):
            for match in _ATTACH_SQL_RE.finditer(query):
                if reason := _check(match.group(1)):
                    return reason
        if not params.get("read_only", True):
            return _check(params.get("db_path"))
        return None

    if tool_name == "git_commit":
        repo_wd = params.get("repo_path") or effective_wd
        if reason := _check(params.get("repo_path")):
            return reason
        files = params.get("files")
        if isinstance(files, str):
            file_items = [item.strip() for item in files.split(",") if item.strip()]
        elif isinstance(files, list):
            file_items = list(files)
        else:
            file_items = []
        for item in file_items:
            if reason := protected_path_reason(item, working_dir=repo_wd):
                return reason
        return None

    if tool_name == "skill_manage":
        action = str(params.get("action", "")).strip().lower()
        name = str(params.get("name", "")).strip()
        if action in {"create", "delete", "update", "write"} or action not in {
            "list",
            "load",
        }:
            if "/" in name or "\\" in name or ".." in name:
                return "path traversal in skill name"
            if name:
                if reason := _check(name):
                    return reason
        return None

    if tool_name == "image_generate":
        return _check(params.get("output_path"))

    if tool_name == "text_to_speech":
        return _check(params.get("output_dir"))

    # Generic fallback for any indirect tool supplying path-writing arguments.
    if tool_name != "file_read":
        for key in (
            "output_path",
            "output_dir",
            "target_path",
            "dest_path",
            "destination",
        ):
            if reason := _check(params.get(key)):
                return reason
    return None


__all__ = [
    "DEFAULT_SENSITIVE_PATTERNS",
    "check_tool_self_modification",
    "detect_protected_shell_write",
    "extract_patch_paths",
    "filter_sensitive_paths",
    "is_protected_system_path",
    "is_sensitive_file",
    "protected_path_reason",
    "register_protected_policy_path",
]
