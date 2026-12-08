"""Shell execution tool — run shell commands with security constraints."""

from __future__ import annotations

import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any, List, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.security.path_guard import detect_shell_outside_path
from openjarvis.tools._paths import guard_tool_path, init_path_policy
from openjarvis.tools._stubs import BaseTool, ToolSpec

# Maximum output size per stream (100 KB)
_MAX_OUTPUT_BYTES = 102_400

# Maximum allowed timeout (seconds)
_MAX_TIMEOUT = 300

# Default timeout (seconds)
_DEFAULT_TIMEOUT = 30

logger = logging.getLogger(__name__)

# Keys that the model may pass through via env_passthrough.
# Must also pass the blocklist and sensitive-name checks below.
_ENV_PASSTHROUGH_ALLOWLIST: tuple[str, ...] = (
    "VIRTUAL_ENV",
    "CONDA_DEFAULT_ENV",
    "GOPATH",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "JAVA_HOME",
)

# Prefixes always refused even if present on the allowlist (case-insensitive).
_ENV_PASSTHROUGH_BLOCKLIST_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "PYTHONPATH",
    "PYTHONHOME",
)

# Names containing sensitive substrings are always refused (case-insensitive).
_SENSITIVE_NAME_RE: re.Pattern[str] = re.compile(
    r"KEY|TOKEN|SECRET|PASSWORD",
    re.IGNORECASE,
)


def _filter_env_passthrough(requested: Any) -> List[str]:
    """Filter requested ``env_passthrough`` keys against security policy.

    Check order (case-insensitive via ``key.upper()``):
    1. Blocklist prefixes (``LD_*``, ``DYLD_*``, ``PYTHONPATH``, ``PYTHONHOME``)
    2. Sensitive substrings (``KEY``, ``TOKEN``, ``SECRET``, ``PASSWORD``)
    3. Explicit allowlist (``_ENV_PASSTHROUGH_ALLOWLIST``)

    Non-list inputs and non-string entries are ignored with a warning.
    Refused keys are logged by 64-char capped ``repr`` (or type) -- never values.
    """
    if not isinstance(requested, list):
        logger.warning(
            "env_passthrough ignored: expected list, got %s",
            type(requested).__name__,
        )
        return []

    allowlist_map = {allowed.upper(): allowed for allowed in _ENV_PASSTHROUGH_ALLOWLIST}
    accepted: list[str] = []
    for key in requested:
        if not isinstance(key, str):
            logger.warning(
                "env_passthrough refused: non-string entry (%s)",
                type(key).__name__,
            )
            continue

        upper_key = key.upper()
        safe_key = repr(key[:64])
        if any(
            upper_key.startswith(prefix)
            for prefix in _ENV_PASSTHROUGH_BLOCKLIST_PREFIXES
        ):
            logger.warning(
                "env_passthrough refused: %s (blocklisted prefix)",
                safe_key,
            )
        elif _SENSITIVE_NAME_RE.search(upper_key):
            logger.warning(
                "env_passthrough refused: %s (sensitive name)",
                safe_key,
            )
        elif upper_key not in allowlist_map:
            logger.warning(
                "env_passthrough refused: %s (not in allowlist)",
                safe_key,
            )
        else:
            accepted.append(allowlist_map[upper_key])
    return accepted


# Environment variables always passed through on every platform.
_PORTABLE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "TERM",
)

# Windows needs these to bootstrap ordinary child processes: missing
# SystemRoot breaks Winsock/DNS initialization, while missing LOCALAPPDATA
# can make the Store Python launcher provision a fresh interpreter in cwd.
# Keep them conditional so a POSIX host that happens to define similarly
# named variables does not expand the tool's minimal environment.
_WINDOWS_ENV_KEYS = (
    "SystemRoot",
    "SystemDrive",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
)
_BASE_ENV_KEYS = _PORTABLE_ENV_KEYS + (_WINDOWS_ENV_KEYS if os.name == "nt" else ())


@ToolRegistry.register("shell_exec")
class ShellExecTool(BaseTool):
    """Execute shell commands with a sanitised environment."""

    tool_id = "shell_exec"

    def __init__(
        self,
        allowed_dirs: Optional[List[str]] = None,
        allow_unrestricted_paths: Optional[bool] = None,
    ) -> None:
        self._allowed_dirs, self._allow_unrestricted = init_path_policy(
            allowed_dirs, allow_unrestricted_paths
        )

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="shell_exec",
            description=(
                "Execute a shell command and return its stdout/stderr."
                " Runs with a minimal environment and enforces best-effort"
                " allowed_dirs checks on working_dir and detectable path"
                " arguments (shell commands can obfuscate paths; the real"
                " security control is leaving capability code:execute denied)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command to execute.",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": ("Timeout in seconds (default 30, max 300)."),
                    },
                    "working_dir": {
                        "type": "string",
                        "description": (
                            "Working directory for the command."
                            " Must exist and be a directory."
                        ),
                    },
                    "env_passthrough": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Additional environment variable names"
                            " to pass through from the host."
                        ),
                    },
                },
                "required": ["command"],
            },
            category="system",
            requires_confirmation=True,
            timeout_seconds=60.0,
            required_capabilities=["code:execute"],
        )

    def execute(self, **params: Any) -> ToolResult:
        blocked = self._kill_switch_blocked(
            content="Command blocked: kill switch engaged."
        )
        if blocked is not None:
            return blocked
        command = params.get("command", "")
        if not command:
            return ToolResult(
                tool_name="shell_exec",
                content="No command provided.",
                success=False,
            )

        # Resolve timeout (capped at _MAX_TIMEOUT)
        timeout = params.get("timeout", _DEFAULT_TIMEOUT)
        try:
            timeout = int(timeout)
        except (TypeError, ValueError):
            timeout = _DEFAULT_TIMEOUT
        if timeout < 1:
            timeout = 1
        if timeout > _MAX_TIMEOUT:
            timeout = _MAX_TIMEOUT

        # Validate working_dir
        working_dir = params.get("working_dir")
        if working_dir is not None:
            wd_path = Path(working_dir)
            if not wd_path.exists():
                return ToolResult(
                    tool_name="shell_exec",
                    content=f"Working directory does not exist: {working_dir}",
                    success=False,
                )
            if not wd_path.is_dir():
                return ToolResult(
                    tool_name="shell_exec",
                    content=f"Working directory is not a directory: {working_dir}",
                    success=False,
                )

        from openjarvis.security.file_policy import detect_protected_shell_write

        if reason := detect_protected_shell_write(command, working_dir=working_dir):
            return ToolResult(
                tool_name="shell_exec",
                content=(
                    f"Access denied (N5): shell modification of {reason} is blocked."
                ),
                success=False,
            )

        effective_cwd = working_dir
        if (
            effective_cwd is None
            and self._allowed_dirs
            and not self._allow_unrestricted
            and self._allowed_dirs[0].is_dir()
        ):
            effective_cwd = str(self._allowed_dirs[0])

        if working_dir is not None:
            if denied := guard_tool_path(
                "shell_exec",
                working_dir,
                self._allowed_dirs,
                allow_unrestricted=self._allow_unrestricted,
            ):
                return denied

        if cmd_denied := detect_shell_outside_path(
            command,
            self._allowed_dirs,
            allow_unrestricted=self._allow_unrestricted,
            base_dir=effective_cwd,
        ):
            return ToolResult(
                tool_name="shell_exec",
                content=cmd_denied,
                success=False,
            )

        # Build sanitised environment
        env: dict[str, str] = {}
        for key in _BASE_ENV_KEYS:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val

        raw_passthrough = params.get("env_passthrough")
        if raw_passthrough is not None:
            for key in _filter_env_passthrough(raw_passthrough):
                val = os.environ.get(key)
                if val is not None:
                    env[key] = val

        try:
            result = subprocess.run(
                command,
                # This tool executes shell commands after its confirmation gate.
                shell=True,  # nosec B602
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=effective_cwd,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool_name="shell_exec",
                content=f"Command timed out after {timeout} seconds.",
                success=False,
                metadata={
                    "returncode": -1,
                    "timeout_used": timeout,
                    "working_dir": working_dir,
                },
            )
        except PermissionError as exc:
            return ToolResult(
                tool_name="shell_exec",
                content=f"Permission denied: {exc}",
                success=False,
            )
        except OSError as exc:
            return ToolResult(
                tool_name="shell_exec",
                content=f"OS error: {exc}",
                success=False,
            )

        # Truncate output if needed
        stdout = result.stdout
        stderr = result.stderr
        if len(stdout) > _MAX_OUTPUT_BYTES:
            stdout = stdout[:_MAX_OUTPUT_BYTES] + "\n... (stdout truncated)"
        if len(stderr) > _MAX_OUTPUT_BYTES:
            stderr = stderr[:_MAX_OUTPUT_BYTES] + "\n... (stderr truncated)"

        # Format output
        sections: list[str] = []
        if stdout:
            sections.append(f"=== STDOUT ===\n{stdout}")
        if stderr:
            sections.append(f"=== STDERR ===\n{stderr}")
        content = "\n".join(sections) if sections else "(no output)"

        return ToolResult(
            tool_name="shell_exec",
            content=content,
            success=result.returncode == 0,
            metadata={
                "returncode": result.returncode,
                "timeout_used": timeout,
                "working_dir": working_dir,
            },
        )


__all__ = ["ShellExecTool"]
