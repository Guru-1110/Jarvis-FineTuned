"""Persistent Python REPL tool — maintains state across calls within a session.

Unlike ``CodeInterpreterTool`` (which runs each snippet in a fresh subprocess),
this tool keeps variables, functions, and imports alive across invocations
within a session by spawning an isolated per-session Python worker subprocess.

Security model and honest limitations (defense-in-depth):

1. **Capability gate (F5):** ``ReplTool`` requires ``code:execute`` in
   ``ToolExecutor`` (denied by default under ``CapabilitiesConfig.default_deny``).
2. **AST structural allowlist validation:** Every snippet is parsed and checked
   by :func:`openjarvis.tools.code_interpreter._validate_ast` (via
   :func:`openjarvis.tools._repl_worker.validate_repl_code`) before reaching a
   worker — blocking imports outside ``_SAFE_IMPORT_MODULES``, relative imports,
   private/dunder attribute traversal, and dangerous builtins/module roots.
3. **Isolated worker subprocess:** Each session runs in a dedicated child Python
   process started with ``-I -B -S`` (isolated mode, no ``.pyc``, no ``site``),
   a sanitized environment with host secrets stripped, an isolated empty temporary
   working directory, restricted builtins, and module-attribute stripping on
   safe imports. On POSIX, ``RLIMIT_AS`` and ``RLIMIT_FSIZE=0`` further constrain
   the child; timeouts terminate the whole worker process tree cleanly.
4. **Honest boundary limitation on Windows:** This is defense-in-depth, NOT a
   hard OS/VM security boundary on Windows (where POSIX ``setrlimit`` does not
   exist and the child worker still runs under the invoking user's OS account).
   Untrusted multi-tenant workloads require an OS/container boundary such as
   ``code_interpreter_docker`` / ``ContainerRunner``.
"""

from __future__ import annotations

import os  # noqa: F401 - kept for test monkeypatching parity (setsid/name)
import subprocess  # noqa: F401 - kept for test monkeypatching parity (Popen)
import time
from typing import Any, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.tools._repl_worker import (
    REPL_BLOCKED_LOAD_NAMES as _REPL_BLOCKED_LOAD_NAMES,
)
from openjarvis.tools._repl_worker import (
    REPL_BLOCKED_NAMES as _REPL_BLOCKED_NAMES,
)
from openjarvis.tools._repl_worker import (
    SAFE_IMPORT_MODULES as _SAFE_IMPORT_MODULES,
)
from openjarvis.tools._repl_worker import (
    WORKER_MEMORY_BYTES as _WORKER_MEMORY_BYTES,
)
from openjarvis.tools._repl_worker import (
    ReplWorkerManager,
    UnsafeCodeError,
    _worker_limits,
    validate_repl_code,
)
from openjarvis.tools._stubs import BaseTool, ToolSpec


@ToolRegistry.register("repl")
class ReplTool(BaseTool):
    """Persistent Python REPL backed by per-session isolated worker processes.

    Parameters
    ----------
    timeout:
        Maximum execution time in seconds per call.
    max_output:
        Maximum characters of captured output.
    max_sessions:
        Maximum concurrent sessions (LRU eviction).
    """

    tool_id = "repl"

    def __init__(
        self,
        timeout: float = 30,
        max_output: int = 10000,
        max_sessions: int = 16,
    ) -> None:
        self._timeout = timeout
        self._max_output = max_output
        self._max_sessions = max_sessions
        self._manager = ReplWorkerManager(
            timeout=timeout,
            max_sessions=max_sessions,
            allowed_imports=_SAFE_IMPORT_MODULES,
            expression_repr=True,
            rlm_mode=False,
        )
        self._sessions = self._manager._sessions

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="repl",
            description=(
                "Execute Python code in a persistent REPL session. "
                "Variables, functions, and imports persist across calls "
                "within the same session. Code is AST-validated and runs "
                "in an isolated subprocess."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Python code to execute.",
                    },
                    "session_id": {
                        "type": "string",
                        "description": (
                            "Session ID for state persistence. "
                            "Omit to auto-create a new session."
                        ),
                    },
                    "reset": {
                        "type": "boolean",
                        "description": "Reset the session state before execution.",
                    },
                },
                "required": ["code"],
            },
            category="code",
            requires_confirmation=True,
            metadata={"structured_allow_object_text": True},
        )

    def execute(self, **params: Any) -> ToolResult:
        blocked = self._kill_switch_blocked()
        if blocked is not None:
            return blocked
        code = params.get("code", "")
        session_id: Optional[str] = params.get("session_id")
        reset = bool(params.get("reset", False))

        if not code or not code.strip():
            return ToolResult(
                tool_name="repl",
                content="No code provided.",
                success=False,
            )

        # Structural AST validation — runs before touching or spawning sessions.
        try:
            validate_repl_code(
                code,
                allowed_imports=_SAFE_IMPORT_MODULES,
                extra_blocked_names=_REPL_BLOCKED_NAMES,
                extra_blocked_load_names=_REPL_BLOCKED_LOAD_NAMES,
            )
        except SyntaxError as exc:
            return ToolResult(
                tool_name="repl",
                content=f"SyntaxError: {exc}",
                success=False,
            )
        except UnsafeCodeError as exc:
            return ToolResult(
                tool_name="repl",
                content=f"Blocked by code validation: {exc}",
                success=False,
            )

        try:
            session = self._manager.resolve_session(session_id, reset=reset)
        except Exception as exc:
            return ToolResult(
                tool_name="repl",
                content=f"REPL worker startup error: {exc}",
                success=False,
            )

        outcome = self._manager.exec_code(session, code)

        session.last_used = time.time()
        session.execution_count += 1
        result_sid = session.session_id
        exec_count = session.execution_count

        if outcome.timed_out or session.process.poll() is not None:
            self._manager.close_session(result_sid, immediate=outcome.timed_out)

        output = outcome.output
        if len(output) > self._max_output:
            output = output[: self._max_output] + "\n... (output truncated)"

        return ToolResult(
            tool_name="repl",
            content=output or "(no output)",
            success=outcome.success,
            metadata={
                "session_id": result_sid,
                "execution_count": exec_count,
            },
        )

    def close(self) -> None:
        """Terminate all active worker subprocesses and clean temp directories."""
        self._manager.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


__all__ = [
    "ReplTool",
    "_SAFE_IMPORT_MODULES",
    "_WORKER_MEMORY_BYTES",
    "_worker_limits",
]
