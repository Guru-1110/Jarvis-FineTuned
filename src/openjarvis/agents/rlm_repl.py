"""Sandboxed REPL environment for the RLM agent.

Provides a persistent Python namespace with host-bridged helper functions
(``llm_query``, ``llm_batch``, ``tool_call``, ``FINAL``, ``FINAL_VAR``)
that the RLM agent's generated code uses to decompose context and invoke
OpenJarvis tools across an isolated worker subprocess.

Security model and honest limitations (defense-in-depth):

1. **Capability gate (F5):** When driven by :class:`RLMAgent`, ``rlm_repl``
   and any invoked tools execute through :class:`ToolExecutor` under
   ``CapabilityPolicy`` (``code:execute`` and each tool's required
   capability are denied by default). The worker never holds live host
   callback or ``ToolExecutor`` references.
2. **AST structural allowlist validation:** Every snippet is validated via
   :func:`openjarvis.tools._repl_worker.validate_repl_code` (sharing
   :func:`openjarvis.tools.code_interpreter._validate_ast`) before any worker
   session is spawned.
3. **Isolated worker subprocess & bounded IPC bridge:** Code runs inside a
   dedicated ``python -I -B -S`` worker with sanitized environment, empty
   temporary ``cwd``, restricted builtins, ``ModuleType``-stripped safe
   modules, stdout/stderr pipe isolation, POSIX memory/file limits, and
   host-enforced IPC payload-size, callback-count, and timeout tree kills.
4. **Honest boundary limitation on Windows:** This is defense-in-depth, NOT
   a hard OS/VM security boundary on Windows (where POSIX ``setrlimit`` is
   unavailable and the worker still runs under the invoking user's OS
   account). Untrusted multi-tenant workloads require a container or OS
   sandbox boundary such as ``code_interpreter_docker`` / ``ContainerRunner``.
"""

from __future__ import annotations

import json
import os  # noqa: F401 - parity for Windows/POSIX test patching
import subprocess  # noqa: F401 - parity for Popen test spying
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional

from openjarvis.tools._repl_worker import (
    DEFAULT_MAX_CALLBACKS,
    DEFAULT_MAX_IPC_BYTES,
    REPL_BLOCKED_LOAD_NAMES,
    REPL_BLOCKED_NAMES,
    RLM_SAFE_MODULES,
    ReplWorkerManager,
    UnsafeCodeError,
    validate_repl_code,
)

# Pre-injected safe stdlib modules matching F7's security audit.
# Removed relative to the legacy list:
# - string: string.Formatter.get_field allows arbitrary string attr lookups
# - re / textwrap: re exposes re.enum -> re.enum.sys and re.enum.bltns
# - copy: exposes copy.types and copy.weakref
# - functools: imports types.GenericAlias, _thread, and collections.namedtuple
_SAFE_MODULES: tuple[str, ...] = tuple(sorted(RLM_SAFE_MODULES))

_RESERVED_CALLBACK_NAMES = frozenset(
    {"answer", "FINAL", "FINAL_VAR", "tool_call", *RLM_SAFE_MODULES}
)


class RLMRepl:
    """Isolated persistent Python REPL for the RLM agent.

    Parameters
    ----------
    llm_query_fn:
        Callback invoked when REPL code calls ``llm_query(prompt)``.
    llm_batch_fn:
        Callback invoked when REPL code calls ``llm_batch(prompts)``.
    tool_call_fn:
        Host dispatcher for ``tool_call(...)`` and tool wrappers. Should route
        through ``ToolExecutor`` so F5 capability/taint/rate gates apply.
    tool_arg_names:
        Mapping of tool names to their primary positional argument name.
    max_output_chars:
        Maximum characters returned per execution.
    timeout:
        Maximum wall-clock seconds per ``execute()`` call (including callbacks).
    max_sessions:
        Maximum concurrent sessions when explicit ``session_id`` values are used.
    max_ipc_bytes:
        Maximum bytes allowed for a single IPC JSON frame.
    max_callback_calls:
        Maximum host callback invocations allowed per ``execute()`` call.
    """

    def __init__(
        self,
        llm_query_fn: Optional[Callable[[str], str]] = None,
        llm_batch_fn: Optional[Callable[[List[str]], List[str]]] = None,
        tool_call_fn: Optional[Callable[[str, Dict[str, Any]], str]] = None,
        tool_arg_names: Optional[Dict[str, Optional[str]]] = None,
        *,
        max_output_chars: int = 10000,
        timeout: float = 30.0,
        max_sessions: int = 16,
        max_ipc_bytes: int = DEFAULT_MAX_IPC_BYTES,
        max_callback_calls: int = DEFAULT_MAX_CALLBACKS,
    ) -> None:
        self._max_output_chars = max_output_chars
        self._timeout = timeout
        self._max_sessions = max_sessions
        self._max_ipc_bytes = max_ipc_bytes
        self._max_callback_calls = max_callback_calls

        self._llm_query_fn = llm_query_fn
        self._llm_batch_fn = llm_batch_fn
        self._tool_call_fn = tool_call_fn
        self._tool_arg_names = dict(tool_arg_names or {})

        self._default_session_id = f"rlm-{uuid.uuid4()}"
        self._manager = ReplWorkerManager(
            timeout=timeout,
            max_sessions=max_sessions,
            allowed_imports=RLM_SAFE_MODULES,
            preload_modules=_SAFE_MODULES,
            expression_repr=False,
            rlm_mode=True,
            max_ipc_bytes=max_ipc_bytes,
            max_callback_calls=max_callback_calls,
        )
        self._sessions = self._manager._sessions
        self._state_lock = threading.Lock()

        # Host-side callback registry (never placed inside the worker).
        self._callbacks: Dict[str, Callable[..., Any]] = {}
        if llm_query_fn is not None:
            self._callbacks["llm_query"] = self._invoke_llm_query
        if llm_batch_fn is not None:
            self._callbacks["llm_batch"] = self._invoke_llm_batch
        if tool_call_fn is not None:
            self._callbacks["tool_call"] = self._invoke_tool_call

        # Pending JSON-safe host variables synced into newly spawned or dirty sessions.
        self._vars: Dict[str, Any] = {}
        self._synced_sids: set[str] = set()
        self._dirty_vars: Dict[str, Any] = {}
        self._dirty_callbacks: set[str] = set()

        self._terminated = False
        self._final_value: Any = None
        self._answer_ready = False
        self._answer_value: Any = None

    # ------------------------------------------------------------------
    # Host-validated callback adapters
    # ------------------------------------------------------------------

    def _invoke_llm_query(self, prompt: Any) -> str:
        if self._llm_query_fn is None:
            raise RuntimeError("llm_query is not available in this REPL")
        if not isinstance(prompt, str):
            raise TypeError("llm_query prompt must be a str")
        if len(prompt.encode("utf-8", errors="replace")) > self._max_ipc_bytes:
            raise ValueError("llm_query prompt exceeds maximum payload size")
        return self._llm_query_fn(prompt)

    def _invoke_llm_batch(self, prompts: Any) -> List[str]:
        if self._llm_batch_fn is None:
            raise RuntimeError("llm_batch is not available in this REPL")
        if not isinstance(prompts, list) or not all(
            isinstance(p, str) for p in prompts
        ):
            raise TypeError("llm_batch prompts must be a list of strings")
        return self._llm_batch_fn(prompts)

    def _invoke_tool_call(self, tool_name: Any, params: Any) -> str:
        if self._tool_call_fn is None:
            raise RuntimeError("tool_call is not available in this REPL")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise TypeError("tool_call name must be a non-empty string")
        if not isinstance(params, dict):
            raise TypeError("tool_call params must be a dict")
        return self._tool_call_fn(tool_name, params)

    # ------------------------------------------------------------------
    # Termination helpers
    # ------------------------------------------------------------------

    @property
    def is_terminated(self) -> bool:
        """Check if FINAL/FINAL_VAR was called or answer['ready'] is True."""
        return bool(self._terminated or self._answer_ready)

    @property
    def final_answer(self) -> Any:
        """Return the termination value."""
        if self._terminated:
            return self._final_value
        if self._answer_ready:
            return self._answer_value
        return None

    # ------------------------------------------------------------------
    # Validation & execution
    # ------------------------------------------------------------------

    def security_check(self, code: str) -> Optional[str]:
        """Validate *code* with AST allowlist checks. Returns error or None."""
        try:
            validate_repl_code(
                code,
                allowed_imports=RLM_SAFE_MODULES,
                extra_blocked_names=REPL_BLOCKED_NAMES,
                extra_blocked_load_names=REPL_BLOCKED_LOAD_NAMES,
            )
        except SyntaxError as exc:
            return f"SyntaxError: {exc}"
        except UnsafeCodeError as exc:
            return f"Blocked by code validation: {exc}"
        return None

    def _ensure_synced(self, sid: str, session: Any) -> None:
        with self._state_lock:
            is_fresh = sid not in self._synced_sids or session.execution_count == 0
            if is_fresh:
                vars_payload = dict(self._vars)
                cb_names = [
                    name
                    for name in self._callbacks
                    if name not in {"llm_query", "llm_batch", "tool_call"}
                ]
                if "llm_query" in self._callbacks:
                    cb_names.append("llm_query")
                if "llm_batch" in self._callbacks:
                    cb_names.append("llm_batch")
                tool_wrappers = (
                    dict(self._tool_arg_names) if self._tool_call_fn is not None else {}
                )
                has_tool_call = self._tool_call_fn is not None
            else:
                vars_payload = dict(self._dirty_vars)
                cb_names = sorted(self._dirty_callbacks)
                tool_wrappers = {}
                has_tool_call = self._tool_call_fn is not None

        if is_fresh or vars_payload or cb_names:
            self._manager.sync_session(
                session,
                vars_map=vars_payload,
                callbacks=cb_names,
                has_tool_call=has_tool_call,
                tool_wrappers=tool_wrappers,
            )
            with self._state_lock:
                self._synced_sids.add(sid)
                self._dirty_vars.clear()
                self._dirty_callbacks.clear()

    def execute(
        self,
        code: str,
        *,
        session_id: Optional[str] = None,
        reset: bool = False,
    ) -> str:
        """Execute *code* in the isolated worker and return captured output."""
        violation = self.security_check(code)
        if violation is not None:
            if violation.startswith("SyntaxError:"):
                return violation
            return f"Error: {violation}"

        if not code or not code.strip():
            return ""

        sid = session_id or self._default_session_id
        if reset:
            with self._state_lock:
                self._synced_sids.discard(sid)
                if sid == self._default_session_id:
                    self._terminated = False
                    self._final_value = None
                    self._answer_ready = False
                    self._answer_value = None

        try:
            session = self._manager.resolve_session(sid, reset=reset)
            self._ensure_synced(session.session_id, session)
        except Exception as exc:
            return f"Error: REPL worker error: {exc}"

        outcome = self._manager.exec_code(
            session,
            code,
            callbacks=self._callbacks,
        )

        session.last_used = time.time()
        session.execution_count += 1
        if outcome.timed_out or session.process.poll() is not None:
            self._manager.close_session(session.session_id, immediate=outcome.timed_out)
            with self._state_lock:
                self._synced_sids.discard(session.session_id)

        self._terminated = outcome.terminated
        self._final_value = outcome.final_value
        self._answer_ready = outcome.answer_ready
        self._answer_value = outcome.answer_value

        output = outcome.output
        if (
            not outcome.success
            and outcome.fatal_error
            and not output.startswith("Error:")
        ):
            output = f"Error: {output}"

        if len(output) > self._max_output_chars:
            output = output[: self._max_output_chars] + "\n... (output truncated)"

        return output

    # ------------------------------------------------------------------
    # Lifecycle & namespace access
    # ------------------------------------------------------------------

    def reset(self, session_id: Optional[str] = None) -> None:
        """Terminate and clear the worker session without deleting host config."""
        sid = session_id or self._default_session_id
        self._manager.close_session(sid, immediate=True)
        with self._state_lock:
            self._synced_sids.discard(sid)
            if sid == self._default_session_id:
                self._terminated = False
                self._final_value = None
                self._answer_ready = False
                self._answer_value = None

    def close(self) -> None:
        """Terminate all worker subprocesses and clean temp directories."""
        self._manager.close()
        with self._state_lock:
            self._synced_sids.clear()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def set_variable(self, name: str, value: Any) -> None:
        """Register a JSON-safe variable or host callback in the REPL namespace."""
        if not isinstance(name, str) or not name.isidentifier() or name.startswith("_"):
            raise ValueError(f"Invalid REPL variable name: {name!r}")

        if callable(value):
            if name in _RESERVED_CALLBACK_NAMES:
                raise ValueError(f"Cannot overwrite reserved REPL symbol: {name!r}")
            with self._state_lock:
                self._callbacks[name] = value
                self._dirty_callbacks.add(name)
            return

        try:
            encoded = json.dumps(value, ensure_ascii=True)
        except TypeError as exc:
            raise TypeError(
                f"REPL variable '{name}' must be JSON-serializable or callable."
            ) from exc
        if len(encoded) + 1 > self._max_ipc_bytes:
            raise ValueError(
                f"REPL variable '{name}' exceeds max IPC size "
                f"({self._max_ipc_bytes} bytes)."
            )

        with self._state_lock:
            self._vars[name] = json.loads(encoded)
            self._dirty_vars[name] = self._vars[name]

    def get_variable(self, name: str, *, session_id: Optional[str] = None) -> Any:
        """Return *name* from the active worker namespace (or pending host vars)."""
        sid = session_id or self._default_session_id
        session = self._sessions.get(sid)
        if session is not None and session.process.poll() is None:
            found, val = self._manager.get_variable(session, name)
            if found:
                return val
            return None
        with self._state_lock:
            if name in self._vars:
                return self._vars[name]
            if name == "answer" and (
                self._answer_ready or self._answer_value is not None
            ):
                return {"ready": self._answer_ready, "value": self._answer_value}
        return None


__all__ = ["RLMRepl", "_SAFE_MODULES"]
