"""Persistent Python REPL tool — maintains state across calls within a session.

Unlike ``CodeInterpreterTool`` (which runs each snippet in a fresh subprocess),
this tool keeps variables, functions, and imports alive across invocations
within a session by spawning an isolated per-session Python worker subprocess.

Security model and honest limitations (defense-in-depth):

1. **Capability gate (F5):** ``ReplTool`` requires ``code:execute`` in
   ``ToolExecutor`` (denied by default under ``CapabilitiesConfig.default_deny``).
2. **AST structural allowlist validation:** Every snippet is parsed and checked
   by :func:`openjarvis.tools.code_interpreter._validate_ast` before reaching a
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

import atexit
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import weakref
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.tools._stubs import BaseTool, ToolSpec
from openjarvis.tools.code_interpreter import UnsafeCodeError, _validate_ast

# ---------------------------------------------------------------------------
# Security policy
# ---------------------------------------------------------------------------

# Audited safe stdlib allowlist for persistent REPL sessions.
# Removed relative to the legacy list:
# - operator: operator.attrgetter / methodcaller resolve dunder chains by string
# - string: string.Formatter.get_field resolves arbitrary attribute strings
# - enum: exposes public enum.sys and enum.bltns (full builtins)
# - dataclasses: exposes dataclasses.sys, dataclasses.inspect, dataclasses.types
# - typing: exposes typing.sys, typing.operator, typing.types, typing.contextlib
# - calendar: exposes calendar.sys and calendar.warnings
# - copy: exposes copy.types and copy.weakref
# - csv: exposes csv.types, csv.re, csv.StringIO
# - fractions: exposes fractions.sys, fractions.operator, fractions.re
# - statistics: exposes statistics.sys, statistics.fractions, statistics.random
# - pprint: exposes pprint.re
# - re / textwrap: expose re.enum -> re.enum.sys & re.enum.bltns
# - functools: imports types.GenericAlias / _thread / collections.namedtuple
_SAFE_IMPORT_MODULES = frozenset(
    {
        "abc",
        "array",
        "bisect",
        "cmath",
        "collections",
        "datetime",
        "decimal",
        "heapq",
        "itertools",
        "json",
        "math",
        "numbers",
        "random",
        "time",
    }
)

_REPL_BLOCKED_NAMES = frozenset({"exit", "quit", "hasattr"})
_REPL_BLOCKED_LOAD_NAMES = frozenset(
    {
        "builtins",
        "ctypes",
        "http",
        "importlib",
        "io",
        "os",
        "pathlib",
        "shutil",
        "socket",
        "subprocess",
        "sys",
        "urllib",
    }
)

_WORKER_MEMORY_BYTES = 512 * 1024 * 1024
_WORKER_STARTUP_MIN_SECONDS = 10.0

# Bootstrap script run inside each isolated `-I -B -S` child worker.
# Protocol messages (single-line JSON) flow over the original stdin/stdout pipe
# handles while Python's global sys.stdout/sys.stderr/sys.stdin are redirected to
# buffers so user `print()` or sys-stream writes cannot corrupt IPC framing.
_WORKER_BOOTSTRAP = """\
import builtins
import contextlib
import io
import json
import sys
import types

_allowed = frozenset(json.loads(sys.argv[1]))
_removed = {
    "__import__",
    "breakpoint",
    "compile",
    "delattr",
    "eval",
    "exec",
    "exit",
    "getattr",
    "globals",
    "hasattr",
    "help",
    "input",
    "locals",
    "memoryview",
    "open",
    "quit",
    "setattr",
    "vars",
}
_real_import = builtins.__import__
_sanitized_cache = {}


def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0:
        raise ImportError(f"Relative import of '{name}' is not allowed.")
    if name not in _allowed:
        raise ImportError(
            f"Import of '{name}' is not allowed. "
            f"Allowed modules: {', '.join(sorted(_allowed))}"
        )
    cached = _sanitized_cache.get(name)
    if cached is not None:
        return cached
    raw = _real_import(name, None, None, (), 0)
    # Strip re-exported ModuleType objects (e.g. json.codecs, json.decoder)
    # so safe modules cannot act as indirect hops to sys/builtins/re/io.
    clean = types.ModuleType(name)
    for attr in dir(raw):
        if attr.startswith("_"):
            continue
        try:
            val = getattr(raw, attr)
        except Exception:
            continue
        if isinstance(val, types.ModuleType):
            continue
        setattr(clean, attr, val)
    _sanitized_cache[name] = clean
    return clean


_safe_builtins = {
    k: v for k, v in vars(builtins).items() if k not in _removed
}
_safe_builtins["__import__"] = _safe_import
_user_ns = {"__builtins__": _safe_builtins}
_print_fn = builtins.print

_proto_in = sys.stdin
_proto_out = sys.stdout
_devnull = io.StringIO()
sys.stdout = _devnull
sys.stderr = _devnull
sys.stdin = io.StringIO("")

_proto_out.write('{"ready": true}\\n')
_proto_out.flush()

while True:
    _line = _proto_in.readline()
    if not _line:
        break
    try:
        _req = json.loads(_line)
        _code = _req["code"]
    except Exception as _exc:
        _resp = {"output": f"IPCError: {_exc}", "success": False}
    else:
        _stdout_buf = io.StringIO()
        _stderr_buf = io.StringIO()
        try:
            with (
                contextlib.redirect_stdout(_stdout_buf),
                contextlib.redirect_stderr(_stderr_buf),
            ):
                try:
                    _compiled = compile(_code, "<repl>", "eval")
                    _val = eval(_compiled, _user_ns)
                    if _val is not None:
                        _print_fn(repr(_val))
                except SyntaxError:
                    _compiled = compile(_code, "<repl>", "exec")
                    exec(_compiled, _user_ns)
        except Exception as _exc:
            _resp = {
                "output": f"{type(_exc).__name__}: {_exc}",
                "success": False,
            }
        else:
            _out = _stdout_buf.getvalue()
            _err = _stderr_buf.getvalue()
            if _err:
                _out += ("\\n" if _out else "") + _err
            _resp = {"output": _out, "success": True}
    _proto_out.write(json.dumps(_resp, ensure_ascii=True) + "\\n")
    _proto_out.flush()
"""


def _worker_limits() -> None:  # pragma: no cover - POSIX-only, runs in child
    """Apply resource limits in the forked child before exec (POSIX only)."""
    import resource

    try:
        os.setsid()
    except OSError:
        pass
    try:
        resource.setrlimit(
            resource.RLIMIT_AS, (_WORKER_MEMORY_BYTES, _WORKER_MEMORY_BYTES)
        )
    except (OSError, ValueError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    except (OSError, ValueError):
        pass


def _build_worker_env(workdir: str) -> Dict[str, str]:
    """Build a sanitized environment for a REPL worker subprocess."""
    env: Dict[str, str] = {
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    path_val = os.environ.get("PATH")
    if path_val is not None:
        env["PATH"] = path_val
    if os.name == "nt":
        for key in ("SystemRoot", "SystemDrive"):
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        env["TEMP"] = workdir
        env["TMP"] = workdir
    else:
        env["TMPDIR"] = workdir
    return env


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate *proc* and any descendants cleanly."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _cleanup_worker_resources(
    proc: subprocess.Popen[str],
    workdir: str,
    *,
    immediate: bool = False,
) -> None:
    """Shut down a worker subprocess, close pipes, and delete its temp dir."""
    if proc.stdin is not None:
        try:
            proc.stdin.close()
        except OSError:
            pass
    if not immediate and proc.poll() is None:
        try:
            proc.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            pass
    if proc.poll() is None:
        _kill_process_tree(proc)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass
    shutil.rmtree(workdir, ignore_errors=True)


def _read_ipc_line(
    pipe: Any, timeout: float
) -> tuple[Optional[str], bool, Optional[BaseException], threading.Thread]:
    """Read one JSON line from *pipe* bounded by *timeout* seconds."""
    line_box: list[str] = []
    err_box: list[BaseException] = []
    done = threading.Event()

    def _reader() -> None:
        try:
            line_box.append(pipe.readline())
        except BaseException as exc:  # pragma: no cover - defensive pipe guard
            err_box.append(exc)
        finally:
            done.set()

    thread = threading.Thread(
        target=_reader,
        daemon=True,
        name="openjarvis-repl-ipc-reader",
    )
    thread.start()
    if not done.wait(timeout=timeout):
        return None, True, None, thread
    thread.join(timeout=0.5)
    if err_box:
        return None, False, err_box[0], thread
    return (line_box[0] if line_box else ""), False, None, thread


# ---------------------------------------------------------------------------
# Session & process lifecycle
# ---------------------------------------------------------------------------

_LIVE_TOOLS: weakref.WeakSet[ReplTool] = weakref.WeakSet()
_LIVE_TOOLS_LOCK = threading.Lock()


def _close_all_live_tools() -> None:
    with _LIVE_TOOLS_LOCK:
        tools = list(_LIVE_TOOLS)
    for tool in tools:
        tool.close()


atexit.register(_close_all_live_tools)


@dataclass
class _ReplSession:
    session_id: str
    process: subprocess.Popen[str]
    workdir: str
    call_lock: threading.Lock = field(default_factory=threading.Lock)
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    execution_count: int = 0
    _finalizer: Optional[weakref.finalize] = field(default=None, repr=False)


# ---------------------------------------------------------------------------
# REPL Tool
# ---------------------------------------------------------------------------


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
        self._sessions: Dict[str, _ReplSession] = {}
        self._lock = threading.Lock()
        with _LIVE_TOOLS_LOCK:
            _LIVE_TOOLS.add(self)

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
            metadata={"structured_allow_object_text": True},
        )

    def execute(self, **params: Any) -> ToolResult:
        code = params.get("code", "")
        session_id = params.get("session_id")
        reset = bool(params.get("reset", False))

        if not code or not code.strip():
            return ToolResult(
                tool_name="repl",
                content="No code provided.",
                success=False,
            )

        # Structural AST validation — runs before touching or spawning sessions.
        try:
            _validate_ast(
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

        # Resolve (or lazily spawn) isolated worker session.
        try:
            session = self._resolve_session(session_id, reset)
        except Exception as exc:
            return ToolResult(
                tool_name="repl",
                content=f"REPL worker startup error: {exc}",
                success=False,
            )

        output, success, timed_out = self._exec_in_worker(code, session)

        session.last_used = time.time()
        session.execution_count += 1
        result_sid = session.session_id
        exec_count = session.execution_count

        if timed_out or session.process.poll() is not None:
            self._close_session(result_sid, immediate=timed_out)

        if len(output) > self._max_output:
            output = output[: self._max_output] + "\n... (output truncated)"

        return ToolResult(
            tool_name="repl",
            content=output or "(no output)",
            success=success,
            metadata={
                "session_id": result_sid,
                "execution_count": exec_count,
            },
        )

    def close(self) -> None:
        """Terminate all active worker subprocesses and clean temp directories."""
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            self._terminate_session(session, immediate=True)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def _spawn_session(self, sid: str) -> _ReplSession:
        workdir = tempfile.mkdtemp(prefix="openjarvis-repl-")
        env = _build_worker_env(workdir)
        cmd = [
            sys.executable,
            "-I",
            "-B",
            "-S",
            "-c",
            _WORKER_BOOTSTRAP,
            json.dumps(sorted(_SAFE_IMPORT_MODULES)),
        ]
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
            "cwd": workdir,
            "close_fds": True,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["preexec_fn"] = _worker_limits  # noqa: PLW1509

        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except Exception:
            shutil.rmtree(workdir, ignore_errors=True)
            raise

        startup_timeout = max(float(self._timeout), _WORKER_STARTUP_MIN_SECONDS)
        ready_line, timed_out, err, reader = _read_ipc_line(
            proc.stdout, startup_timeout
        )
        if timed_out or err is not None or not ready_line:
            stderr_msg = ""
            if not timed_out and proc.poll() is not None and proc.stderr is not None:
                try:
                    raw_err = proc.stderr.read().strip()
                    if raw_err:
                        stderr_msg = f": {raw_err}"
                except OSError:
                    pass
            _cleanup_worker_resources(proc, workdir, immediate=True)
            reader.join(timeout=1.0)
            if err is not None:
                raise RuntimeError(f"worker handshake failed: {err}") from err
            if timed_out:
                raise RuntimeError("worker startup timed out")
            raise RuntimeError(f"worker exited during startup{stderr_msg}")

        try:
            banner = json.loads(ready_line)
        except json.JSONDecodeError as exc:
            _cleanup_worker_resources(proc, workdir, immediate=True)
            raise RuntimeError(f"invalid worker handshake: {exc}") from exc
        if not banner.get("ready"):
            _cleanup_worker_resources(proc, workdir, immediate=True)
            raise RuntimeError("worker failed to report ready")

        session = _ReplSession(session_id=sid, process=proc, workdir=workdir)
        session._finalizer = weakref.finalize(
            session, _cleanup_worker_resources, proc, workdir, immediate=True
        )
        return session

    @staticmethod
    def _terminate_session(session: _ReplSession, *, immediate: bool = False) -> None:
        finalizer = session._finalizer
        if finalizer is not None and finalizer.alive:
            if immediate:
                finalizer()
            else:
                finalizer.detach()
                _cleanup_worker_resources(
                    session.process, session.workdir, immediate=False
                )
        else:
            _cleanup_worker_resources(
                session.process, session.workdir, immediate=immediate
            )

    def _close_session(self, sid: str, *, immediate: bool = False) -> None:
        with self._lock:
            session = self._sessions.pop(sid, None)
        if session is not None:
            self._terminate_session(session, immediate=immediate)

    def _resolve_session(
        self,
        session_id: Optional[str],
        reset: bool = False,
    ) -> _ReplSession:
        """Get, reset, or lazily spawn a worker session with LRU eviction."""
        stale: Optional[_ReplSession] = None
        evicted: Optional[_ReplSession] = None

        with self._lock:
            existing = self._sessions.get(session_id) if session_id else None
            if existing is not None and not reset:
                if existing.process.poll() is None:
                    return existing
                stale = self._sessions.pop(existing.session_id)
            elif existing is not None and reset:
                stale = self._sessions.pop(existing.session_id)

            sid = session_id or str(uuid.uuid4())
            if len(self._sessions) >= self._max_sessions:
                oldest_id = min(
                    self._sessions,
                    key=lambda k: self._sessions[k].last_used,
                )
                evicted = self._sessions.pop(oldest_id)

        if stale is not None:
            self._terminate_session(stale, immediate=True)
        if evicted is not None:
            self._terminate_session(evicted, immediate=False)

        new_session = self._spawn_session(sid)

        replace_session: Optional[_ReplSession] = None
        evicted_race: Optional[_ReplSession] = None
        with self._lock:
            if sid in self._sessions and not reset:
                replace_session = new_session
                existing_race = self._sessions[sid]
                if existing_race.process.poll() is None:
                    new_session = existing_race
                else:
                    replace_session = self._sessions.pop(sid)
                    self._sessions[sid] = new_session
            else:
                if len(self._sessions) >= self._max_sessions:
                    oldest_id = min(
                        self._sessions,
                        key=lambda k: self._sessions[k].last_used,
                    )
                    evicted_race = self._sessions.pop(oldest_id)
                self._sessions[sid] = new_session

        if replace_session is not None:
            self._terminate_session(replace_session, immediate=True)
        if evicted_race is not None:
            self._terminate_session(evicted_race, immediate=False)

        return new_session

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    def _exec_in_worker(
        self,
        code: str,
        session: _ReplSession,
    ) -> tuple[str, bool, bool]:
        """Send *code* to the session's worker and wait up to ``self._timeout``.

        Returns ``(output, success, timed_out)``.
        """
        with session.call_lock:
            proc = session.process
            if proc.stdin is None or proc.stdout is None or proc.poll() is not None:
                return "REPL worker process is not running.", False, False

            payload = json.dumps({"code": code}, ensure_ascii=True) + "\n"
            try:
                proc.stdin.write(payload)
                proc.stdin.flush()
            except OSError as exc:
                return f"REPL worker IPC write failed: {exc}", False, False

            line, timed_out, err, reader = _read_ipc_line(
                proc.stdout, float(self._timeout)
            )
            if timed_out:
                self._close_session(session.session_id, immediate=True)
                reader.join(timeout=1.0)
                return (
                    f"Execution timed out after {self._timeout} seconds.",
                    False,
                    True,
                )
            if err is not None:
                return f"REPL worker IPC read failed: {err}", False, False
            if not line:
                return "REPL worker process terminated unexpectedly.", False, False

            try:
                resp = json.loads(line)
            except json.JSONDecodeError as exc:
                return f"REPL worker returned invalid response: {exc}", False, False

            return (
                str(resp.get("output", "")),
                bool(resp.get("success", False)),
                False,
            )


__all__ = ["ReplTool"]
