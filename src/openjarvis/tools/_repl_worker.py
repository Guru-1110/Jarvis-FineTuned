"""Shared AST-validated, subprocess-isolated Python worker management.

Used by both :class:`openjarvis.tools.repl.ReplTool` and
:class:`openjarvis.agents.rlm_repl.RLMRepl` so AST checks, process creation,
environment sanitization, bidirectional callback IPC framing, resource limits,
and tree-kill teardown share one implementation.

Security note: on Windows POSIX ``setrlimit`` is unavailable and the worker
still runs under the invoking user's OS account; subprocess isolation is
defense-in-depth alongside the F5 ``code:execute`` capability gate and AST
validation, not an OS container boundary.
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
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple

from openjarvis.tools.code_interpreter import UnsafeCodeError, _validate_ast

# Audited safe stdlib allowlist shared across REPL tools.
# Removed relative to legacy blocklist-based REPLs:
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
SAFE_IMPORT_MODULES: frozenset[str] = frozenset(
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

# Subset safe to pre-inject into RLMRepl namespaces (matches audited core of
# legacy RLM _SAFE_MODULES, omitting re/textwrap/string/copy/functools).
RLM_SAFE_MODULES: frozenset[str] = frozenset(
    {
        "collections",
        "datetime",
        "itertools",
        "json",
        "math",
    }
)

REPL_BLOCKED_NAMES: frozenset[str] = frozenset({"exit", "quit", "hasattr"})
REPL_BLOCKED_LOAD_NAMES: frozenset[str] = frozenset(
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

WORKER_MEMORY_BYTES = 512 * 1024 * 1024
WORKER_STARTUP_MIN_SECONDS = 10.0
DEFAULT_MAX_IPC_BYTES = 1_048_576
DEFAULT_MAX_CALLBACKS = 64

# ---------------------------------------------------------------------------
# Worker subprocess bootstrap (runs inside python -I -B -S)
# ---------------------------------------------------------------------------

_WORKER_BOOTSTRAP = """\
import builtins
import contextlib
import io
import json
import sys
import types

_cfg = json.loads(sys.argv[1])
_allowed = frozenset(_cfg["allowed_imports"])
_preload = list(_cfg.get("preload_modules", []))
_expr_repr = bool(_cfg.get("expression_repr", True))
_rlm_mode = bool(_cfg.get("rlm_mode", False))
_max_ipc_bytes = int(_cfg.get("max_ipc_bytes", 1048576))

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
_print_fn = builtins.print

_proto_in = sys.stdin
_proto_out = sys.stdout
_devnull = io.StringIO()
sys.stdout = _devnull
sys.stderr = _devnull
sys.stdin = io.StringIO("")


class _IpcFatalError(BaseException):
    \"\"\"Uncatchable host-enforced IPC or callback policy abort.\"\"\"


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
_state = {"terminated": False, "final_value": None}


def _json_safe_value(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    try:
        encoded = json.dumps(value, ensure_ascii=True)
        if len(encoded) <= _max_ipc_bytes:
            return json.loads(encoded)
    except Exception:
        pass
    text = repr(value)
    if len(text) > 1024:
        text = text[:1024] + "..."
    return text


def _send_frame(obj):
    encoded = json.dumps(obj, ensure_ascii=True)
    if len(encoded) + 1 > _max_ipc_bytes:
        raise ValueError(
            f"IPC payload exceeds max IPC size ({_max_ipc_bytes} bytes)."
        )
    _proto_out.write(encoded + "\\n")
    _proto_out.flush()


def _recv_frame():
    line = _proto_in.readline(_max_ipc_bytes + 1)
    if not line:
        raise EOFError("Host IPC channel closed.")
    if len(line) > _max_ipc_bytes or not line.endswith("\\n"):
        raise ValueError(
            f"Host IPC message exceeded max IPC size ({_max_ipc_bytes} bytes)."
        )
    return json.loads(line)


def _ipc_callback(name, args, kwargs):
    _send_frame(
        {
            "type": "callback",
            "name": name,
            "args": list(args),
            "kwargs": dict(kwargs),
        }
    )
    resp = _recv_frame()
    if resp.get("ok"):
        return resp.get("result")
    err_type = str(resp.get("error_type", "RuntimeError"))
    err_msg = str(resp.get("error", "Callback failed"))
    if resp.get("fatal"):
        raise _IpcFatalError(err_msg)
    exc_map = {
        "ValueError": ValueError,
        "TypeError": TypeError,
        "RuntimeError": RuntimeError,
    }
    exc_cls = exc_map.get(err_type, RuntimeError)
    if exc_cls is RuntimeError and err_type != "RuntimeError":
        raise RuntimeError(f"{err_type}: {err_msg}")
    raise exc_cls(err_msg)


def _final(value):
    _state["terminated"] = True
    _state["final_value"] = value


def _final_var(var_name):
    _state["terminated"] = True
    _state["final_value"] = _user_ns.get(var_name)


if _rlm_mode:
    for _mod_name in _preload:
        try:
            _user_ns[_mod_name] = _safe_import(_mod_name)
        except Exception:
            pass
    _user_ns["answer"] = {"ready": False, "value": None}
    _user_ns["FINAL"] = _final
    _user_ns["FINAL_VAR"] = _final_var


def _make_callback_proxy(cb_name):
    def _proxy(*args, **kwargs):
        return _ipc_callback(cb_name, args, kwargs)

    _proxy.__name__ = cb_name
    return _proxy


def _make_tool_call_proxy(enabled):
    def tool_call(tool_name, *args, **kwargs):
        if not enabled:
            raise RuntimeError("tool_call is not available in this REPL")
        if args:
            if len(args) != 1 or kwargs:
                raise TypeError(
                    "tool_call expects either a single dict argument or keyword args"
                )
            if not isinstance(args[0], dict):
                raise TypeError("tool_call positional argument must be a dict")
            params = dict(args[0])
        else:
            params = dict(kwargs)
        return _ipc_callback("tool_call", [tool_name, params], {})

    return tool_call


def _make_tool_wrapper(tool_call_fn, tool_name, primary_arg):
    def _wrapper(*args, **kwargs):
        if kwargs:
            params = dict(kwargs)
        elif len(args) == 1 and primary_arg is not None:
            params = {primary_arg: args[0]}
        elif len(args) == 1 and isinstance(args[0], dict):
            params = dict(args[0])
        elif not args:
            params = {}
        else:
            raise TypeError(
                f"{tool_name} expects keyword args or a single "
                f"{primary_arg!r} argument"
            )
        return tool_call_fn(tool_name, params)

    _wrapper.__name__ = tool_name
    return _wrapper


def _build_state_fields():
    if not _rlm_mode:
        return {}
    answer = _user_ns.get("answer")
    answer_ready = False
    answer_value = None
    if isinstance(answer, dict):
        answer_ready = bool(answer.get("ready"))
        answer_value = answer.get("value")
    return {
        "terminated": bool(_state["terminated"]),
        "final_value": _json_safe_value(_state["final_value"]),
        "answer_ready": answer_ready,
        "answer_value": _json_safe_value(answer_value),
    }


_send_frame({"ready": True})

while True:
    _line = _proto_in.readline(_max_ipc_bytes + 1)
    if not _line:
        break
    if len(_line) > _max_ipc_bytes or not _line.endswith("\\n"):
        try:
            _send_frame(
                {
                    "type": "exec_result",
                    "output": (
                        "Error: Request exceeded max IPC size "
                        f"({_max_ipc_bytes} bytes)."
                    ),
                    "success": False,
                    "fatal_error": True,
                }
            )
        except Exception:
            break
        continue
    try:
        _req = json.loads(_line)
    except Exception as _exc:
        _send_frame(
            {
                "type": "exec_result",
                "output": f"IPCError: {_exc}",
                "success": False,
                "fatal_error": True,
            }
        )
        continue

    _op = _req.get("op", "exec")
    if _op == "sync":
        for _k, _v in _req.get("vars", {}).items():
            _user_ns[_k] = _v
        if _rlm_mode:
            _tc_fn = _make_tool_call_proxy(bool(_req.get("has_tool_call", False)))
            if bool(_req.get("has_tool_call", False)):
                _user_ns["tool_call"] = _tc_fn
                for _tname, _parg in _req.get("tool_wrappers", {}).items():
                    _user_ns[_tname] = _make_tool_wrapper(_tc_fn, _tname, _parg)
            else:
                _user_ns["tool_call"] = _tc_fn
            for _cb_name in _req.get("callbacks", []):
                _user_ns[_cb_name] = _make_callback_proxy(_cb_name)
        _send_frame({"type": "sync_ok", "ok": True})
        continue

    if _op == "get_var":
        _vname = _req.get("name", "")
        if _vname in _user_ns:
            _send_frame(
                {
                    "type": "var_result",
                    "found": True,
                    "value": _json_safe_value(_user_ns[_vname]),
                }
            )
        else:
            _send_frame({"type": "var_result", "found": False, "value": None})
        continue

    _code = _req.get("code", "")
    _stdout_buf = io.StringIO()
    _stderr_buf = io.StringIO()
    try:
        with (
            contextlib.redirect_stdout(_stdout_buf),
            contextlib.redirect_stderr(_stderr_buf),
        ):
            if _expr_repr:
                try:
                    _compiled = compile(_code, "<repl>", "eval")
                    _val = eval(_compiled, _user_ns)
                    if _val is not None:
                        _print_fn(repr(_val))
                except SyntaxError:
                    _compiled = compile(_code, "<repl>", "exec")
                    exec(_compiled, _user_ns)
            else:
                _compiled = compile(_code, "<repl>", "exec")
                exec(_compiled, _user_ns)
    except _IpcFatalError as _fexc:
        _resp = {
            "type": "exec_result",
            "output": f"Error: {_fexc}",
            "success": False,
            "fatal_error": True,
        }
        _resp.update(_build_state_fields())
    except Exception as _exc:
        _resp = {
            "type": "exec_result",
            "output": f"{type(_exc).__name__}: {_exc}",
            "success": False,
            "fatal_error": False,
        }
        _resp.update(_build_state_fields())
    else:
        _out = _stdout_buf.getvalue()
        _err = _stderr_buf.getvalue()
        if _err:
            _out += ("\\n" if _out else "") + _err
        _resp = {
            "type": "exec_result",
            "output": _out,
            "success": True,
            "fatal_error": False,
        }
        _resp.update(_build_state_fields())

    try:
        _send_frame(_resp)
    except ValueError as _sexc:
        _send_frame(
            {
                "type": "exec_result",
                "output": f"Error: {_sexc}",
                "success": False,
                "fatal_error": True,
                **(_build_state_fields()),
            }
        )
"""


def validate_repl_code(
    code: str,
    *,
    allowed_imports: frozenset[str] = SAFE_IMPORT_MODULES,
    extra_blocked_names: frozenset[str] = REPL_BLOCKED_NAMES,
    extra_blocked_load_names: frozenset[str] = REPL_BLOCKED_LOAD_NAMES,
) -> None:
    """Validate REPL *code* with the shared structural AST allowlist."""
    _validate_ast(
        code,
        allowed_imports=allowed_imports,
        extra_blocked_names=extra_blocked_names,
        extra_blocked_load_names=extra_blocked_load_names,
    )


def _worker_limits() -> None:  # pragma: no cover - POSIX-only, runs in child
    """Apply resource limits in the forked child before exec (POSIX only)."""
    import resource

    try:
        os.setsid()
    except OSError:
        pass
    try:
        resource.setrlimit(
            resource.RLIMIT_AS, (WORKER_MEMORY_BYTES, WORKER_MEMORY_BYTES)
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
    pipe: Any,
    timeout: float,
    *,
    max_bytes: int = DEFAULT_MAX_IPC_BYTES,
    cancel_check: Optional[Callable[[], bool]] = None,
    poll_interval: float = 0.25,
) -> Tuple[Optional[str], bool, bool, Optional[BaseException], threading.Thread]:
    """Read one size-bounded IPC line from *pipe* within *timeout* seconds.

    Returns ``(line, timed_out, oversized, error, reader_thread)``.
    """
    line_box: list[str] = []
    err_box: list[BaseException] = []
    done = threading.Event()

    def _reader() -> None:
        try:
            line_box.append(pipe.readline(max_bytes + 1))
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
    if cancel_check is None:
        if not done.wait(timeout=max(timeout, 0.0)):
            return None, True, False, None, thread
    else:
        deadline = time.monotonic() + max(timeout, 0.0)
        slice_sec = max(0.05, float(poll_interval))
        while not done.is_set():
            if cancel_check():
                return None, False, False, None, thread
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, True, False, None, thread
            if done.wait(timeout=min(remaining, slice_sec)):
                break
    thread.join(timeout=0.5)
    if err_box:
        return None, False, False, err_box[0], thread
    raw = line_box[0] if line_box else ""
    if raw and (len(raw) > max_bytes or not raw.endswith("\n")):
        return None, False, True, None, thread
    return raw, False, False, None, thread


@dataclass
class WorkerSession:
    """Live isolated worker session state."""

    session_id: str
    process: subprocess.Popen[str]
    workdir: str
    call_lock: threading.Lock = field(default_factory=threading.Lock)
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    execution_count: int = 0
    _finalizer: Optional[weakref.finalize] = field(default=None, repr=False)


@dataclass
class WorkerExecOutcome:
    """Structured result returned by :meth:`ReplWorkerManager.exec_code`."""

    output: str
    success: bool
    timed_out: bool
    fatal_error: bool = False
    terminated: bool = False
    final_value: Any = None
    answer_ready: bool = False
    answer_value: Any = None


_existing_managers = globals().get("_LIVE_MANAGERS")
_LIVE_MANAGERS: weakref.WeakSet[ReplWorkerManager] = (
    _existing_managers
    if isinstance(_existing_managers, weakref.WeakSet)
    else weakref.WeakSet()
)
_existing_managers_lock = globals().get("_LIVE_MANAGERS_LOCK")
_LIVE_MANAGERS_LOCK = (
    _existing_managers_lock if _existing_managers_lock is not None else threading.Lock()
)


def _close_all_managers() -> None:
    with _LIVE_MANAGERS_LOCK:
        managers = list(_LIVE_MANAGERS)
    for mgr in managers:
        mgr.close()


if not globals().get("_ATEXIT_REGISTERED"):
    atexit.register(_close_all_managers)
    _ATEXIT_REGISTERED = True


def _ensure_kill_switch_hook() -> Any:
    from openjarvis.security.kill_switch import get_kill_switch

    ks = get_kill_switch()
    ks.register_cancel_hook(_close_all_managers)
    return ks


class ReplWorkerManager:
    """Shared session/process pool for isolated REPL worker subprocesses."""

    def __init__(
        self,
        *,
        timeout: float = 30.0,
        max_sessions: int = 16,
        allowed_imports: Iterable[str] = SAFE_IMPORT_MODULES,
        preload_modules: Iterable[str] = (),
        expression_repr: bool = True,
        rlm_mode: bool = False,
        max_ipc_bytes: int = DEFAULT_MAX_IPC_BYTES,
        max_callback_calls: int = DEFAULT_MAX_CALLBACKS,
    ) -> None:
        self.timeout = timeout
        self.max_sessions = max_sessions
        self.allowed_imports = frozenset(allowed_imports)
        self.preload_modules = tuple(preload_modules)
        self.expression_repr = expression_repr
        self.rlm_mode = rlm_mode
        self.max_ipc_bytes = max_ipc_bytes
        self.max_callback_calls = max_callback_calls
        self._sessions: Dict[str, WorkerSession] = {}
        self._lock = threading.Lock()
        with _LIVE_MANAGERS_LOCK:
            _LIVE_MANAGERS.add(self)

    def resolve_session(
        self,
        session_id: Optional[str] = None,
        *,
        reset: bool = False,
    ) -> WorkerSession:
        """Return an active session or lazily spawn one (LRU-evicting if full)."""
        ks = _ensure_kill_switch_hook()
        if ks.is_engaged():
            raise RuntimeError("REPL blocked: kill switch engaged.")
        stale: Optional[WorkerSession] = None
        evicted: Optional[WorkerSession] = None

        with self._lock:
            existing = self._sessions.get(session_id) if session_id else None
            if existing is not None and not reset:
                if existing.process.poll() is None:
                    return existing
                stale = self._sessions.pop(existing.session_id)
            elif existing is not None and reset:
                stale = self._sessions.pop(existing.session_id)

            sid = session_id or str(uuid.uuid4())
            if len(self._sessions) >= self.max_sessions:
                oldest_id = min(
                    self._sessions,
                    key=lambda k: self._sessions[k].last_used,
                )
                evicted = self._sessions.pop(oldest_id)

        if stale is not None:
            self.terminate_session(stale, immediate=True)
        if evicted is not None:
            self.terminate_session(evicted, immediate=False)

        new_session = self._spawn_session(sid)

        replace_session: Optional[WorkerSession] = None
        evicted_race: Optional[WorkerSession] = None
        with self._lock:
            if sid in self._sessions and not reset:
                existing_race = self._sessions[sid]
                if existing_race.process.poll() is None:
                    replace_session = new_session
                    new_session = existing_race
                else:
                    replace_session = self._sessions.pop(sid)
                    self._sessions[sid] = new_session
            else:
                if len(self._sessions) >= self.max_sessions:
                    oldest_id = min(
                        self._sessions,
                        key=lambda k: self._sessions[k].last_used,
                    )
                    evicted_race = self._sessions.pop(oldest_id)
                self._sessions[sid] = new_session

        if replace_session is not None:
            self.terminate_session(replace_session, immediate=True)
        if evicted_race is not None:
            self.terminate_session(evicted_race, immediate=False)

        return new_session

    def close_session(self, sid: str, *, immediate: bool = False) -> None:
        with self._lock:
            session = self._sessions.pop(sid, None)
        if session is not None:
            self.terminate_session(session, immediate=immediate)

    def close(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            self.terminate_session(session, immediate=True)

    @staticmethod
    def terminate_session(session: WorkerSession, *, immediate: bool = False) -> None:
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

    def _spawn_session(self, sid: str) -> WorkerSession:
        workdir = tempfile.mkdtemp(prefix="openjarvis-repl-")
        env = _build_worker_env(workdir)
        cfg = {
            "allowed_imports": sorted(self.allowed_imports),
            "preload_modules": list(self.preload_modules),
            "expression_repr": self.expression_repr,
            "rlm_mode": self.rlm_mode,
            "max_ipc_bytes": self.max_ipc_bytes,
        }
        cmd = [
            sys.executable,
            "-I",
            "-B",
            "-S",
            "-c",
            _WORKER_BOOTSTRAP,
            json.dumps(cfg),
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

        startup_timeout = max(float(self.timeout), WORKER_STARTUP_MIN_SECONDS)
        ready_line, timed_out, oversized, err, reader = _read_ipc_line(
            proc.stdout, startup_timeout, max_bytes=self.max_ipc_bytes
        )
        if timed_out or oversized or err is not None or not ready_line:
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
            if oversized:
                raise RuntimeError("worker startup handshake exceeded IPC limit")
            raise RuntimeError(f"worker exited during startup{stderr_msg}")

        try:
            banner = json.loads(ready_line)
        except json.JSONDecodeError as exc:
            _cleanup_worker_resources(proc, workdir, immediate=True)
            raise RuntimeError(f"invalid worker handshake: {exc}") from exc
        if not banner.get("ready"):
            _cleanup_worker_resources(proc, workdir, immediate=True)
            raise RuntimeError("worker failed to report ready")

        session = WorkerSession(session_id=sid, process=proc, workdir=workdir)
        session._finalizer = weakref.finalize(
            session, _cleanup_worker_resources, proc, workdir, immediate=True
        )
        return session

    def sync_session(
        self,
        session: WorkerSession,
        *,
        vars_map: Optional[Dict[str, Any]] = None,
        callbacks: Iterable[str] = (),
        has_tool_call: bool = False,
        tool_wrappers: Optional[Dict[str, Optional[str]]] = None,
    ) -> None:
        """Send variables and callback/tool stub definitions to *session*."""
        frame = {
            "op": "sync",
            "vars": vars_map or {},
            "callbacks": list(callbacks),
            "has_tool_call": bool(has_tool_call),
            "tool_wrappers": dict(tool_wrappers or {}),
        }
        payload = json.dumps(frame, ensure_ascii=True)
        if len(payload) + 1 > self.max_ipc_bytes:
            raise ValueError(
                f"Sync payload exceeds max IPC size ({self.max_ipc_bytes} bytes)."
            )

        with session.call_lock:
            proc = session.process
            if proc.stdin is None or proc.stdout is None or proc.poll() is not None:
                raise RuntimeError("REPL worker process is not running.")
            proc.stdin.write(payload + "\n")
            proc.stdin.flush()

            line, timed_out, oversized, err, reader = _read_ipc_line(
                proc.stdout,
                max(float(self.timeout), 5.0),
                max_bytes=self.max_ipc_bytes,
            )
            if timed_out or oversized or err is not None or not line:
                self.close_session(session.session_id, immediate=True)
                reader.join(timeout=1.0)
                raise RuntimeError("REPL worker failed during state sync.")

    def get_variable(self, session: WorkerSession, name: str) -> tuple[bool, Any]:
        """Fetch *name* from *session*'s worker namespace over IPC."""
        payload = json.dumps({"op": "get_var", "name": name}, ensure_ascii=True)
        if len(payload) + 1 > self.max_ipc_bytes:
            raise ValueError("Variable query exceeds max IPC limit.")

        with session.call_lock:
            proc = session.process
            if proc.stdin is None or proc.stdout is None or proc.poll() is not None:
                return False, None
            proc.stdin.write(payload + "\n")
            proc.stdin.flush()

            line, timed_out, oversized, err, reader = _read_ipc_line(
                proc.stdout,
                float(self.timeout),
                max_bytes=self.max_ipc_bytes,
            )
            if timed_out or oversized or err is not None or not line:
                if timed_out or oversized:
                    self.close_session(session.session_id, immediate=True)
                reader.join(timeout=1.0)
                return False, None
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                return False, None
            return bool(resp.get("found", False)), resp.get("value")

    def exec_code(
        self,
        session: WorkerSession,
        code: str,
        *,
        callbacks: Optional[Mapping[str, Callable[..., Any]]] = None,
    ) -> WorkerExecOutcome:
        """Execute *code* in *session*, handling host callback IPC frames."""
        ks = _ensure_kill_switch_hook()
        if ks.is_engaged():
            self.close_session(session.session_id, immediate=True)
            return WorkerExecOutcome(
                output="Execution blocked: kill switch engaged.",
                success=False,
                timed_out=False,
            )
        req = json.dumps({"op": "exec", "code": code}, ensure_ascii=True)
        if len(req) + 1 > self.max_ipc_bytes:
            return WorkerExecOutcome(
                output=(
                    f"Code payload exceeds max IPC size ({self.max_ipc_bytes} bytes)."
                ),
                success=False,
                timed_out=False,
                fatal_error=True,
            )

        registered = dict(callbacks or {})
        calls_made = 0

        with session.call_lock:
            proc = session.process
            if proc.stdin is None or proc.stdout is None or proc.poll() is not None:
                return WorkerExecOutcome(
                    output="REPL worker process is not running.",
                    success=False,
                    timed_out=False,
                )

            try:
                proc.stdin.write(req + "\n")
                proc.stdin.flush()
            except OSError as exc:
                return WorkerExecOutcome(
                    output=f"REPL worker IPC write failed: {exc}",
                    success=False,
                    timed_out=False,
                )

            deadline = time.monotonic() + float(self.timeout)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.close_session(session.session_id, immediate=True)
                    return WorkerExecOutcome(
                        output=f"Execution timed out after {self.timeout} seconds.",
                        success=False,
                        timed_out=True,
                        fatal_error=True,
                    )

                line, timed_out, oversized, err, reader = _read_ipc_line(
                    proc.stdout,
                    remaining,
                    max_bytes=self.max_ipc_bytes,
                    cancel_check=ks.is_engaged,
                )
                if ks.is_engaged():
                    self.close_session(session.session_id, immediate=True)
                    reader.join(timeout=1.0)
                    return WorkerExecOutcome(
                        output="Execution blocked: kill switch engaged.",
                        success=False,
                        timed_out=False,
                        fatal_error=True,
                    )
                if timed_out:
                    self.close_session(session.session_id, immediate=True)
                    reader.join(timeout=1.0)
                    return WorkerExecOutcome(
                        output=f"Execution timed out after {self.timeout} seconds.",
                        success=False,
                        timed_out=True,
                        fatal_error=True,
                    )
                if oversized:
                    self.close_session(session.session_id, immediate=True)
                    reader.join(timeout=1.0)
                    return WorkerExecOutcome(
                        output=(
                            "IPC message exceeded max payload size "
                            f"({self.max_ipc_bytes} bytes)."
                        ),
                        success=False,
                        timed_out=False,
                        fatal_error=True,
                    )
                if err is not None:
                    return WorkerExecOutcome(
                        output=f"REPL worker IPC read failed: {err}",
                        success=False,
                        timed_out=False,
                        fatal_error=True,
                    )
                if not line:
                    return WorkerExecOutcome(
                        output="REPL worker process terminated unexpectedly.",
                        success=False,
                        timed_out=False,
                        fatal_error=True,
                    )

                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    return WorkerExecOutcome(
                        output=f"REPL worker returned invalid response: {exc}",
                        success=False,
                        timed_out=False,
                        fatal_error=True,
                    )

                if msg.get("type") == "callback":
                    if ks.is_engaged():
                        self.close_session(session.session_id, immediate=True)
                        return WorkerExecOutcome(
                            output="Execution blocked: kill switch engaged.",
                            success=False,
                            timed_out=False,
                            fatal_error=True,
                        )
                    calls_made += 1
                    if calls_made > self.max_callback_calls + 1:
                        self.close_session(session.session_id, immediate=True)
                        return WorkerExecOutcome(
                            output=(
                                "Callback call limit exceeded "
                                f"(max {self.max_callback_calls} per execution)."
                            ),
                            success=False,
                            timed_out=False,
                            fatal_error=True,
                        )
                    cb_reply = self._handle_callback(msg, registered, calls_made)
                    reply_line = json.dumps(cb_reply, ensure_ascii=True)
                    if len(reply_line) + 1 > self.max_ipc_bytes:
                        cb_reply = {
                            "type": "callback_result",
                            "ok": False,
                            "fatal": True,
                            "error_type": "ValueError",
                            "error": (
                                "Callback response exceeds max IPC size "
                                f"({self.max_ipc_bytes} bytes)."
                            ),
                        }
                        reply_line = json.dumps(cb_reply, ensure_ascii=True)
                    try:
                        proc.stdin.write(reply_line + "\n")
                        proc.stdin.flush()
                    except OSError as exc:
                        return WorkerExecOutcome(
                            output=f"REPL worker callback reply failed: {exc}",
                            success=False,
                            timed_out=False,
                            fatal_error=True,
                        )
                    continue

                return WorkerExecOutcome(
                    output=str(msg.get("output", "")),
                    success=bool(msg.get("success", False)),
                    timed_out=False,
                    fatal_error=bool(msg.get("fatal_error", False)),
                    terminated=bool(msg.get("terminated", False)),
                    final_value=msg.get("final_value"),
                    answer_ready=bool(msg.get("answer_ready", False)),
                    answer_value=msg.get("answer_value"),
                )

    def _handle_callback(
        self,
        msg: Dict[str, Any],
        registered: Mapping[str, Callable[..., Any]],
        calls_made: int,
    ) -> Dict[str, Any]:
        """Validate and dispatch a single worker callback IPC request."""
        if calls_made > self.max_callback_calls:
            return {
                "type": "callback_result",
                "ok": False,
                "fatal": True,
                "error_type": "RuntimeError",
                "error": (
                    f"Callback call limit exceeded (max {self.max_callback_calls} "
                    "per execution)."
                ),
            }

        cb_name = msg.get("name")
        if not isinstance(cb_name, str) or cb_name not in registered:
            return {
                "type": "callback_result",
                "ok": False,
                "fatal": True,
                "error_type": "RuntimeError",
                "error": f"Unknown or disallowed callback: {cb_name!r}",
            }

        args = msg.get("args", [])
        kwargs = msg.get("kwargs", {})
        if not isinstance(args, list) or not isinstance(kwargs, dict):
            return {
                "type": "callback_result",
                "ok": False,
                "fatal": True,
                "error_type": "TypeError",
                "error": "Callback args must be list and kwargs must be dict.",
            }

        try:
            result = registered[cb_name](*args, **kwargs)
            json.dumps(result, ensure_ascii=True)
        except (TypeError, ValueError) as exc:
            return {
                "type": "callback_result",
                "ok": False,
                "fatal": False,
                "error_type": type(exc).__name__,
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "type": "callback_result",
                "ok": False,
                "fatal": False,
                "error_type": type(exc).__name__,
                "error": str(exc),
            }

        return {
            "type": "callback_result",
            "ok": True,
            "result": result,
        }


__all__ = [
    "DEFAULT_MAX_CALLBACKS",
    "DEFAULT_MAX_IPC_BYTES",
    "REPL_BLOCKED_LOAD_NAMES",
    "REPL_BLOCKED_NAMES",
    "RLM_SAFE_MODULES",
    "SAFE_IMPORT_MODULES",
    "UnsafeCodeError",
    "WORKER_MEMORY_BYTES",
    "ReplWorkerManager",
    "WorkerExecOutcome",
    "WorkerSession",
    "_worker_limits",
    "validate_repl_code",
]
