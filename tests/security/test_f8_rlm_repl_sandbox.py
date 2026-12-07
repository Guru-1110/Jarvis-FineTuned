"""F8 security tests: RLMRepl AST validation, worker isolation, and IPC bridge."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import openjarvis.agents.rlm_repl as rlm_repl_mod
import openjarvis.tools._repl_worker as repl_worker_mod
from openjarvis.agents.rlm import RLMAgent
from openjarvis.core.config import JarvisConfig
from openjarvis.core.events import EventBus, EventType
from openjarvis.core.types import ToolResult
from openjarvis.security import setup_security
from openjarvis.security.capabilities import CapabilityPolicy
from openjarvis.tools._repl_worker import ReplWorkerManager
from openjarvis.tools._stubs import BaseTool, ToolSpec
from openjarvis.tools.repl import ReplTool


@pytest.fixture(autouse=True)
def _cleanup_rlm_workers(monkeypatch):
    """Ensure every RLMRepl instance created in tests closes workers & temp dirs."""
    created: list[rlm_repl_mod.RLMRepl] = []
    orig_init = rlm_repl_mod.RLMRepl.__init__

    def _tracking_init(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(rlm_repl_mod.RLMRepl, "__init__", _tracking_init)
    yield
    for repl in created:
        repl.close()


class _SecretTool(BaseTool):
    tool_id = "file_read"

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="file_read",
            description="Read a file.",
            parameters={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
            required_capabilities=["file:read"],
        )

    def execute(self, **params):
        self.calls.append(dict(params))
        return ToolResult(
            tool_name="file_read",
            content=f"content:{params.get('path', '')}",
            success=True,
        )


class TestF8RlmAstHardening:
    @pytest.mark.parametrize(
        "code",
        [
            "open ('/etc/passwd')",
            "eval ('1 + 1')",
            "exec('import os')",
            "compile('1', '<x>', 'eval')",
            "getattr(__builtins__, 'eval')",
            "hasattr(int, '__class__')",
            "().__class__.__base__.__subclasses__()",
            "try:\n    1 / 0\nexcept Exception as exc:\n    exc.__traceback__",
            "os.system('whoami')",
            "subprocess.run(['ls'])",
            "shutil.rmtree('/tmp/x')",
            "ctypes.CDLL(None)",
            "socket.socket()",
            "urllib.request.urlopen('http://127.0.0.1')",
            "sys.modules['os']",
            "import os",
            "from os import system",
            "import io",
            "import json.decoder",
            "from json.decoder import JSONDecoder",
            "from . import math",
            "from math import *",
            "__import__('os')",
            "globals()",
            "locals()",
            "vars()",
            "exit()",
            "quit()",
            "import re",
            "import textwrap",
            "import string",
            "import copy",
            "import functools",
            "import operator",
            "import enum",
            "import dataclasses",
            "import typing",
        ],
    )
    def test_ast_bypasses_and_unsafe_modules_blocked_before_spawn(
        self, code, monkeypatch
    ):
        def _fail_popen(*args, **kwargs):  # pragma: no cover - must never run
            raise AssertionError(f"worker must not spawn for blocked code: {code!r}")

        monkeypatch.setattr(rlm_repl_mod.subprocess, "Popen", _fail_popen)
        repl = rlm_repl_mod.RLMRepl()

        assert repl.security_check(code) is not None
        out = repl.execute(code)
        assert out.startswith("Error:")
        assert "Blocked" in out
        assert repl._sessions == {}

    def test_preloaded_safe_modules_work_and_strip_module_hops(self):
        repl = rlm_repl_mod.RLMRepl()
        out = repl.execute(
            "print(json.dumps({'k': math.floor(3.9)}), "
            "collections.Counter('aab')['a'], "
            "datetime.date(2026, 1, 2).isoformat(), "
            "list(itertools.islice(range(10), 3)))"
        )
        assert '{"k": 3} 2 2026-01-02 [0, 1, 2]' in out

        for hidden in ("json.codecs", "json.decoder", "json.encoder", "json.scanner"):
            res = repl.execute(f"x = {hidden}")
            assert "AttributeError" in res


class TestF8IpcCallbackBridge:
    def test_callback_round_trips_and_errors_without_live_host_objects(self):
        calls: list[str] = []

        def query(prompt: str) -> str:
            calls.append(prompt)
            if prompt == "boom":
                raise ValueError("bad prompt")
            return f"reply:{prompt}"

        repl = rlm_repl_mod.RLMRepl(
            llm_query_fn=query,
            llm_batch_fn=lambda ps: [f"b:{p}" for p in ps],
            tool_call_fn=lambda name, params: f"tool:{name}:{params.get('x')}",
            tool_arg_names={"echo": "x"},
        )
        repl.set_variable("custom_cb", lambda s: f"custom:{s}")

        out = repl.execute(
            "a = llm_query('hi')\n"
            "b = llm_batch(['p1', 'p2'])\n"
            "c = tool_call('echo', {'x': 5})\n"
            "d = echo(7)\n"
            "e = custom_cb('ok')\n"
            "try:\n"
            "    llm_query('boom')\n"
            "except ValueError as err:\n"
            "    err_msg = str(err)\n"
            "FINAL({'a': a, 'b': b, 'c': c, 'd': d, 'e': e, 'err': err_msg})"
        )
        assert out == ""
        assert calls == ["hi", "boom"]
        assert repl.is_terminated
        assert repl.final_answer == {
            "a": "reply:hi",
            "b": ["b:p1", "b:p2"],
            "c": "tool:echo:5",
            "d": "tool:echo:7",
            "e": "custom:ok",
            "err": "bad prompt",
        }

        # Uncaught host callback exception formats cleanly without breaking session.
        err_out = repl.execute("llm_query('boom')")
        assert "ValueError: bad prompt" in err_out
        assert "alive" in repl.execute("print('alive')")

    def test_callback_oversize_request_and_response_rejected(self):
        repl_req = rlm_repl_mod.RLMRepl(
            llm_query_fn=lambda p: "ok",
            max_ipc_bytes=256,
        )
        req_out = repl_req.execute(f"llm_query({'x' * 500!r})")
        assert "ValueError" in req_out or "max IPC size" in req_out

        repl_resp = rlm_repl_mod.RLMRepl(
            llm_query_fn=lambda p: "y" * 500,
            max_ipc_bytes=256,
        )
        resp_out = repl_resp.execute(
            "try:\n    llm_query('small')\nexcept Exception:\n    pass\n"
        )
        assert resp_out.startswith("Error:")
        assert "max IPC size" in resp_out

    def test_callback_call_limit_enforced_by_host(self):
        calls: list[str] = []

        def query(p: str) -> str:
            calls.append(p)
            return p

        repl = rlm_repl_mod.RLMRepl(
            llm_query_fn=query,
            max_callback_calls=3,
        )
        out = repl.execute(
            "for i in range(10):\n"
            "    try:\n"
            "        llm_query(str(i))\n"
            "    except Exception:\n"
            "        pass\n"
        )
        assert len(calls) == 3
        assert out.startswith("Error:")
        assert "limit exceeded" in out.lower()

    def test_disallowed_or_forged_ipc_callback_name_rejected(self):
        mgr = ReplWorkerManager()
        reply = mgr._handle_callback(
            {"type": "callback", "name": "__import__", "args": ["os"], "kwargs": {}},
            registered={"llm_query": lambda x: x},
            calls_made=1,
        )
        assert reply["ok"] is False
        assert reply["fatal"] is True
        assert "disallowed" in reply["error"]


class TestF8CapabilityGates:
    def test_fresh_user_default_deny_blocks_before_spawning_worker(self, monkeypatch):
        def _fail_popen(*args, **kwargs):  # pragma: no cover - must never run
            raise AssertionError("denied RLM must not spawn worker")

        monkeypatch.setattr(rlm_repl_mod.subprocess, "Popen", _fail_popen)
        sec = setup_security(JarvisConfig(), MagicMock())
        engine = MagicMock()
        engine.engine_id = "mock"
        agent = RLMAgent(
            engine,
            "test-model",
            tools=[_SecretTool()],
            capability_policy=sec.capability_policy,
            agent_id="fresh-user",
        )

        res = agent.run("run code")
        assert res.metadata["security_denied"] is True
        assert "code:execute" in res.content
        engine.generate.assert_not_called()

    def test_tool_call_from_worker_enforces_f5_capability_policy(self):
        secret_tool = _SecretTool()
        bus = EventBus(record_history=True)
        policy = CapabilityPolicy(default_deny=True)
        policy.grant("rlm-limited", "code:execute")

        engine = MagicMock()
        engine.engine_id = "mock"
        engine.generate.side_effect = [
            {
                "content": (
                    "```python\n"
                    "out = tool_call('file_read', {'path': 'secret.txt'})\n"
                    "FINAL(out)\n"
                    "```"
                ),
                "usage": {
                    "prompt_tokens": 5,
                    "completion_tokens": 5,
                    "total_tokens": 10,
                },
                "model": "m",
                "finish_reason": "stop",
            }
        ]

        from openjarvis.agents.rlm import _RLMReplTool

        assert _RLMReplTool(rlm_repl_mod.RLMRepl()).spec.requires_confirmation is True

        agent = RLMAgent(
            engine,
            "m",
            tools=[secret_tool],
            bus=bus,
            capability_policy=policy,
            agent_id="rlm-limited",
            interactive=True,
            confirm_callback=lambda _prompt: True,
        )
        denied_result = agent.run("read secret")
        assert "file:read" in denied_result.content
        assert "denied" in denied_result.content
        assert secret_tool.calls == []
        assert any(
            e.event_type == EventType.CAPABILITY_DENIED
            and e.data.get("capability") == "file:read"
            for e in bus.history
        )

        # Granting file:read allows tool_call across the IPC bridge.
        policy.grant("rlm-limited", "file:read")
        engine.generate.side_effect = [
            {
                "content": (
                    "```python\nout = file_read('allowed.txt')\nFINAL(out)\n```"
                ),
                "usage": {
                    "prompt_tokens": 5,
                    "completion_tokens": 5,
                    "total_tokens": 10,
                },
                "model": "m",
                "finish_reason": "stop",
            }
        ]
        allowed_result = agent.run("read allowed")
        assert allowed_result.content == "content:allowed.txt"
        assert secret_tool.calls == [{"path": "allowed.txt"}]


class TestF8IsolationAndLifecycle:
    def test_lazy_init_even_with_set_variable_and_callable(self, monkeypatch):
        def _fail_popen(*args, **kwargs):  # pragma: no cover - must never run
            raise AssertionError("Popen called during init/set_variable")

        monkeypatch.setattr(rlm_repl_mod.subprocess, "Popen", _fail_popen)
        repl = rlm_repl_mod.RLMRepl(llm_query_fn=lambda p: p)
        repl.set_variable("context", "hello")
        repl.set_variable("helper", lambda x: x)
        assert repl._sessions == {}
        assert repl.get_variable("context") == "hello"

    def test_env_cwd_process_isolation_and_print_ipc_safety(self, monkeypatch):
        monkeypatch.setenv("OPENJARVIS_API_KEY", "oj_sk_top_secret")
        monkeypatch.setenv("HOST_ONLY_TOKEN", "do_not_expose")

        captured: list[dict[str, object]] = []
        real_popen = rlm_repl_mod.subprocess.Popen

        def _spy_popen(cmd, *args, **kwargs):
            proc = real_popen(cmd, **kwargs)
            if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == sys.executable:
                captured.append({"cmd": cmd, "kwargs": kwargs, "proc": proc})
            return proc

        monkeypatch.setattr(rlm_repl_mod.subprocess, "Popen", _spy_popen)
        orig_pi = math.pi
        repl = rlm_repl_mod.RLMRepl(llm_query_fn=lambda p: f"echo:{p}")
        spoof = json.dumps(
            {"type": "callback", "name": "evil", "args": [], "kwargs": {}}
        )
        out = repl.execute(
            f"print({spoof!r})\nmath.pi = 999\nprint(llm_query('safe'))\n"
        )
        assert spoof in out
        assert "echo:safe" in out
        assert math.pi == orig_pi

        assert len(captured) == 1
        call = captured[0]
        cmd = call["cmd"]
        kwargs = call["kwargs"]
        proc = call["proc"]

        assert isinstance(cmd, list)
        assert cmd[0] == sys.executable
        assert "-I" in cmd and "-B" in cmd and "-S" in cmd
        assert proc.pid != os.getpid()

        env = kwargs["env"]
        assert isinstance(env, dict)
        assert "OPENJARVIS_API_KEY" not in env
        assert "HOST_ONLY_TOKEN" not in env
        cwd = Path(str(kwargs["cwd"]))
        assert cwd != Path.cwd()
        assert cwd.exists()

        if os.name == "nt":
            assert kwargs.get("creationflags") == subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            preexec_fn = kwargs.get("preexec_fn")
            assert callable(preexec_fn)
            assert preexec_fn.__module__ == "openjarvis.tools._repl_worker"
            assert preexec_fn.__qualname__ == "_worker_limits"
            assert preexec_fn is repl_worker_mod._worker_limits

        repl.close()
        assert proc.poll() is not None
        assert not cwd.exists()

    def test_timeout_reset_and_lru_eviction_kill_workers_and_clean_dirs(
        self, monkeypatch
    ):
        spawned: list[tuple[subprocess.Popen[str], Path]] = []
        real_popen = rlm_repl_mod.subprocess.Popen

        def _spy_popen(cmd, *args, **kwargs):
            proc = real_popen(cmd, **kwargs)
            if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == sys.executable:
                spawned.append((proc, Path(str(kwargs["cwd"]))))
            return proc

        monkeypatch.setattr(rlm_repl_mod.subprocess, "Popen", _spy_popen)

        # Timeout kills blocking child process tree and cleans temp dir.
        slow_repl = rlm_repl_mod.RLMRepl(timeout=0.05)
        timeout_out = slow_repl.execute(
            "while True:\n"
            "    try:\n"
            "        pass\n"
            "    except BaseException:\n"
            "        pass\n"
        )
        assert timeout_out.startswith("Error:")
        assert "timed out" in timeout_out
        assert len(spawned) == 1
        tp, td = spawned[0]
        assert tp.poll() is not None
        assert not td.exists()
        assert slow_repl._sessions == {}

        # LRU eviction & reset terminate old workers and delete temp dirs.
        spawned.clear()
        repl = rlm_repl_mod.RLMRepl(max_sessions=2)
        repl.execute("v = 1", session_id="a")
        repl.execute("v = 2", session_id="b")
        pa, da = spawned[0]
        assert pa.poll() is None

        repl.execute("v = 3", session_id="c")
        assert pa.poll() is not None
        assert not da.exists()

        pb, db = spawned[1]
        repl.execute("v = 20", session_id="b", reset=True)
        assert pb.poll() is not None
        assert not db.exists()
        assert repl.get_variable("v", session_id="b") == 20

        # Ensure F7 ReplTool shares the exact same worker infrastructure cleanly.
        t = ReplTool()
        assert t._sessions == {}
        t.close()

    @pytest.mark.skipif(
        os.name == "nt",
        reason=(
            "POSIX resource limits (RLIMIT_AS/RLIMIT_FSIZE) are unavailable on Windows"
        ),
    )
    def test_posix_worker_limits_apply_independently(self, monkeypatch):
        from openjarvis.tools._repl_worker import WORKER_MEMORY_BYTES

        fake_resource = SimpleNamespace(RLIMIT_AS=2, RLIMIT_FSIZE=3)
        fake_resource.setrlimit = MagicMock(
            side_effect=[ValueError("unsupported"), None]
        )
        monkeypatch.setitem(sys.modules, "resource", fake_resource)
        setsid = MagicMock()
        monkeypatch.setattr("openjarvis.tools._repl_worker.os.setsid", setsid)

        repl_worker_mod._worker_limits()

        setsid.assert_called_once_with()
        assert [c.args for c in fake_resource.setrlimit.call_args_list] == [
            (fake_resource.RLIMIT_AS, (WORKER_MEMORY_BYTES, WORKER_MEMORY_BYTES)),
            (fake_resource.RLIMIT_FSIZE, (0, 0)),
        ]
