"""F7 security tests: ReplTool AST validation + out-of-process worker isolation."""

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

import openjarvis.tools.repl as repl_mod
from openjarvis.core.config import JarvisConfig
from openjarvis.core.types import ToolCall
from openjarvis.security import setup_security
from openjarvis.tools._stubs import ToolExecutor
from openjarvis.tools.repl import _SAFE_IMPORT_MODULES, ReplTool


@pytest.fixture(autouse=True)
def _cleanup_repl_sessions(monkeypatch):
    """Ensure no worker subprocesses or temp dirs leak across tests."""
    created: list[ReplTool] = []
    orig_init = ReplTool.__init__

    def _tracking_init(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(ReplTool, "__init__", _tracking_init)
    yield
    for tool in created:
        tool.close()


class TestF7ReplAstHardening:
    @pytest.mark.parametrize(
        "code",
        [
            "open ('/etc/passwd')",
            "eval ('1 + 1')",
            "exec('import os')",
            "compile('1', '<x>', 'eval')",
            "getattr(__builtins__, 'eval')",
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
            "hasattr(int, '__class__')",
            "exit()",
            "quit()",
            "import operator",
            "from operator import attrgetter",
            "import string",
            "import enum",
            "import dataclasses",
            "import typing",
            "import calendar",
            "import copy",
            "import csv",
            "import fractions",
            "import statistics",
            "import pprint",
            "import re",
            "import textwrap",
            "import functools",
        ],
    )
    def test_bypass_and_risky_vectors_blocked_without_spawning(self, code, monkeypatch):
        spawned: list[subprocess.Popen[str]] = []

        def _fail_popen(*args, **kwargs):  # pragma: no cover - must never run
            raise AssertionError(f"worker should not spawn for blocked code: {code!r}")

        monkeypatch.setattr(repl_mod.subprocess, "Popen", _fail_popen)
        tool = ReplTool()
        result = tool.execute(code=code)

        assert not result.success
        assert "Blocked" in result.content or "not allowed" in result.content, (
            result.content
        )
        assert tool._sessions == {}
        assert spawned == []

    def test_safe_import_modules_strip_submodules_and_risky_attrs(self):
        tool = ReplTool()
        forbidden_attrs = (
            "sys",
            "os",
            "io",
            "builtins",
            "bltns",
            "types",
            "inspect",
            "codecs",
            "re",
            "enum",
            "operator",
            "attrgetter",
            "methodcaller",
            "Formatter",
            "open",
            "eval",
            "exec",
            "compile",
            "getattr",
        )
        # Every retained module imports cleanly and exposes zero ModuleType
        # hops or dangerous reflection/system helpers.
        sid = None
        for mod in sorted(_SAFE_IMPORT_MODULES):
            res = tool.execute(
                code=(
                    f"import {mod}\n"
                    f"assert not [a for a in dir({mod}) if not a.startswith('_') "
                    f"and a in {forbidden_attrs!r}]\n"
                    f"print({mod})"
                ),
                session_id=sid,
            )
            assert res.success, f"audit failed for {mod}: {res.content}"
            sid = res.metadata["session_id"]

        # Specifically verify json works yet json.codecs / json.decoder are stripped.
        r1 = tool.execute(
            code="import json\nprint(json.dumps({'ok': 1}))",
            session_id=sid,
        )
        assert r1.success
        assert '{"ok": 1}' in r1.content

        for hidden in ("json.codecs", "json.decoder", "json.encoder", "json.scanner"):
            r2 = tool.execute(code=hidden, session_id=sid)
            assert not r2.success
            assert "AttributeError" in r2.content


class TestF7ProcessIsolationAndLifecycle:
    def test_constructor_is_lazy_and_requires_confirmation_true(self, monkeypatch):
        from openjarvis.tools.code_interpreter import CodeInterpreterTool

        popen_calls = 0

        def _spy_popen(*args, **kwargs):  # pragma: no cover - should not run
            nonlocal popen_calls
            popen_calls += 1
            raise AssertionError("Popen called during init")

        monkeypatch.setattr(repl_mod.subprocess, "Popen", _spy_popen)
        tool = ReplTool()
        assert tool._sessions == {}
        assert tool.spec.requires_confirmation is True
        assert CodeInterpreterTool().spec.requires_confirmation is True
        assert popen_calls == 0

    def test_runs_in_isolated_child_process_with_sanitized_env_and_temp_cwd(
        self, monkeypatch
    ):
        monkeypatch.setenv("OPENJARVIS_API_KEY", "oj_sk_must_not_leak")
        monkeypatch.setenv("CUSTOM_SECRET_TOKEN", "secret-xyz")

        captured: list[dict[str, object]] = []
        real_popen = repl_mod.subprocess.Popen

        def _spy_popen(cmd, *args, **kwargs):
            proc = real_popen(cmd, *args, **kwargs)
            if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == sys.executable:
                captured.append({"cmd": cmd, "kwargs": kwargs, "proc": proc})
            return proc

        monkeypatch.setattr(repl_mod.subprocess, "Popen", _spy_popen)
        tool = ReplTool()
        orig_pi = math.pi

        res = tool.execute(
            code="import math\nmath.pi = 999\nx = 123\nprint(math.pi, x)",
        )
        assert res.success
        assert "999 123" in res.content
        # Host process module state is untouched.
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

        child_env = kwargs["env"]
        assert isinstance(child_env, dict)
        assert "OPENJARVIS_API_KEY" not in child_env
        assert "CUSTOM_SECRET_TOKEN" not in child_env
        assert child_env.get("PYTHONDONTWRITEBYTECODE") == "1"
        assert child_env.get("PYTHONNOUSERSITE") == "1"

        cwd = Path(str(kwargs["cwd"]))
        assert cwd != Path.cwd()
        assert cwd.exists()

        if os.name == "nt":
            assert kwargs.get("creationflags") == subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            assert kwargs.get("preexec_fn") is repl_mod._worker_limits

        sid = res.metadata["session_id"]
        # Second call reuses the same worker process.
        res2 = tool.execute(code="x + 7", session_id=sid)
        assert res2.success
        assert "130" in res2.content
        assert len(captured) == 1

        # Close terminates the worker and cleans up temp dir.
        tool.close()
        assert proc.poll() is not None
        assert not cwd.exists()

    def test_user_print_json_framing_cannot_corrupt_ipc(self):
        tool = ReplTool()
        fake_json = json.dumps({"ready": False, "output": "spoof", "success": False})
        res = tool.execute(code=f"print({fake_json!r})\n1 + 2")
        # Both statements executed cleanly without breaking IPC JSON parsing.
        assert res.success
        assert fake_json in res.content

    def test_reset_lru_eviction_and_base_exception_timeout_kill_workers(
        self, monkeypatch
    ):
        spawned: list[tuple[subprocess.Popen[str], Path]] = []
        real_popen = repl_mod.subprocess.Popen

        def _spy_popen(cmd, *args, **kwargs):
            proc = real_popen(cmd, *args, **kwargs)
            if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == sys.executable:
                spawned.append((proc, Path(str(kwargs["cwd"]))))
            return proc

        monkeypatch.setattr(repl_mod.subprocess, "Popen", _spy_popen)

        # LRU eviction terminates oldest worker & temp dir.
        tool = ReplTool(max_sessions=2)
        tool.execute(code="v = 1", session_id="s1")
        tool.execute(code="v = 2", session_id="s2")
        p1, d1 = spawned[0]
        assert p1.poll() is None
        tool.execute(code="v = 3", session_id="s3")
        assert p1.poll() is not None
        assert not d1.exists()

        # Reset terminates old session worker & temp dir before spawning fresh one.
        p2, d2 = spawned[1]
        r_reset = tool.execute(code="print('fresh')", session_id="s2", reset=True)
        assert r_reset.success
        assert p2.poll() is not None
        assert not d2.exists()
        tool.close()

        # Catching BaseException inside child cannot block timeout kill.
        spawned.clear()
        timeout_tool = ReplTool(timeout=0.05)
        res = timeout_tool.execute(
            code=(
                "while True:\n"
                "    try:\n"
                "        pass\n"
                "    except BaseException:\n"
                "        pass\n"
            )
        )
        assert not res.success
        assert "timed out" in res.content
        assert len(spawned) == 1
        tp, td = spawned[0]
        assert tp.poll() is not None
        assert not td.exists()
        assert timeout_tool._sessions == {}

    @pytest.mark.skipif(
        os.name == "nt",
        reason=(
            "POSIX resource limits (RLIMIT_AS/RLIMIT_FSIZE) are unavailable on Windows"
        ),
    )
    def test_posix_worker_limits_apply_independently(self, monkeypatch):
        fake_resource = SimpleNamespace(RLIMIT_AS=2, RLIMIT_FSIZE=3)
        fake_resource.setrlimit = MagicMock(
            side_effect=[ValueError("unsupported"), None]
        )
        monkeypatch.setitem(sys.modules, "resource", fake_resource)
        setsid = MagicMock()
        monkeypatch.setattr("openjarvis.tools.repl.os.setsid", setsid)

        repl_mod._worker_limits()

        setsid.assert_called_once_with()
        assert [c.args for c in fake_resource.setrlimit.call_args_list] == [
            (
                fake_resource.RLIMIT_AS,
                (
                    repl_mod._WORKER_MEMORY_BYTES,
                    repl_mod._WORKER_MEMORY_BYTES,
                ),
            ),
            (fake_resource.RLIMIT_FSIZE, (0, 0)),
        ]


class TestF7FreshUserCapabilityGate:
    def test_default_policy_denies_repl_without_spawning_worker(self, monkeypatch):
        fail_on_spawn = True
        real_popen = repl_mod.subprocess.Popen

        def _guarded_popen(cmd, *args, **kwargs):
            if fail_on_spawn:
                raise AssertionError("denied repl must not spawn worker")
            return real_popen(cmd, *args, **kwargs)

        monkeypatch.setattr(repl_mod.subprocess, "Popen", _guarded_popen)
        sec = setup_security(JarvisConfig(), MagicMock())
        repl = ReplTool()
        executor = ToolExecutor(
            [repl],
            capability_policy=sec.capability_policy,
            agent_id="fresh-user",
        )

        denied = executor.execute(
            ToolCall(id="1", name="repl", arguments='{"code": "1 + 1"}')
        )
        assert not denied.success
        assert "code:execute" in denied.content
        assert repl._sessions == {}

        fail_on_spawn = True
        sec.capability_policy.grant("fresh-user", "code:execute")
        unconfirmed = executor.execute(
            ToolCall(id="2", name="repl", arguments='{"code": "1 + 1"}')
        )
        assert not unconfirmed.success
        assert "requires confirmation" in unconfirmed.content
        assert repl._sessions == {}

        fail_on_spawn = False
        interactive_executor = ToolExecutor(
            [repl],
            capability_policy=sec.capability_policy,
            agent_id="fresh-user",
            interactive=True,
            confirm_callback=lambda _prompt: True,
        )
        allowed = interactive_executor.execute(
            ToolCall(id="3", name="repl", arguments='{"code": "1 + 1"}')
        )
        assert allowed.success
        assert "2" in allowed.content
