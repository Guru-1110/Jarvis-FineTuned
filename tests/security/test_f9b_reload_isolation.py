"""F9b regression tests: module reload isolation for UnsafeCodeError."""

from __future__ import annotations

import atexit
import importlib
from unittest.mock import MagicMock

import pytest

import openjarvis.agents.rlm_repl as rlm_repl_mod
import openjarvis.tools._repl_worker as repl_worker_mod
import openjarvis.tools._stubs as tool_stubs_mod
import openjarvis.tools.code_interpreter as code_interpreter_mod
import openjarvis.tools.repl as repl_mod
from openjarvis.agents.rlm import RLMAgent
from openjarvis.agents.tool_resolver import ensure_registries_populated
from openjarvis.core.registry import ToolRegistry


@pytest.mark.parametrize(
    "code",
    [
        "os.system('ls')",
        "import subprocess",
        "f = open('/etc/passwd')",
        "__import__('os')",
        "import socket",
    ],
)
def test_unsafe_code_error_identity_and_rlm_repl_after_code_interpreter_reload(
    code: str,
) -> None:
    """Reloading code_interpreter must keep UnsafeCodeError identical and caught."""
    before_cls = code_interpreter_mod.UnsafeCodeError
    assert before_cls is tool_stubs_mod.UnsafeCodeError
    assert before_cls is repl_worker_mod.UnsafeCodeError
    assert before_cls is repl_mod.UnsafeCodeError
    assert before_cls is rlm_repl_mod.UnsafeCodeError

    reloaded = importlib.reload(code_interpreter_mod)

    assert reloaded.UnsafeCodeError is before_cls
    assert repl_worker_mod.UnsafeCodeError is before_cls
    assert repl_mod.UnsafeCodeError is before_cls
    assert rlm_repl_mod.UnsafeCodeError is before_cls

    repl = rlm_repl_mod.RLMRepl()
    try:
        err = repl.security_check(code)
        assert err is not None
        assert "Blocked" in err

        output = repl.execute(code)
        assert "Blocked" in output
    finally:
        repl.close()


def test_ensure_registries_populated_preserves_rlm_blocked_code_behavior(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Triggering ensure_registries_populated() must not break RLMAgent/RLMRepl."""
    before_cls = tool_stubs_mod.UnsafeCodeError
    before_worker_cls = repl_worker_mod.ReplWorkerManager
    reloaded_modules: list[str] = []
    real_reload = importlib.reload

    def _spy_reload(module):
        reloaded_modules.append(module.__name__)
        return real_reload(module)

    monkeypatch.setattr(importlib, "reload", _spy_reload)

    ToolRegistry.clear()
    ensure_registries_populated()

    assert "openjarvis.tools.code_interpreter" in reloaded_modules
    assert "openjarvis.tools._repl_worker" not in reloaded_modules
    assert code_interpreter_mod.UnsafeCodeError is before_cls
    assert repl_worker_mod.ReplWorkerManager is before_worker_cls

    repl = rlm_repl_mod.RLMRepl()
    try:
        assert "Blocked" in repl.execute("os.system('ls')")
        assert "Blocked" in repl.execute("import re")
    finally:
        repl.close()

    engine = MagicMock()
    engine.engine_id = "mock"
    engine.generate.side_effect = [
        {
            "content": "```python\nos.system('ls')\n```",
            "usage": {
                "prompt_tokens": 5,
                "completion_tokens": 10,
                "total_tokens": 15,
            },
            "model": "test-model",
            "finish_reason": "stop",
        },
        {
            "content": "Blocked safely, answering directly.",
            "usage": {
                "prompt_tokens": 15,
                "completion_tokens": 5,
                "total_tokens": 20,
            },
            "model": "test-model",
            "finish_reason": "stop",
        },
    ]
    agent = RLMAgent(
        engine,
        "test-model",
        interactive=True,
        confirm_callback=lambda _prompt: True,
    )
    result = agent.run("Test")
    assert result.content == "Blocked safely, answering directly."
    assert len(result.tool_results) == 1
    assert result.tool_results[0].success is False
    assert "Blocked" in result.tool_results[0].content


def test_reload_repl_worker_is_idempotent_for_live_managers_and_atexit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reloading _repl_worker preserves _LIVE_MANAGERS and avoids extra atexit."""
    mgr_before = repl_worker_mod.ReplWorkerManager()
    before_managers = repl_worker_mod._LIVE_MANAGERS
    before_lock = repl_worker_mod._LIVE_MANAGERS_LOCK
    assert mgr_before in before_managers

    registered_hooks: list[object] = []
    monkeypatch.setattr(atexit, "register", lambda fn: registered_hooks.append(fn))

    reloaded = importlib.reload(repl_worker_mod)
    try:
        assert reloaded._LIVE_MANAGERS is before_managers
        assert reloaded._LIVE_MANAGERS_LOCK is before_lock
        assert mgr_before in reloaded._LIVE_MANAGERS
        assert registered_hooks == []

        mgr_after = reloaded.ReplWorkerManager()
        try:
            assert mgr_after in before_managers
        finally:
            mgr_after.close()
    finally:
        mgr_before.close()
