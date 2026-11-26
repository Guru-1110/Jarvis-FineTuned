"""F4 regression tests -- shell_exec Rust fast-path removed, env_passthrough
policy enforced, exit-code / truncation verified on the Python subprocess path.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import openjarvis.tools.shell_exec as shell_exec_mod
from openjarvis.tools.shell_exec import (
    _ENV_PASSTHROUGH_ALLOWLIST,
    _MAX_OUTPUT_BYTES,
    ShellExecTool,
    _filter_env_passthrough,
)


def _python_cmd(code: str) -> str:
    """Build a Windows- and POSIX-safe shell command for Python -c."""
    return f'"{sys.executable}" -c "{code}"'


def _fake_run_with_env(captured: dict):
    """Return a subprocess.run stub that records kwargs['env']."""

    def _inner(*args, **kwargs):
        captured["env"] = kwargs.get("env")
        return subprocess.CompletedProcess(args, 0, stdout="ok\n", stderr="")

    return _inner


class TestRustFastPathRemoved:
    """Rust fast-path deleted; get_rust_module must never be called."""

    def test_rust_module_not_invoked_even_if_importable(self):
        def _boom():
            raise AssertionError("Rust fast-path should not be called")

        tool = ShellExecTool()
        with (
            patch(
                "openjarvis._rust_bridge.get_rust_module",
                side_effect=_boom,
            ),
            patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    "echo hello", 0, stdout="hello\n", stderr=""
                ),
            ),
        ):
            result = tool.execute(command="echo hello")

        assert result.success is True

    def test_no_rust_import_in_source(self):
        src = Path(__file__).resolve().parents[2] / (
            "src/openjarvis/tools/shell_exec.py"
        )
        text = src.read_text(encoding="utf-8")
        assert "get_rust_module" not in text
        assert "_rust_bridge" not in text


class TestEnvPassthroughPolicy:
    """Blocklist -> sensitive regex -> allowlist, case-insensitive."""

    def test_allowed_keys_exact_allowlist(self):
        assert _ENV_PASSTHROUGH_ALLOWLIST == (
            "VIRTUAL_ENV",
            "CONDA_DEFAULT_ENV",
            "GOPATH",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "JAVA_HOME",
        )
        assert "NODE_PATH" not in _ENV_PASSTHROUGH_ALLOWLIST

    def test_all_allowlist_keys_accepted(self):
        accepted = _filter_env_passthrough(list(_ENV_PASSTHROUGH_ALLOWLIST))
        assert accepted == list(_ENV_PASSTHROUGH_ALLOWLIST)

    def test_case_insensitive_allowlist_matching(self):
        accepted = _filter_env_passthrough(["virtual_env", "Java_Home"])
        assert accepted == ["VIRTUAL_ENV", "JAVA_HOME"]

    def test_node_path_refused(self, caplog):
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough(["NODE_PATH", "node_path"])
        assert accepted == []
        assert repr("NODE_PATH") in caplog.text

    def test_unknown_key_refused(self, caplog):
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough(["MY_RANDOM_VAR"])
        assert accepted == []
        assert repr("MY_RANDOM_VAR") in caplog.text

    def test_pythonpath_and_pythonhome_refused_case_insensitive(self, caplog):
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough(
                ["PYTHONPATH", "pythonpath", "PYTHONHOME", "PythonHome"]
            )
        assert accepted == []
        assert "blocklisted prefix" in caplog.text

    def test_ld_and_dyld_prefixes_refused_case_insensitive(self, caplog):
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough(
                [
                    "LD_PRELOAD",
                    "ld_library_path",
                    "DYLD_INSERT_LIBRARIES",
                    "dyld_library_path",
                ]
            )
        assert accepted == []
        assert "blocklisted prefix" in caplog.text

    def test_sensitive_names_refused_case_insensitive(self, caplog):
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough(
                [
                    "AWS_SECRET_ACCESS_KEY",
                    "api_token",
                    "my_secret_var",
                    "Db_Password",
                ]
            )
        assert accepted == []
        assert "sensitive name" in caplog.text

    def test_monkeypatched_allowlist_still_refuses_ld_preload_and_api_key(
        self, monkeypatch, caplog
    ):
        """Blocklist and sensitive checks execute BEFORE allowlist."""
        monkeypatch.setattr(
            shell_exec_mod,
            "_ENV_PASSTHROUGH_ALLOWLIST",
            (*_ENV_PASSTHROUGH_ALLOWLIST, "LD_PRELOAD", "MY_API_KEY"),
        )
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough(
                [
                    "LD_PRELOAD",
                    "ld_preload",
                    "MY_API_KEY",
                    "my_api_key",
                    "VIRTUAL_ENV",
                ]
            )
        assert accepted == ["VIRTUAL_ENV"]
        assert repr("LD_PRELOAD") in caplog.text
        assert repr("MY_API_KEY") in caplog.text

    def test_non_list_env_passthrough_ignored_and_logged(
        self, monkeypatch, caplog
    ):
        monkeypatch.setenv("VIRTUAL_ENV", "/fake/venv")
        tool = ShellExecTool()
        for bad_value in ("VIRTUAL_ENV", 123, {"VIRTUAL_ENV": "1"}):
            caplog.clear()
            captured: dict = {}
            with (
                caplog.at_level(logging.WARNING),
                patch("subprocess.run", side_effect=_fake_run_with_env(captured)),
            ):
                tool.execute(command="echo hi", env_passthrough=bad_value)
            assert "VIRTUAL_ENV" not in captured["env"]
            assert "env_passthrough ignored: expected list" in caplog.text

    def test_non_string_entry_in_env_passthrough_refused(self, caplog):
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough([123, None, "VIRTUAL_ENV"])
        assert accepted == ["VIRTUAL_ENV"]
        assert "non-string entry" in caplog.text

    def test_refused_key_value_not_logged(self, monkeypatch, caplog):
        marker_val = "SUPER_SECRET_VALUE_42"
        monkeypatch.setenv("MY_BAD_TOKEN", marker_val)
        captured: dict = {}
        tool = ShellExecTool()
        with (
            caplog.at_level(logging.WARNING),
            patch("subprocess.run", side_effect=_fake_run_with_env(captured)),
        ):
            tool.execute(command="echo hi", env_passthrough=["MY_BAD_TOKEN"])
        assert repr("MY_BAD_TOKEN") in caplog.text
        assert marker_val not in caplog.text
        assert "MY_BAD_TOKEN" not in captured["env"]

    def test_refused_key_name_capped_at_64_chars_and_repr(self, caplog):
        long_name = ("A" * 50) + ("B" * 50)
        injected_name = "BAD\nFAKE_LOG"
        with caplog.at_level(logging.WARNING):
            accepted = _filter_env_passthrough([long_name, injected_name])
        assert accepted == []
        assert repr(long_name[:64]) in caplog.text
        assert ("B" * 15) not in caplog.text
        assert repr(injected_name) in caplog.text
        assert "\nFAKE_LOG" not in caplog.text

    def test_allowed_key_reaches_subprocess(self, monkeypatch):
        monkeypatch.setenv("VIRTUAL_ENV", "/tmp/f4_venv")
        captured: dict = {}
        tool = ShellExecTool()
        with patch("subprocess.run", side_effect=_fake_run_with_env(captured)):
            tool.execute(command="echo hi", env_passthrough=["VIRTUAL_ENV"])
        assert captured["env"]["VIRTUAL_ENV"] == "/tmp/f4_venv"

    def test_refused_key_does_not_reach_subprocess(self, monkeypatch):
        monkeypatch.setenv("LD_PRELOAD", "/evil.so")
        captured: dict = {}
        tool = ShellExecTool()
        with patch("subprocess.run", side_effect=_fake_run_with_env(captured)):
            tool.execute(command="echo hi", env_passthrough=["LD_PRELOAD"])
        assert "LD_PRELOAD" not in captured["env"]


class TestExitCodesAndTruncation:
    """Exit codes, timeouts, and stream truncation on Python path."""

    def test_zero_exit_code_is_success(self):
        tool = ShellExecTool()
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                "cmd", 0, stdout="", stderr=""
            ),
        ):
            result = tool.execute(command="cmd")
        assert result.success is True
        assert result.metadata["returncode"] == 0

    def test_nonzero_exit_code_is_failure(self):
        tool = ShellExecTool()
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                "cmd", 42, stdout="", stderr="boom"
            ),
        ):
            result = tool.execute(command="cmd")
        assert result.success is False
        assert result.metadata["returncode"] == 42

    def test_timeout_reports_failure(self):
        cmd = _python_cmd("import time; time.sleep(30)")
        tool = ShellExecTool()
        with patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd, 1),
        ):
            result = tool.execute(command=cmd, timeout=1)
        assert result.success is False
        assert "timed out" in result.content
        assert result.metadata["returncode"] == -1

    def test_stdout_truncated_at_max(self):
        big = "A" * (_MAX_OUTPUT_BYTES + 5000)
        tool = ShellExecTool()
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                "cmd", 0, stdout=big, stderr=""
            ),
        ):
            result = tool.execute(command="cmd")
        assert result.success is True
        assert "stdout truncated" in result.content
        assert len(result.content) < len(big)

    def test_stderr_truncated_at_max(self):
        big = "E" * (_MAX_OUTPUT_BYTES + 5000)
        tool = ShellExecTool()
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                "cmd", 1, stdout="", stderr=big
            ),
        ):
            result = tool.execute(command="cmd")
        assert "stderr truncated" in result.content
        assert len(result.content) < len(big)


class TestRealSubprocessSecurity:
    """End-to-end real subprocess checks with zero mocking."""

    def test_real_subprocess_strips_non_allowlisted_host_env(self, monkeypatch):
        monkeypatch.setenv("X_F4_PROBE", "sensitive_probe_val")
        probe = (
            "import os; "
            "print('LEAKED' if 'X_F4_PROBE' in os.environ else 'ISOLATED')"
        )
        cmd = _python_cmd(probe)
        tool = ShellExecTool()

        default_res = tool.execute(command=cmd)
        assert default_res.success is True, default_res.content
        assert "ISOLATED" in default_res.content
        assert "LEAKED" not in default_res.content
        assert "sensitive_probe_val" not in default_res.content

        passthru_res = tool.execute(command=cmd, env_passthrough=["X_F4_PROBE"])
        assert passthru_res.success is True, passthru_res.content
        assert "ISOLATED" in passthru_res.content
        assert "LEAKED" not in passthru_res.content
        assert "sensitive_probe_val" not in passthru_res.content

    def test_real_subprocess_nonzero_exit_returns_failure_and_returncode(self):
        probe = "import sys; sys.stderr.write('f4_real_err'); sys.exit(42)"
        cmd = _python_cmd(probe)
        result = ShellExecTool().execute(command=cmd)

        assert result.success is False
        assert result.metadata["returncode"] == 42
        assert "f4_real_err" in result.content
