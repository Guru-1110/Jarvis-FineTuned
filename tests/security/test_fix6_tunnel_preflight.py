"""Regression tests for FIX-6: ``jarvis tunnel`` preflight guard."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from openjarvis.cli import cli


def _mock_cloudflared(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Stub ``cloudflared`` lookup and ``subprocess.run`` so tests stay offline."""
    monkeypatch.setattr("openjarvis.cli.tunnel_cmd.shutil.which", lambda name: name)
    run_spy = MagicMock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr("openjarvis.cli.tunnel_cmd.subprocess.run", run_spy)
    return run_spy


class TestFix6TunnelPreflightGuard:
    """Ensure ``jarvis tunnel`` fails closed without auth and explicit workspace."""

    def test_refuses_when_api_key_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        cfg = tmp_path / "config.toml"
        cfg.write_text(
            f'[security]\nallowed_dirs = ["{ws.resolve().as_posix()}"]\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("OPENJARVIS_API_KEY", raising=False)
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(ws))
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg))
        run_spy = _mock_cloudflared(monkeypatch)

        res = CliRunner().invoke(cli, ["tunnel"])
        assert res.exit_code != 0
        out = " ".join(res.output.split()).lower()
        assert "api" in out and ("auth" in out or "key" in out)
        run_spy.assert_not_called()

    def test_refuses_when_workspace_allowlist_not_explicitly_configured(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = tmp_path / "config.toml"
        cfg.write_text('[server.auth]\napi_key = "test-secret"\n', encoding="utf-8")
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg))
        run_spy = _mock_cloudflared(monkeypatch)

        res = CliRunner().invoke(cli, ["tunnel"])
        assert res.exit_code != 0
        out = " ".join(res.output.split()).lower()
        assert "allowlist" in out or "workspace" in out
        run_spy.assert_not_called()

    @pytest.mark.parametrize(
        "security_toml",
        [
            'allowed_dirs = ["."]',
            'allowed_dirs = ["relative_ws"]',
            "allowed_dirs = []",
            "allow_unrestricted_paths = true\nallowed_dirs = []",
        ],
    )
    def test_refuses_unsafe_or_unrestricted_allowed_dirs(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        security_toml: str,
    ) -> None:
        cfg = tmp_path / "config.toml"
        cfg.write_text(f"[security]\n{security_toml}\n", encoding="utf-8")
        monkeypatch.setenv("OPENJARVIS_API_KEY", "test-secret")
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg))
        run_spy = _mock_cloudflared(monkeypatch)

        res = CliRunner().invoke(cli, ["tunnel"])
        assert res.exit_code != 0
        run_spy.assert_not_called()

    def test_refuses_personal_home_or_filesystem_root_in_allowed_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "fake_home"
        downloads = fake_home / "Downloads"
        downloads.mkdir(parents=True)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.setenv("OPENJARVIS_API_KEY", "test-secret")
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))

        for unsafe in (fake_home, downloads, Path(tmp_path.anchor or "/")):
            cfg = tmp_path / "config.toml"
            cfg.write_text(
                f'[security]\nallowed_dirs = ["{unsafe.resolve().as_posix()}"]\n',
                encoding="utf-8",
            )
            monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg))
            run_spy = _mock_cloudflared(monkeypatch)
            res = CliRunner().invoke(cli, ["tunnel"])
            assert res.exit_code != 0, f"Should refuse unsafe root: {unsafe}"
            run_spy.assert_not_called()

    def test_allows_tunnel_with_api_auth_and_explicit_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws = tmp_path / "safe_ws"
        ws.mkdir()
        cfg = tmp_path / "config.toml"
        cfg.write_text(
            '[server.auth]\napi_key = "cfg-secret"\n'
            f'[security]\nallowed_dirs = ["{ws.resolve().as_posix()}"]\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("OPENJARVIS_API_KEY", raising=False)
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg))
        run_spy = _mock_cloudflared(monkeypatch)

        res = CliRunner().invoke(cli, ["tunnel", "--port", "8123"])
        assert res.exit_code == 0, res.output
        run_spy.assert_called_once_with(
            ["cloudflared", "tunnel", "--url", "http://localhost:8123"],
            check=True,
        )

    def test_allows_tunnel_with_env_key_and_env_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws = tmp_path / "env_ws"
        ws.mkdir()
        monkeypatch.setenv("OPENJARVIS_API_KEY", "env-secret")
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(ws))
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.delenv("OPENJARVIS_CONFIG", raising=False)
        run_spy = _mock_cloudflared(monkeypatch)

        res = CliRunner().invoke(cli, ["tunnel"])
        assert res.exit_code == 0, res.output
        run_spy.assert_called_once()

    def test_refuses_relative_env_workspace_and_allows_status_command(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENJARVIS_API_KEY", "env-secret")
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", ".")
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.delenv("OPENJARVIS_CONFIG", raising=False)
        run_spy = _mock_cloudflared(monkeypatch)

        res = CliRunner().invoke(cli, ["tunnel"])
        assert res.exit_code != 0
        run_spy.assert_not_called()

        monkeypatch.delenv("OPENJARVIS_API_KEY", raising=False)
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        status_res = CliRunner().invoke(cli, ["tunnel", "status"])
        assert status_res.exit_code == 0, status_res.output
