"""Regression tests for privacy-safe defaults and path isolation (FIX-1..FIX-5)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from openjarvis.core.config import SecurityConfig, load_config
from openjarvis.tools._paths import file_tool_kwargs
from openjarvis.tools.file_read import FileReadTool
from openjarvis.tools.file_write import FileWriteTool


class TestFix1SafeWorkspaceDefaults:
    """FIX-1: allowed_dirs defaults to workspace, [] denies all, opt-in unrestricted."""

    def test_allowed_dirs_defaults_to_openjarvis_home_workspace_not_dot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        sec = SecurityConfig()
        expected = [str((tmp_path / "ojhome" / "workspace").resolve())]
        assert sec.allowed_dirs == expected
        assert sec.allowed_dirs != ["."]
        assert sec.allow_unrestricted_paths is False

    def test_allowed_dirs_honors_openjarvis_workspace_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws1 = tmp_path / "ws1"
        ws2 = tmp_path / "ws2"
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", f"{ws1}{os.pathsep}{ws2}")
        sec = SecurityConfig()
        assert sec.allowed_dirs == [str(ws1.resolve()), str(ws2.resolve())]

    def test_default_tools_ignore_cwd_and_use_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        oj_home = tmp_path / "ojhome"
        workspace = oj_home / "workspace"
        workspace.mkdir(parents=True)
        (workspace / "inside.txt").write_text("workspace ok", encoding="utf-8")

        outside_cwd = tmp_path / "random_cwd"
        outside_cwd.mkdir()
        (outside_cwd / "cwd_secret.txt").write_text("cwd secret", encoding="utf-8")

        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        monkeypatch.setenv("OPENJARVIS_HOME", str(oj_home))
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(tmp_path / "missing.toml"))
        monkeypatch.chdir(outside_cwd)
        load_config.cache_clear()

        reader = FileReadTool()
        writer = FileWriteTool()

        assert reader.execute(path=str(workspace / "inside.txt")).success is True
        res_cwd = reader.execute(path=str(outside_cwd / "cwd_secret.txt"))
        assert res_cwd.success is False
        assert "outside allowed directories" in res_cwd.content

        w_cwd = writer.execute(path=str(outside_cwd / "evil.txt"), content="nope")
        assert w_cwd.success is False
        assert not (outside_cwd / "evil.txt").exists()

    def test_empty_allowed_dirs_denies_all_reads_and_writes(
        self, tmp_path: Path
    ) -> None:
        secret = tmp_path / "note.txt"
        secret.write_text("private", encoding="utf-8")
        reader = FileReadTool(allowed_dirs=[])
        writer = FileWriteTool(allowed_dirs=[])

        r_res = reader.execute(path=str(secret))
        w_res = writer.execute(path=str(tmp_path / "out.txt"), content="abc")
        assert r_res.success is False
        assert "denied" in r_res.content.lower()
        assert w_res.success is False
        assert "denied" in w_res.content.lower()
        assert not (tmp_path / "out.txt").exists()

    def test_empty_allowed_dirs_toml_denies_unless_allow_unrestricted_paths_true(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "data.txt"
        target.write_text("initial", encoding="utf-8")
        cfg_path = tmp_path / "config.toml"

        # Case 1: allowed_dirs = [] without allow_unrestricted_paths -> deny-all.
        cfg_path.write_text("[security]\nallowed_dirs = []\n", encoding="utf-8")
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg_path))
        load_config.cache_clear()

        assert FileReadTool().execute(path=str(target)).success is False
        assert FileWriteTool().execute(path=str(target), content="x").success is False
        assert target.read_text(encoding="utf-8") == "initial"

        # Case 2: explicit allow_unrestricted_paths = true -> unrestricted allowed.
        cfg_path.write_text(
            "[security]\nallowed_dirs = []\nallow_unrestricted_paths = true\n",
            encoding="utf-8",
        )
        load_config.cache_clear()
        cfg = load_config()
        assert cfg.security.allow_unrestricted_paths is True
        kwargs = file_tool_kwargs("file_read", cfg)
        assert kwargs["allow_unrestricted_paths"] is True

        assert FileReadTool().execute(path=str(target)).content == "initial"
        assert (
            FileWriteTool().execute(path=str(target), content="updated").success is True
        )
        assert target.read_text(encoding="utf-8") == "updated"

    def test_non_bool_allow_unrestricted_paths_rejected(self) -> None:
        with pytest.raises(ValueError, match="allow_unrestricted_paths"):
            FileReadTool(allowed_dirs=[], allow_unrestricted_paths="yes")  # type: ignore[arg-type]


class TestFix2ProfileRootStartupGuard:
    """FIX-2: Refuse startup from user profile or broad personal root directories."""

    @pytest.mark.parametrize(
        "folder",
        ["", "Desktop", "Documents", "Downloads", "OneDrive", "OneDrive - Work"],
    )
    def test_refuses_personal_root_cwd_and_names_safe_workspace(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        folder: str,
    ) -> None:
        from click.testing import CliRunner

        from openjarvis.cli import cli

        fake_home = tmp_path / "fake_home"
        fake_home.mkdir()
        target_cwd = fake_home / folder if folder else fake_home
        target_cwd.mkdir(exist_ok=True)
        safe_ws = tmp_path / "safe_ws"
        safe_ws.mkdir()

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(safe_ws))
        monkeypatch.delenv("OPENJARVIS_ALLOW_PERSONAL_CWD", raising=False)
        monkeypatch.chdir(target_cwd)

        result = CliRunner().invoke(cli, ["config", "path"])
        assert result.exit_code != 0
        assert (
            str(safe_ws.resolve()) in result.output
            or "workspace" in result.output.lower()
        )
        assert "allow-personal-cwd" in result.output

    def test_refuses_onedrive_env_root_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from openjarvis.cli import cli

        onedrive = tmp_path / "CloudSync"
        onedrive.mkdir()
        safe_ws = tmp_path / "safe_ws"
        safe_ws.mkdir()

        monkeypatch.setenv("OneDrive", str(onedrive))
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(safe_ws))
        monkeypatch.delenv("OPENJARVIS_ALLOW_PERSONAL_CWD", raising=False)
        monkeypatch.chdir(onedrive)

        result = CliRunner().invoke(cli, ["config", "path"])
        assert result.exit_code != 0
        assert str(safe_ws.resolve()) in result.output

    def test_allows_subdirectory_under_downloads_and_explicit_overrides(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from openjarvis.cli import cli

        fake_home = tmp_path / "fake_home"
        downloads = fake_home / "Downloads"
        repo_subdir = downloads / "MyProject"
        repo_subdir.mkdir(parents=True)

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.delenv("OPENJARVIS_ALLOW_PERSONAL_CWD", raising=False)

        # Subdirectory under Downloads is allowed without override.
        monkeypatch.chdir(repo_subdir)
        sub_res = CliRunner().invoke(cli, ["config", "path"])
        assert sub_res.exit_code == 0, sub_res.output

        # Profile root succeeds only with explicit CLI flag or env override.
        monkeypatch.chdir(fake_home)
        flag_res = CliRunner().invoke(cli, ["--allow-personal-cwd", "config", "path"])
        assert flag_res.exit_code == 0, flag_res.output

        monkeypatch.setenv("OPENJARVIS_ALLOW_PERSONAL_CWD", "1")
        env_res = CliRunner().invoke(cli, ["config", "path"])
        assert env_res.exit_code == 0, env_res.output
