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


class TestFix3SharedPathGuard:
    """FIX-3: Shared path_guard enforced across all file tools, ingestion, API, CLI."""

    def test_traversal_symlink_junction_and_windows_case_normalization(
        self, tmp_path: Path
    ) -> None:
        import sys

        from openjarvis.security.path_guard import check_path_allowed, is_path_within

        ws = tmp_path / "WorkSpace"
        ws.mkdir()
        outside = tmp_path / "Outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("top secret", encoding="utf-8")
        (ws / "ok.txt").write_text("workspace ok", encoding="utf-8")
        sibling = tmp_path / "WorkSpace_Evil"
        sibling.mkdir()
        (sibling / "sib.txt").write_text("sibling", encoding="utf-8")

        # Allowed inside workspace and case-variant on Windows
        assert is_path_within(ws / "ok.txt", [str(ws)]) is True
        if sys.platform == "win32":
            mixed = str(ws / "ok.txt").lower()
            assert is_path_within(mixed, [str(ws).upper()]) is True

        # Traversal and sibling-prefix escapes blocked
        assert (
            check_path_allowed(ws / ".." / "Outside" / "secret.txt", [str(ws)])
            is not None
        )
        assert check_path_allowed(sibling / "sib.txt", [str(ws)]) is not None

        # Symlink escape blocked
        sym = ws / "sym_out"
        try:
            sym.symlink_to(outside, target_is_directory=True)
        except OSError:
            pass
        else:
            assert check_path_allowed(sym / "secret.txt", [str(ws)]) is not None

        # NTFS junction escape blocked on Windows
        if sys.platform == "win32":
            import _winapi

            junc = ws / "junc_out"
            try:
                _winapi.CreateJunction(str(outside), str(junc))
            except OSError:
                pass
            else:
                assert check_path_allowed(junc / "secret.txt", [str(ws)]) is not None

    def test_tools_enforce_allowed_dirs_and_sensitive_files(
        self, tmp_path: Path
    ) -> None:
        import sqlite3
        import subprocess
        from unittest.mock import MagicMock, patch

        from openjarvis.tools.apply_patch import ApplyPatchTool
        from openjarvis.tools.audio_tool import AudioTranscribeTool
        from openjarvis.tools.browser import BrowserScreenshotTool
        from openjarvis.tools.db_query import DatabaseQueryTool
        from openjarvis.tools.git_tool import (
            GitCommitTool,
            GitDiffTool,
            GitLogTool,
            GitStatusTool,
        )
        from openjarvis.tools.pdf_tool import PDFExtractTool
        from openjarvis.tools.storage.ingest import ingest_path
        from openjarvis.tools.storage_tools import MemoryIndexTool

        ws = tmp_path / "ws"
        ws.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()

        # 1. PDFExtractTool
        out_pdf = outside / "secret.pdf"
        out_pdf.write_bytes(b"%PDF-1.4 secret")
        pdf_res = PDFExtractTool(allowed_dirs=[str(ws)]).execute(file_path=str(out_pdf))
        assert pdf_res.success is False
        assert "outside allowed directories" in pdf_res.content

        # 2. ApplyPatchTool
        out_txt = outside / "target.txt"
        out_txt.write_text("a\nb\n", encoding="utf-8")
        patch_diff = f"--- a/{out_txt}\n+++ b/{out_txt}\n@@ -1,2 +1,2 @@\n-a\n+x\n b\n"
        patch_res = ApplyPatchTool(allowed_dirs=[str(ws)]).execute(
            patch=patch_diff, path=str(out_txt), backup=False
        )
        assert patch_res.success is False
        assert "outside allowed directories" in patch_res.content
        assert out_txt.read_text(encoding="utf-8") == "a\nb\n"

        # 3. AudioTranscribeTool (outside path AND .env sensitive check)
        out_audio = outside / "voice.mp3"
        out_audio.write_bytes(b"\x00" * 16)
        env_in_ws = ws / ".env"
        env_in_ws.write_text("API=secret", encoding="utf-8")
        audio_tool = AudioTranscribeTool(allowed_dirs=[str(ws)])
        assert audio_tool.execute(file_path=str(out_audio)).success is False
        assert (
            "sensitive" in audio_tool.execute(file_path=str(env_in_ws)).content.lower()
        )

        # 4. DatabaseQueryTool (db_path and ATTACH)
        out_db = outside / "outside.db"
        conn = sqlite3.connect(str(out_db))
        conn.execute("CREATE TABLE t (x INT)")
        conn.commit()
        conn.close()
        db_tool = DatabaseQueryTool(allowed_dirs=[str(ws)])
        db_res = db_tool.execute(query="SELECT * FROM t", db_path=str(out_db))
        assert db_res.success is False
        assert "outside allowed directories" in db_res.content
        att_res = db_tool.execute(
            query=f"ATTACH DATABASE '{out_db}' AS ext", read_only=False
        )
        assert att_res.success is False
        assert "outside allowed directories" in att_res.content
        assert db_tool.execute(query="SELECT 1").success is True

        # 5. Git tools
        subprocess.run(["git", "init", str(outside)], check=True, capture_output=True)
        for cls in (GitStatusTool, GitDiffTool, GitLogTool):
            gres = cls(allowed_dirs=[str(ws)]).execute(repo_path=str(outside))
            assert gres.success is False
            assert "outside allowed directories" in gres.content
        c_res = GitCommitTool(allowed_dirs=[str(ws)]).execute(
            message="msg", repo_path=str(outside)
        )
        assert c_res.success is False
        assert "outside allowed directories" in c_res.content

        # 6. MemoryIndexTool & ingest_path
        backend = MagicMock()
        out_note = outside / "note.txt"
        out_note.write_text("word " * 20, encoding="utf-8")
        mi_res = MemoryIndexTool(backend, allowed_dirs=[str(ws)]).execute(
            path=str(out_note)
        )
        assert mi_res.success is False
        assert "outside allowed directories" in mi_res.content

        env_out = ws / ".env"
        with pytest.raises(PermissionError, match="sensitive"):
            ingest_path(env_out)

        # 7. BrowserScreenshotTool
        shot_out = outside / "shot.png"
        fake_page = MagicMock()
        fake_page.screenshot.return_value = b"\x89PNGdata"
        fake_session = MagicMock()
        fake_session.page = fake_page
        with patch("openjarvis.tools.browser._session", fake_session):
            shot_tool = BrowserScreenshotTool(allowed_dirs=[str(ws)])
            b_res = shot_tool.execute(path=str(shot_out))
            assert b_res.success is False
            assert "outside allowed directories" in b_res.content
            assert not shot_out.exists()
            assert shot_tool.execute().success is True

    def test_capability_requirements_include_file_access(self) -> None:
        from openjarvis.security.capabilities import (
            DEFAULT_TOOL_CAPABILITIES,
            Capability,
        )

        assert Capability.FILE_READ in DEFAULT_TOOL_CAPABILITIES["memory_index"]
        assert Capability.FILE_WRITE in DEFAULT_TOOL_CAPABILITIES["browser_screenshot"]

    def test_api_memory_index_and_connector_enforce_allowed_dirs_without_workspace_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("fastapi")
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from openjarvis.server.api_routes import include_all_routes
        from openjarvis.server.connectors_router import create_connectors_router

        ws = tmp_path / "ws"
        ws.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        out_doc = outside / "doc.txt"
        out_doc.write_text("private content", encoding="utf-8")

        cfg_path = tmp_path / "config.toml"
        cfg_path.write_text(
            f'[security]\nallowed_dirs = ["{ws.as_posix()}"]\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg_path))
        load_config.cache_clear()

        app = FastAPI()
        include_all_routes(app)
        app.include_router(create_connectors_router())
        app.state.memory_backend = object()  # ensure backend exists
        client = TestClient(app)

        resp = client.post("/v1/memory/index", json={"path": str(out_doc)})
        assert resp.status_code == 403
        assert "allowed" in resp.json()["detail"].lower()

        conn_resp = client.post(
            "/v1/connectors/obsidian/connect", json={"path": str(outside)}
        )
        assert conn_resp.status_code == 403
        assert "allowed" in conn_resp.json()["detail"].lower()

    def test_cli_connect_research_and_memory_index_enforce_allowed_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import MagicMock

        from click.testing import CliRunner

        from openjarvis.cli import cli

        ws = tmp_path / "ws"
        ws.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        out_doc = outside / "doc.txt"
        out_doc.write_text("private", encoding="utf-8")

        cfg_path = tmp_path / "config.toml"
        cfg_path.write_text(
            f'[security]\nallowed_dirs = ["{ws.as_posix()}"]\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENJARVIS_HOME", str(tmp_path / "ojhome"))
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(ws))
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg_path))
        load_config.cache_clear()

        runner = CliRunner()

        # jarvis memory index <outside> refused
        mem_res = runner.invoke(cli, ["memory", "index", str(out_doc)])
        assert mem_res.exit_code != 0
        assert "outside allowed directories" in " ".join(mem_res.output.split()).lower()

        # jarvis connect obsidian --path <outside> refused without connecting
        mock_cls = MagicMock()
        mock_cls.auth_type = "filesystem"
        with pytest.MonkeyPatch.context() as mp:
            from openjarvis.core.registry import ConnectorRegistry

            mp.setattr(
                ConnectorRegistry,
                "contains",
                classmethod(lambda _cls, s: s == "obsidian"),
            )
            mp.setattr(
                ConnectorRegistry,
                "get",
                classmethod(lambda _cls, s: mock_cls),
            )
            conn_res = runner.invoke(
                cli, ["connect", "--path", str(outside), "obsidian"]
            )
            assert (
                "outside allowed directories"
                in " ".join(conn_res.output.split()).lower()
            )
            mock_cls.assert_not_called()

        # jarvis deep-research-setup --obsidian-vault <outside> refused
        dr_res = runner.invoke(
            cli, ["deep-research-setup", "--obsidian-vault", str(outside)]
        )
        assert dr_res.exit_code != 0
        assert "outside allowed directories" in " ".join(dr_res.output.split()).lower()

    def test_file_tool_kwargs_wires_all_guarded_tools(self, tmp_path: Path) -> None:
        from openjarvis.core.config import JarvisConfig

        cfg = JarvisConfig()
        cfg.security.allowed_dirs = [str(tmp_path)]
        for tool_name in (
            "file_read",
            "file_write",
            "memory_index",
            "pdf_extract",
            "git_status",
            "git_diff",
            "git_log",
            "git_commit",
            "audio_transcribe",
            "apply_patch",
            "db_query",
            "browser_screenshot",
        ):
            kwargs = file_tool_kwargs(tool_name, cfg)
            assert kwargs.get("allowed_dirs") == [str(tmp_path)], tool_name


class TestFix4ShellExecPathGuard:
    """FIX-4: shell_exec enforces allowed_dirs on working_dir and path arguments."""

    def test_shell_exec_blocks_outside_working_dir_and_path_args(
        self, tmp_path: Path
    ) -> None:
        import sys

        from openjarvis.tools.shell_exec import ShellExecTool

        ws = tmp_path / "ws"
        ws.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_text("top secret", encoding="utf-8")
        (ws / "hello.txt").write_text("hi ws", encoding="utf-8")

        tool = ShellExecTool(allowed_dirs=[str(ws)])
        assert "best-effort" in tool.spec.description.lower()
        assert "code:execute" in tool.spec.description

        # Outside working_dir denied
        wd_res = tool.execute(
            command=f'"{sys.executable}" -c "print(1)"',
            working_dir=str(outside),
        )
        assert wd_res.success is False
        assert "outside allowed directories" in wd_res.content

        # Outside file read / redirect / traversal arguments denied
        for bad_cmd in (
            f"type {secret}" if sys.platform == "win32" else f"cat {secret}",
            f"dir {outside}" if sys.platform == "win32" else f"ls {outside}",
            f"echo pwn > {outside / 'out.txt'}",
            "cat ../outside/secret.txt",
            f'"{sys.executable}" -c "print(open(r\'{secret}\').read())"',
            "ls ~/secret",
        ):
            res = tool.execute(command=bad_cmd, working_dir=str(ws))
            assert res.success is False, f"Expected block for: {bad_cmd}"
            assert "outside allowed directories" in res.content.lower()

        assert not (outside / "out.txt").exists()

        # Inside workspace command succeeds (including sys.executable)
        ok_res = tool.execute(
            command=f'"{sys.executable}" -c "print(open(\'hello.txt\').read())"',
            working_dir=str(ws),
        )
        assert ok_res.success is True
        assert "hi ws" in ok_res.content

    def test_shell_exec_wired_in_file_tool_kwargs_and_default_deny_kept(
        self, tmp_path: Path
    ) -> None:
        from openjarvis.core.config import CapabilitiesConfig, JarvisConfig
        from openjarvis.tools.shell_exec import ShellExecTool

        assert CapabilitiesConfig().default_deny is True
        cfg = JarvisConfig()
        cfg.security.allowed_dirs = [str(tmp_path)]
        kwargs = file_tool_kwargs("shell_exec", cfg)
        assert kwargs.get("allowed_dirs") == [str(tmp_path)]
        assert (
            ShellExecTool(allowed_dirs=[]).execute(command="echo hi").success is False
        )


class TestFix5ExplicitHomeCreation:
    """FIX-5: Do not silently create ~/.openjarvis or auto-index on first run."""

    @staticmethod
    def _setup_unset_home_env(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Path, Path]:
        fake_home = tmp_path / "profile"
        safe_cwd = tmp_path / "work"
        fake_home.mkdir(parents=True, exist_ok=True)
        safe_cwd.mkdir(parents=True, exist_ok=True)
        expected_dir = fake_home / ".openjarvis"
        expected_cfg = expected_dir / "config.toml"

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.delenv("OPENJARVIS_HOME", raising=False)
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        monkeypatch.delenv("OPENJARVIS_CONFIG", raising=False)
        monkeypatch.delenv("OPENJARVIS_ACCEPT_DEFAULT_HOME", raising=False)
        monkeypatch.chdir(safe_cwd)

        from openjarvis.cli import init_cmd, quickstart_cmd
        from openjarvis.core import config as core_cfg

        monkeypatch.setattr(core_cfg, "DEFAULT_CONFIG_DIR", expected_dir)
        monkeypatch.setattr(core_cfg, "DEFAULT_CONFIG_PATH", expected_cfg)
        monkeypatch.setattr(init_cmd, "DEFAULT_CONFIG_DIR", expected_dir)
        monkeypatch.setattr(init_cmd, "DEFAULT_CONFIG_PATH", expected_cfg)
        monkeypatch.setattr(quickstart_cmd, "DEFAULT_CONFIG_DIR", expected_dir)
        monkeypatch.setattr(quickstart_cmd, "DEFAULT_CONFIG_PATH", expected_cfg)
        load_config.cache_clear()
        return expected_dir, expected_cfg

    def test_load_config_does_not_silently_create_default_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected_dir, _ = self._setup_unset_home_env(tmp_path, monkeypatch)
        cfg = load_config()
        assert cfg.security.allowed_dirs != ["."]
        assert not expected_dir.exists()

    def test_first_run_without_openjarvis_home_refuses_silent_creation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from openjarvis.cli import cli

        expected_dir, expected_cfg = self._setup_unset_home_env(tmp_path, monkeypatch)
        runner = CliRunner()

        # Non-interactive `jarvis init` without confirmation/flag refuses & prints hint
        res_init = runner.invoke(
            cli, ["init", "--engine", "ollama", "--no-download", "--no-scan"]
        )
        assert res_init.exit_code != 0
        assert not expected_dir.exists()
        assert "OPENJARVIS_HOME" in res_init.output
        assert str(expected_dir) in res_init.output

        # Bare `jarvis` without config or confirmation also refuses without creating
        res_bare = runner.invoke(cli, [])
        assert res_bare.exit_code != 0
        assert not expected_dir.exists()
        assert not expected_cfg.exists()
        assert "OPENJARVIS_HOME" in res_bare.output

        # Explicit "n" interactive answer refuses cleanly
        res_no = runner.invoke(
            cli,
            ["init", "--engine", "ollama", "--no-download", "--no-scan"],
            input="n\n",
        )
        assert res_no.exit_code != 0
        assert not expected_dir.exists()

    def test_first_run_allows_with_confirmation_flag_or_env_and_never_auto_indexes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import MagicMock

        from click.testing import CliRunner

        from openjarvis.cli import cli

        expected_dir, expected_cfg = self._setup_unset_home_env(tmp_path, monkeypatch)
        ingest_spy = MagicMock()
        monkeypatch.setattr("openjarvis.tools.storage.ingest.ingest_path", ingest_spy)

        runner = CliRunner()

        # 1. Explicit CLI flag --confirm-default-home succeeds and never auto-indexes
        res_flag = runner.invoke(
            cli,
            [
                "init",
                "--engine",
                "ollama",
                "--no-download",
                "--no-scan",
                "--no-analytics",
                "--confirm-default-home",
            ],
        )
        assert res_flag.exit_code == 0, res_flag.output
        assert expected_cfg.exists()
        assert str(expected_dir) in res_flag.output
        assert "OPENJARVIS_HOME" in res_flag.output
        assert not (expected_dir / "knowledge.db").exists()
        ingest_spy.assert_not_called()

        # 2. Interactive confirmation "y" on fresh directory succeeds
        fresh_dir, fresh_cfg = self._setup_unset_home_env(
            tmp_path / "interactive", monkeypatch
        )
        res_yes = runner.invoke(
            cli,
            [
                "init",
                "--engine",
                "ollama",
                "--no-download",
                "--no-scan",
                "--no-analytics",
            ],
            input="y\n",
        )
        assert res_yes.exit_code == 0, res_yes.output
        assert fresh_cfg.exists()
        assert not (fresh_dir / "knowledge.db").exists()
        ingest_spy.assert_not_called()

        # 3. OPENJARVIS_ACCEPT_DEFAULT_HOME=1 succeeds cleanly
        env_dir, env_cfg = self._setup_unset_home_env(
            tmp_path / "envaccept", monkeypatch
        )
        monkeypatch.setenv("OPENJARVIS_ACCEPT_DEFAULT_HOME", "1")
        res_env = runner.invoke(
            cli,
            [
                "init",
                "--engine",
                "ollama",
                "--no-download",
                "--no-scan",
                "--no-analytics",
            ],
        )
        assert res_env.exit_code == 0, res_env.output
        assert env_cfg.exists()
        ingest_spy.assert_not_called()
