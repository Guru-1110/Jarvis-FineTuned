"""Tests for F5 — fail-closed security defaults and ServerConfig.allowed_hosts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import get_args, get_origin
from unittest.mock import MagicMock

import pytest

from openjarvis.core.config import (
    CapabilitiesConfig,
    JarvisConfig,
    SecurityConfig,
    ServerConfig,
    load_config,
    validate_config_key,
)
from openjarvis.core.events import EventBus
from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.security import setup_security
from openjarvis.security.capabilities import CapabilityPolicy
from openjarvis.tools._stubs import BaseTool, ToolExecutor, ToolSpec
from openjarvis.tools.calculator import CalculatorTool
from openjarvis.tools.file_read import FileReadTool
from openjarvis.tools.file_write import FileWriteTool


def _make_mock_engine() -> MagicMock:
    engine = MagicMock()
    engine.engine_id = "mock"
    engine.health.return_value = True
    engine.list_models.return_value = ["test-model"]
    engine.generate.return_value = {
        "content": "ok",
        "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
        "model": "test-model",
        "finish_reason": "stop",
    }

    async def _stream(messages, *, model, temperature=0.7, max_tokens=1024, **kw):
        yield "ok"

    engine.stream = _stream
    return engine


def _point_to_missing_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    missing = tmp_path / "missing-config.toml"
    monkeypatch.setenv("OPENJARVIS_CONFIG", str(missing))
    load_config.cache_clear()
    return missing


class _ProbeTool(BaseTool):
    """Minimal tool stand-in to verify RBAC enforcement without side effects."""

    def __init__(self, name: str, capabilities: list[str]) -> None:
        self.tool_id = name
        self._name = name
        self._caps = capabilities
        self.called = 0

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name=self._name,
            description=f"Probe tool {self._name}",
            required_capabilities=self._caps,
        )

    def execute(self, **params) -> ToolResult:
        self.called += 1
        return ToolResult(tool_name=self._name, content="ok", success=True)


class TestSecureConfigDefaults:
    """Default dataclass and fresh load_config() values are fail-closed."""

    def test_dataclass_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from openjarvis.core.paths import get_workspace_dirs

        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        caps = CapabilitiesConfig()
        assert caps.enabled is True
        assert caps.default_deny is True
        assert caps.policy_path == ""

        sec = SecurityConfig()
        assert sec.allowed_dirs != ["."]
        assert sec.allowed_dirs == get_workspace_dirs()
        assert sec.allow_unrestricted_paths is False

        srv = ServerConfig()
        assert srv.allowed_hosts == []

    def test_load_config_without_toml_uses_secure_defaults(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from openjarvis.core.paths import get_workspace_dirs

        _point_to_missing_config(tmp_path, monkeypatch)
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        cfg = load_config()
        assert cfg.security.capabilities.enabled is True
        assert cfg.security.capabilities.default_deny is True
        assert cfg.security.allowed_dirs == get_workspace_dirs()
        assert cfg.security.allow_unrestricted_paths is False
        assert cfg.server.allowed_hosts == []

    def test_server_allowed_hosts_key_is_valid_list_str(self) -> None:
        field_type = validate_config_key("server.allowed_hosts")
        assert get_origin(field_type) is list
        assert get_args(field_type) == (str,)


class TestCapabilityPolicyDefaultDeny:
    """CapabilityPolicy defaults to deny-by-default on both backends."""

    @pytest.mark.parametrize("backend", ["native", "python"])
    def test_capability_policy_defaults_to_deny_and_supports_opt_out(
        self, backend: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import openjarvis._rust_bridge as bridge

        if backend == "native" and not bridge.RUST_AVAILABLE:
            pytest.skip("native extension unavailable")
        monkeypatch.setattr(bridge, "RUST_AVAILABLE", backend == "native")

        default_policy = CapabilityPolicy()
        assert default_policy.check("agent1", "file:read") is False
        assert default_policy.check("agent1", "code:execute") is False

        open_policy = CapabilityPolicy(default_deny=False)
        assert open_policy.check("agent1", "file:read") is True
        assert open_policy.check("agent1", "code:execute") is True


class TestFreshUserFilesystemBoundaries:
    """With no config.toml, file_read and file_write are scoped to workspace."""

    def test_fresh_user_file_tools_work_in_workspace_and_refuse_outside(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _point_to_missing_config(tmp_path, monkeypatch)
        monkeypatch.delenv("OPENJARVIS_WORKSPACE", raising=False)
        oj_home = tmp_path / "ojhome"
        monkeypatch.setenv("OPENJARVIS_HOME", str(oj_home))
        workspace = oj_home / "workspace"
        workspace.mkdir(parents=True)
        sibling_prefix = oj_home / "workspace_other"
        sibling_prefix.mkdir()
        outside = tmp_path / "outside.txt"
        outside.write_text("outside secret", encoding="utf-8")
        parent_outside = oj_home / "outside.txt"
        parent_outside.write_text("parent outside secret", encoding="utf-8")
        sibling_file = sibling_prefix / "secret.txt"
        sibling_file.write_text("sibling secret", encoding="utf-8")
        other_cwd = tmp_path / "other_cwd"
        other_cwd.mkdir()
        (other_cwd / "cwd.txt").write_text("cwd secret", encoding="utf-8")

        monkeypatch.chdir(other_cwd)
        reader = FileReadTool()
        writer = FileWriteTool()

        assert (
            writer.execute(path="note.txt", content="hello workspace").success is True
        )
        assert (
            writer.execute(
                path=str(workspace / "sub" / "nested.txt"),
                content="nested ok",
                create_dirs=True,
            ).success
            is True
        )

        read_rel = reader.execute(path="note.txt")
        assert read_rel.success is True
        assert read_rel.content == "hello workspace"

        read_abs = reader.execute(path=str(workspace / "sub" / "nested.txt"))
        assert read_abs.success is True
        assert read_abs.content == "nested ok"

        for bad_target in (
            str(outside),
            "../outside.txt",
            str(sibling_file),
            str(other_cwd / "cwd.txt"),
        ):
            r_res = reader.execute(path=bad_target)
            assert r_res.success is False
            assert "outside allowed directories" in r_res.content

            w_res = writer.execute(path=bad_target, content="blocked")
            assert w_res.success is False
            assert "outside allowed directories" in w_res.content

        assert outside.read_text(encoding="utf-8") == "outside secret"
        assert sibling_file.read_text(encoding="utf-8") == "sibling secret"

    def test_explicit_config_toml_overrides_defaults(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        custom_dir = tmp_path / "custom"
        custom_dir.mkdir()
        outside = tmp_path / "outside.txt"
        outside.write_text("outside data", encoding="utf-8")

        cfg_path = tmp_path / "config.toml"
        cfg_path.write_text(
            f'[security]\nallowed_dirs = ["{custom_dir.as_posix()}"]\n'
            "[security.capabilities]\n"
            "enabled = false\n"
            "default_deny = false\n"
            "[server]\n"
            'allowed_hosts = ["jarvis.lan"]\n',
            encoding="utf-8",
        )
        cfg = load_config(cfg_path)
        assert cfg.security.allowed_dirs == [custom_dir.as_posix()]
        assert cfg.security.capabilities.enabled is False
        assert cfg.security.capabilities.default_deny is False
        assert cfg.server.allowed_hosts == ["jarvis.lan"]

        # File tools respect the TOML allowed_dirs instead of cwd.
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg_path))
        load_config.cache_clear()
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        monkeypatch.chdir(workspace)

        reader = FileReadTool()
        writer = FileWriteTool()
        assert writer.execute(path="inside_custom.txt", content="ok").success is True
        assert reader.execute(path=str(custom_dir / "inside_custom.txt")).success
        assert reader.execute(path=str(outside)).success is False

        # Explicit empty list denies all paths unless allow_unrestricted_paths is true.
        cfg_path.write_text("[security]\nallowed_dirs = []\n", encoding="utf-8")
        load_config.cache_clear()
        denied_reader = FileReadTool()
        denied_writer = FileWriteTool()
        assert denied_reader.execute(path=str(outside)).success is False
        assert (
            denied_writer.execute(path=str(outside), content="blocked").success is False
        )
        assert outside.read_text(encoding="utf-8") == "outside data"

        # Explicit opt-in flag restores unrestricted file access.
        cfg_path.write_text(
            "[security]\nallowed_dirs = []\nallow_unrestricted_paths = true\n",
            encoding="utf-8",
        )
        load_config.cache_clear()
        unrestricted_reader = FileReadTool()
        unrestricted_writer = FileWriteTool()
        assert unrestricted_reader.execute(path=str(outside)).content == "outside data"
        assert (
            unrestricted_writer.execute(path=str(outside), content="updated").success
            is True
        )


class TestFreshUserCapabilityEnforcement:
    """With no config.toml, setup_security applies conservative RBAC defaults."""

    def test_fresh_user_baseline_allows_read_fetch_memory_and_denies_writes_exec_admin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _point_to_missing_config(tmp_path, monkeypatch)
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        (workspace / "readme.txt").write_text("workspace doc", encoding="utf-8")
        outside = tmp_path / "outside.txt"
        outside.write_text("outside doc", encoding="utf-8")
        monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(workspace))
        monkeypatch.chdir(tmp_path)

        cfg = load_config()
        cfg.security.rate_limit_enabled = False
        sec = setup_security(cfg, _make_mock_engine(), EventBus())
        try:
            assert sec.capability_policy is not None

            web_search = _ProbeTool("web_search", ["network:fetch"])
            memory_retrieve = _ProbeTool("memory_retrieve", ["memory:read"])
            file_write = FileWriteTool()
            shell_exec = _ProbeTool("shell_exec", ["code:execute"])
            code_interp = _ProbeTool("code_interpreter", ["code:execute"])
            agent_spawn = _ProbeTool("agent_spawn", ["system:admin"])

            executor = ToolExecutor(
                [
                    CalculatorTool(),
                    FileReadTool(),
                    web_search,
                    memory_retrieve,
                    file_write,
                    shell_exec,
                    code_interp,
                    agent_spawn,
                ],
                capability_policy=sec.capability_policy,
                agent_id="simple",
            )

            # Allowed baseline operations
            calc_res = executor.execute(
                ToolCall(id="1", name="calculator", arguments='{"expression": "2 + 3"}')
            )
            assert calc_res.success is True
            assert "5" in calc_res.content

            read_ok = executor.execute(
                ToolCall(
                    id="2",
                    name="file_read",
                    arguments=json.dumps({"path": "readme.txt"}),
                )
            )
            assert read_ok.success is True
            assert "workspace doc" in read_ok.content

            # file:read capability is granted, but allowed_dirs still blocks outside cwd
            read_outside = executor.execute(
                ToolCall(
                    id="3",
                    name="file_read",
                    arguments=json.dumps({"path": str(outside)}),
                )
            )
            assert read_outside.success is False
            assert "outside allowed directories" in read_outside.content

            assert (
                executor.execute(
                    ToolCall(id="4", name="web_search", arguments="{}")
                ).success
                is True
            )
            assert (
                executor.execute(
                    ToolCall(id="5", name="memory_retrieve", arguments="{}")
                ).success
                is True
            )

            # Denied privileged operations
            for call_id, name, args in (
                ("6", "file_write", json.dumps({"path": "x.txt", "content": "hi"})),
                ("7", "shell_exec", "{}"),
                ("8", "code_interpreter", "{}"),
                ("9", "agent_spawn", "{}"),
            ):
                res = executor.execute(ToolCall(id=call_id, name=name, arguments=args))
                assert res.success is False
                assert "denied" in res.content.lower()

            assert shell_exec.called == 0
            assert code_interp.called == 0
            assert agent_spawn.called == 0
            assert not (workspace / "x.txt").exists()
        finally:
            if sec.audit_logger is not None:
                sec.audit_logger.close()

    def test_explicit_toml_can_disable_or_open_capabilities(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg_path = tmp_path / "config.toml"
        cfg_path.write_text(
            "[security.capabilities]\ndefault_deny = false\n",
            encoding="utf-8",
        )
        load_config.cache_clear()
        cfg = load_config(cfg_path)
        cfg.security.rate_limit_enabled = False
        sec_open = setup_security(cfg, _make_mock_engine(), EventBus())
        try:
            assert sec_open.capability_policy is not None
            shell_exec = _ProbeTool("shell_exec", ["code:execute"])
            executor = ToolExecutor(
                [shell_exec],
                capability_policy=sec_open.capability_policy,
                agent_id="simple",
            )
            res = executor.execute(ToolCall(id="1", name="shell_exec", arguments="{}"))
            assert res.success is True
            assert shell_exec.called == 1
        finally:
            if sec_open.audit_logger is not None:
                sec_open.audit_logger.close()

        cfg_path.write_text(
            "[security.capabilities]\nenabled = false\n",
            encoding="utf-8",
        )
        load_config.cache_clear()
        cfg_disabled = load_config(cfg_path)
        cfg_disabled.security.rate_limit_enabled = False
        sec_disabled = setup_security(cfg_disabled, _make_mock_engine(), EventBus())
        try:
            assert sec_disabled.capability_policy is None
        finally:
            if sec_disabled.audit_logger is not None:
                sec_disabled.audit_logger.close()


class TestServerConfigAllowedHostsWiring:
    """ServerConfig.allowed_hosts reaches create_app() with proper precedence."""

    @pytest.fixture(autouse=True)
    def _clear_env_hosts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("OPENJARVIS_ALLOWED_HOSTS", raising=False)

    @staticmethod
    def _make_cfg(
        *,
        host: str = "127.0.0.1",
        allowed_hosts: list[str] | None = None,
    ) -> JarvisConfig:
        cfg = JarvisConfig()
        cfg.server.host = host
        if allowed_hosts is not None:
            cfg.server.allowed_hosts = allowed_hosts
        cfg.analytics.enabled = False
        cfg.traces.enabled = False
        cfg.security.enabled = False
        return cfg

    def test_loopback_allows_config_allowed_hosts_and_defaults(self) -> None:
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient

        from openjarvis.server.app import create_app

        cfg = self._make_cfg(host="127.0.0.1", allowed_hosts=["jarvis.lan"])
        app = create_app(_make_mock_engine(), "test-model", config=cfg)
        client = TestClient(app, base_url="http://localhost")

        assert client.get("/health", headers={"Host": "jarvis.lan"}).status_code == 200
        assert client.get("/health", headers={"Host": "localhost"}).status_code == 200
        assert client.get("/health", headers={"Host": "evil.com"}).status_code == 400

    def test_non_loopback_enforces_config_allowed_hosts(self) -> None:
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient

        from openjarvis.server.app import create_app

        cfg = self._make_cfg(host="0.0.0.0", allowed_hosts=["api.example.com"])
        app = create_app(
            _make_mock_engine(),
            "test-model",
            config=cfg,
            api_key="oj_sk_f5_test_key",
        )
        client = TestClient(app, base_url="http://localhost")

        assert client.get("/v1/models", headers={"Host": "evil.com"}).status_code == 400
        assert (
            client.get("/v1/models", headers={"Host": "127.0.0.1"}).status_code == 400
        )
        assert (
            client.get("/v1/models", headers={"Host": "api.example.com"}).status_code
            == 401
        )
        ok = client.get(
            "/v1/models",
            headers={
                "Host": "api.example.com",
                "Authorization": "Bearer oj_sk_f5_test_key",
            },
        )
        assert ok.status_code == 200

    def test_precedence_arg_overrides_env_overrides_config(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient

        from openjarvis.server.app import create_app

        cfg = self._make_cfg(host="0.0.0.0", allowed_hosts=["from-config.lan"])

        monkeypatch.setenv("OPENJARVIS_ALLOWED_HOSTS", "from-env.lan")
        app_env = create_app(
            _make_mock_engine(),
            "test-model",
            config=cfg,
            api_key="oj_sk_f5_test_key",
        )
        client_env = TestClient(app_env, base_url="http://localhost")
        assert (
            client_env.get("/health", headers={"Host": "from-env.lan"}).status_code
            == 200
        )
        assert (
            client_env.get("/health", headers={"Host": "from-config.lan"}).status_code
            == 400
        )

        app_arg = create_app(
            _make_mock_engine(),
            "test-model",
            config=cfg,
            api_key="oj_sk_f5_test_key",
            allowed_hosts=["from-arg.lan"],
        )
        client_arg = TestClient(app_arg, base_url="http://localhost")
        assert (
            client_arg.get("/health", headers={"Host": "from-arg.lan"}).status_code
            == 200
        )
        assert (
            client_arg.get("/health", headers={"Host": "from-env.lan"}).status_code
            == 400
        )
        assert (
            client_arg.get("/health", headers={"Host": "from-config.lan"}).status_code
            == 400
        )

    def test_create_app_with_bind_host_and_no_config_reads_load_config_allowed_hosts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient

        from openjarvis.server.app import create_app

        cfg_path = tmp_path / "config.toml"
        cfg_path.write_text(
            '[server]\nallowed_hosts = ["from-toml.lan"]\n'
            "[security]\nenabled = false\n"
            "[traces]\nenabled = false\n"
            "[analytics]\nenabled = false\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(cfg_path))
        load_config.cache_clear()

        app = create_app(
            _make_mock_engine(),
            "test-model",
            bind_host="0.0.0.0",
            api_key="oj_sk_f5_test_key",
        )
        client = TestClient(app, base_url="http://localhost")
        assert (
            client.get("/health", headers={"Host": "from-toml.lan"}).status_code == 200
        )
        assert client.get("/health", headers={"Host": "evil.com"}).status_code == 400
