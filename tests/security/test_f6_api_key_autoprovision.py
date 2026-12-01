"""Security tests for F6: loopback API key auto-provisioning on `jarvis serve`."""

from __future__ import annotations

import importlib
import logging
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import tomllib
from click.testing import CliRunner

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")
from fastapi.testclient import TestClient  # noqa: E402

from openjarvis.cli import cli  # noqa: E402
from openjarvis.core.config import JarvisConfig, load_config  # noqa: E402
from openjarvis.server.app import create_app  # noqa: E402

serve_mod = importlib.import_module("openjarvis.cli.serve")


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
    return engine


def _make_serve_config() -> JarvisConfig:
    cfg = JarvisConfig()
    cfg.agent_manager.enabled = False
    cfg.telemetry.enabled = False
    cfg.traces.enabled = False
    cfg.channel.enabled = False
    cfg.skills.enabled = False
    cfg.analytics.enabled = False
    cfg.security.enabled = False
    cfg.server.host = "127.0.0.1"
    cfg.server.port = 8000
    cfg.server.agent = ""
    cfg.intelligence.default_model = "test-model"
    return cfg


def _invoke_serve(
    monkeypatch: pytest.MonkeyPatch,
    *,
    cfg: JarvisConfig | None = None,
    real_create_app: bool = False,
) -> tuple[object, list[str], object | None]:
    """Run `jarvis serve` with engine/uvicorn stubbed and capture app creation."""
    engine = _make_mock_engine()
    sec = MagicMock(
        engine=engine,
        capability_policy=None,
        rate_limiter=None,
        audit_logger=None,
    )
    if cfg is not None:
        monkeypatch.setattr(serve_mod, "load_config", lambda *a, **k: cfg)
    monkeypatch.setattr(serve_mod, "inject_credentials", lambda: None)
    monkeypatch.setattr(serve_mod, "get_engine", lambda *a, **k: ("mock", engine))
    monkeypatch.setattr(serve_mod, "discover_engines", lambda *a, **k: [])
    monkeypatch.setattr(serve_mod, "discover_models", lambda *a, **k: {})
    monkeypatch.setattr("openjarvis.security.setup_security", lambda *a, **k: sec)

    captured_keys: list[str] = []
    captured_apps: list[object] = []

    def _create_app_wrapper(*args, **kwargs):
        captured_keys.append(kwargs.get("api_key", ""))
        if real_create_app:
            app = create_app(*args, **kwargs)
        else:
            app = MagicMock(name="app")
        captured_apps.append(app)
        return app

    with (
        patch("openjarvis.server.app.create_app", side_effect=_create_app_wrapper),
        patch("openjarvis.server.daemon.run_server", lambda *a, **k: None),
    ):
        result = CliRunner().invoke(cli, ["serve"], catch_exceptions=False)

    return result, captured_keys, (captured_apps[0] if captured_apps else None)


@pytest.fixture(autouse=True)
def _isolated_home_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate OPENJARVIS_HOME per test and clear API-key env vars."""
    home = tmp_path / "openjarvis-home"
    monkeypatch.setenv("OPENJARVIS_HOME", str(home))
    monkeypatch.delenv("OPENJARVIS_CONFIG", raising=False)
    monkeypatch.delenv("OPENJARVIS_API_KEY", raising=False)
    load_config.cache_clear()
    return home


def _unwrap_output(output: str) -> str:
    """Join Rich 80-col wrapped lines so long paths match reliably."""
    return "".join(output.splitlines())


class TestLoopbackApiKeyAutoprovision:
    """F6: `jarvis serve` provisions an API key on first run even on loopback."""

    def test_first_run_generates_persists_enforces_and_prints_path_only(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        cfg_path = _isolated_home_and_env / "config.toml"
        assert not cfg_path.exists()

        with caplog.at_level(logging.DEBUG):
            result, keys, app = _invoke_serve(
                monkeypatch,
                cfg=_make_serve_config(),
                real_create_app=True,
            )

        assert result.exit_code == 0, result.output
        assert len(keys) == 1
        key = keys[0]
        assert key.startswith("oj_sk_")
        assert len(key) > 20

        # Persisted in config.toml under [server.auth].api_key
        assert cfg_path.is_file()
        parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        assert parsed["server"]["auth"]["api_key"] == key

        # Notice mentions config file path and setting, never the secret key value
        unwrapped = _unwrap_output(result.output)
        assert str(cfg_path) in unwrapped
        assert "[server.auth].api_key" in unwrapped
        assert key not in result.output
        assert key not in caplog.text

        # Enforced immediately on loopback /v1/* endpoints
        client = TestClient(app, base_url="http://localhost")
        assert (
            client.get("/v1/models", headers={"Host": "localhost"}).status_code == 401
        )
        assert (
            client.get(
                "/v1/models",
                headers={
                    "Host": "localhost",
                    "Authorization": f"Bearer {key}",
                },
            ).status_code
            == 200
        )

    def test_second_run_reuses_persisted_key_without_regenerating(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cfg_path = _isolated_home_and_env / "config.toml"

        first_res, first_keys, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())
        assert first_res.exit_code == 0, first_res.output
        first_text = cfg_path.read_text(encoding="utf-8")

        second_res, second_keys, _ = _invoke_serve(
            monkeypatch, cfg=_make_serve_config()
        )
        assert second_res.exit_code == 0, second_res.output
        assert second_keys == first_keys
        assert cfg_path.read_text(encoding="utf-8") == first_text
        assert "Generated a server API key" not in second_res.output

    def test_empty_api_key_in_config_triggers_provisioning(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _isolated_home_and_env.mkdir(parents=True, exist_ok=True)
        cfg_path = _isolated_home_and_env / "config.toml"
        cfg_path.write_text('[server.auth]\napi_key = ""\n', encoding="utf-8")

        result, keys, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())
        assert result.exit_code == 0, result.output
        assert keys[0].startswith("oj_sk_")
        parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        assert parsed["server"]["auth"]["api_key"] == keys[0]

    def test_env_var_wins_and_never_writes_or_overwrites_disk(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        cfg_path = _isolated_home_and_env / "config.toml"
        env_key = "oj_sk_env_supplied_secret_12345"
        monkeypatch.setenv("OPENJARVIS_API_KEY", env_key)

        with caplog.at_level(logging.DEBUG):
            result, keys, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())

        assert result.exit_code == 0, result.output
        assert keys == [env_key]
        assert not cfg_path.exists()
        assert env_key not in result.output
        assert env_key not in caplog.text

        # Existing config key also stays untouched when OPENJARVIS_API_KEY is set
        _isolated_home_and_env.mkdir(parents=True, exist_ok=True)
        original = '[server.auth]\napi_key = "oj_sk_existing_file_key"\n'
        cfg_path.write_text(original, encoding="utf-8")

        result2, keys2, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())
        assert result2.exit_code == 0, result2.output
        assert keys2 == [env_key]
        assert cfg_path.read_text(encoding="utf-8") == original

    def test_existing_config_key_is_untouched(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        _isolated_home_and_env.mkdir(parents=True, exist_ok=True)
        cfg_path = _isolated_home_and_env / "config.toml"
        stored_key = "oj_sk_preexisting_user_key_999"
        original = (
            "# Keep this header comment\n"
            "[server.auth]\n"
            f'api_key = "{stored_key}"  # inline note\n'
        )
        cfg_path.write_text(original, encoding="utf-8")

        with caplog.at_level(logging.DEBUG):
            result, keys, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())

        assert result.exit_code == 0, result.output
        assert keys == [stored_key]
        assert cfg_path.read_text(encoding="utf-8") == original
        assert stored_key not in result.output
        assert stored_key not in caplog.text

    def test_preserves_existing_toml_content_and_comments(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _isolated_home_and_env.mkdir(parents=True, exist_ok=True)
        cfg_path = _isolated_home_and_env / "config.toml"
        existing_toml = (
            "# User top comment\n"
            "[engine]\n"
            'default = "ollama"\n\n'
            "[server]\n"
            'host = "127.0.0.1"  # loopback only\n'
            "port = 8123\n"
        )
        cfg_path.write_text(existing_toml, encoding="utf-8")

        result, keys, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())
        assert result.exit_code == 0, result.output
        updated = cfg_path.read_text(encoding="utf-8")

        assert "# User top comment" in updated
        assert "# loopback only" in updated
        assert 'default = "ollama"' in updated
        assert "port = 8123" in updated
        parsed = tomllib.loads(updated)
        assert parsed["engine"]["default"] == "ollama"
        assert parsed["server"]["host"] == "127.0.0.1"
        assert parsed["server"]["port"] == 8123
        assert parsed["server"]["auth"]["api_key"] == keys[0]

    def test_openjarvis_config_override_target_is_used(
        self,
        tmp_path: Path,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        custom_cfg = tmp_path / "custom" / "my-config.toml"
        custom_cfg.parent.mkdir(parents=True, exist_ok=True)
        custom_cfg.write_text('[engine]\ndefault = "ollama"\n', encoding="utf-8")
        monkeypatch.setenv("OPENJARVIS_CONFIG", str(custom_cfg))
        load_config.cache_clear()

        cfg = _make_serve_config()
        result, keys, _ = _invoke_serve(monkeypatch, cfg=cfg)
        assert result.exit_code == 0, result.output

        assert not (_isolated_home_and_env / "config.toml").exists()
        parsed = tomllib.loads(custom_cfg.read_text(encoding="utf-8"))
        assert parsed["server"]["auth"]["api_key"] == keys[0]
        assert str(custom_cfg) in _unwrap_output(result.output)

    def test_permissions_0600_and_chmod_oserror_tolerance(
        self,
        _isolated_home_and_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cfg_path = _isolated_home_and_env / "config.toml"
        chmod_modes: list[int] = []
        real_chmod = os.chmod

        def _spy_chmod(path, mode, *args, **kwargs):
            if Path(path) == cfg_path:
                chmod_modes.append(mode)
            return real_chmod(path, mode, *args, **kwargs)

        monkeypatch.setattr(os, "chmod", _spy_chmod)
        result, keys, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())
        assert result.exit_code == 0, result.output
        assert 0o600 in chmod_modes
        if sys.platform != "win32":
            assert (cfg_path.stat().st_mode & 0o777) == 0o600

        # Tolerate OSError if os.chmod fails on host filesystem
        cfg_path.unlink()

        def _failing_chmod(path, mode, *args, **kwargs):
            raise OSError("chmod unsupported")

        monkeypatch.setattr(os, "chmod", _failing_chmod)
        result2, keys2, _ = _invoke_serve(monkeypatch, cfg=_make_serve_config())
        assert result2.exit_code == 0, result2.output
        assert (
            tomllib.loads(cfg_path.read_text(encoding="utf-8"))["server"]["auth"][
                "api_key"
            ]
            == keys2[0]
        )

    def test_create_app_itself_stays_side_effect_free(
        self,
        _isolated_home_and_env: Path,
    ) -> None:
        _isolated_home_and_env.mkdir(parents=True, exist_ok=True)
        cfg_path = _isolated_home_and_env / "config.toml"
        cfg = _make_serve_config()
        app = create_app(_make_mock_engine(), "test-model", config=cfg, api_key="")
        assert app.state.api_key == ""
        assert not cfg_path.exists()
