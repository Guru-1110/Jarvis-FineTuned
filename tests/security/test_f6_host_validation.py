"""Security tests for F6: Host-header validation and deployment safety."""

from __future__ import annotations

import importlib
import logging
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from starlette.testclient import WebSocketDenialResponse  # noqa: E402

from openjarvis.server.app import create_app  # noqa: E402


@pytest.fixture(autouse=True)
def _clear_test_allowed_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear the test-only conftest allowlist so F6 tests exercise production."""
    monkeypatch.delenv("OPENJARVIS_ALLOWED_HOSTS", raising=False)


def _make_engine() -> MagicMock:
    engine = MagicMock()
    engine.engine_id = "mock"
    engine.health.return_value = True
    engine.list_models.return_value = ["test-model"]
    engine.generate.return_value = {
        "content": "Hello!",
        "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
        "model": "test-model",
        "finish_reason": "stop",
    }

    async def mock_stream(messages, *, model, temperature=0.7, max_tokens=1024, **kw):
        yield "Hello"

    engine.stream = mock_stream
    return engine


def _test_config(host: str = "127.0.0.1"):
    from openjarvis.core.config import JarvisConfig

    cfg = JarvisConfig()
    cfg.server.host = host
    cfg.analytics.enabled = False
    cfg.traces.enabled = False
    cfg.security.enabled = False
    return cfg


def _make_app(
    *,
    host: str = "127.0.0.1",
    api_key: str = "",
    allowed_hosts: list[str] | None = None,
    bind_host: str = "",
    use_default_config: bool = False,
):
    cfg = None if use_default_config else _test_config(host=host)
    return create_app(
        _make_engine(),
        "test-model",
        config=cfg,
        api_key=api_key,
        allowed_hosts=allowed_hosts,
        bind_host=bind_host,
    )


async def _call_raw_http_scope(
    app, headers: list[tuple[bytes, bytes]]
) -> tuple[int, str]:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/health",
        "raw_path": b"/health",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    status_code = 0
    body = bytearray()

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, body.decode("utf-8", errors="replace")


class TestHostValidationRejections:
    """Reject forged, unbracketed IPv6, missing, duplicate, and malformed Hosts."""

    def test_default_testclient_host_is_rejected(self) -> None:
        app = _make_app()
        client = TestClient(app)
        resp = client.get("/health")
        assert resp.status_code == 400
        assert "Invalid host header" in resp.text

    @pytest.mark.parametrize(
        "bad_host",
        [
            "evil.com",
            "evil.com:8000",
            "localhost.evil.com",
            "::1",
            "[::1",
            "[::1]:abc",
            "[::1]:0",
            "[::1]:70000",
            "[127.0.0.1]",
            "localhost:",
            "localhost:0",
            "localhost:70000",
            "localhost@evil.com",
            "localhost/path",
            "",
        ],
    )
    def test_bad_and_malformed_hosts_rejected_with_400(self, bad_host: str) -> None:
        app = _make_app()
        client = TestClient(app, base_url="http://localhost")
        resp = client.get("/health", headers={"Host": bad_host})
        assert resp.status_code == 400
        assert "Invalid host header" in resp.text

    @pytest.mark.asyncio
    async def test_missing_host_header_rejected(self) -> None:
        app = _make_app()
        status, text = await _call_raw_http_scope(app, headers=[])
        assert status == 400
        assert "Invalid host header" in text

    @pytest.mark.asyncio
    async def test_duplicate_host_headers_rejected(self) -> None:
        app = _make_app()
        status, text = await _call_raw_http_scope(
            app,
            headers=[(b"host", b"localhost"), (b"host", b"evil.com")],
        )
        assert status == 400
        assert "Invalid host header" in text


class TestDefaultAllowedHosts:
    """Default allowlist accepts localhost, 127.0.0.1, [::1], and tauri.localhost."""

    @pytest.mark.parametrize(
        "allowed_host",
        [
            "localhost",
            "localhost:8000",
            "LOCALHOST:8000",
            "127.0.0.1",
            "127.0.0.1:8000",
            "tauri.localhost",
            "tauri.localhost:1420",
            "[::1]",
            "[::1]:8000",
            "[0:0:0:0:0:0:0:1]:8000",
        ],
    )
    def test_each_default_host_accepted(self, allowed_host: str) -> None:
        app = _make_app()
        client = TestClient(app, base_url="http://localhost")
        resp = client.get("/health", headers={"Host": allowed_host})
        assert resp.status_code == 200


class TestApiAndWebSocketCoverage:
    """Host check wraps API routes, CORS preflight, AuthMiddleware, and WebSocket."""

    def test_api_routes_reject_bad_host_and_accept_allowed_host(self) -> None:
        app = _make_app()
        client = TestClient(app, base_url="http://localhost")

        bad_models = client.get("/v1/models", headers={"Host": "evil.com"})
        assert bad_models.status_code == 400

        ok_models = client.get("/v1/models", headers={"Host": "127.0.0.1:8000"})
        assert ok_models.status_code == 200

        payload = {
            "model": "test-model",
            "messages": [{"role": "user", "content": "Hello"}],
        }
        bad_chat = client.post(
            "/v1/chat/completions", json=payload, headers={"Host": "evil.com"}
        )
        assert bad_chat.status_code == 400

        ok_chat = client.post(
            "/v1/chat/completions", json=payload, headers={"Host": "[::1]:8000"}
        )
        assert ok_chat.status_code == 200

        bad_metrics = client.get("/metrics", headers={"Host": "evil.com"})
        assert bad_metrics.status_code == 400
        ok_metrics = client.get("/metrics", headers={"Host": "localhost:8000"})
        assert ok_metrics.status_code == 200

    def test_bad_host_rejected_before_cors_preflight(self) -> None:
        app = _make_app()
        client = TestClient(app, base_url="http://localhost")
        resp = client.options(
            "/v1/models",
            headers={
                "Host": "evil.com",
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert resp.status_code == 400
        assert "access-control-allow-origin" not in resp.headers

    def test_bad_host_rejected_before_auth_middleware(self) -> None:
        app = _make_app(api_key="oj_sk_f6_secret_key")
        client = TestClient(app, base_url="http://localhost")
        resp = client.get("/v1/models", headers={"Host": "evil.com"})
        assert resp.status_code == 400

    def test_websocket_rejects_bad_host_and_accepts_allowed_hosts(self) -> None:
        app = _make_app()
        client = TestClient(app, base_url="http://localhost")

        with pytest.raises(WebSocketDenialResponse) as exc_info:
            with client.websocket_connect(
                "/v1/chat/stream", headers={"Host": "evil.com"}
            ):
                pass
        assert exc_info.value.status_code == 400

        with pytest.raises(WebSocketDenialResponse) as exc_raw_v6:
            with client.websocket_connect(
                "/v1/chat/stream", headers={"Host": "::1"}
            ):
                pass
        assert exc_raw_v6.value.status_code == 400

        with client.websocket_connect(
            "/v1/chat/stream", headers={"Host": "[::1]:8000"}
        ):
            pass


class TestDeploymentSafety:
    """Loopback enforces defaults; non-loopback skips unless hosts configured."""

    @pytest.mark.parametrize("loop_host", ["127.0.0.1", "localhost", "::1"])
    def test_loopback_binds_enforce_defaults_and_ignore_wildcard(
        self, monkeypatch: pytest.MonkeyPatch, loop_host: str
    ) -> None:
        monkeypatch.setenv("OPENJARVIS_ALLOWED_HOSTS", "*")
        app = _make_app(host=loop_host, allowed_hosts=["*"])
        client = TestClient(app, base_url="http://localhost")
        assert client.get("/health", headers={"Host": "evil.com"}).status_code == 400
        assert client.get("/health", headers={"Host": "[::1]:8000"}).status_code == 200

    def test_config_host_0000_without_bind_host_skips_host_validation(self) -> None:
        """create_app(..., config with host 0.0.0.0, no bind_host) skips Host check."""
        app = _make_app(host="0.0.0.0", api_key="oj_sk_f6_deploy_key")
        client = TestClient(app, base_url="http://localhost")

        unauth = client.get(
            "/v1/models", headers={"Host": "my-app.onrender.com"}
        )
        assert unauth.status_code == 401

        authed = client.get(
            "/v1/models",
            headers={
                "Host": "my-app.onrender.com",
                "Authorization": "Bearer oj_sk_f6_deploy_key",
            },
        )
        assert authed.status_code == 200

    @pytest.mark.parametrize(
        ("cfg_host", "bind_host"),
        [
            ("192.168.1.50", ""),
            ("::", ""),
            ("127.0.0.1", "0.0.0.0"),
        ],
    )
    def test_non_loopback_and_wildcard_skip_without_allowlist(
        self, cfg_host: str, bind_host: str
    ) -> None:
        app = _make_app(
            host=cfg_host,
            bind_host=bind_host,
            api_key="oj_sk_f6_deploy_key",
        )
        client = TestClient(app, base_url="http://localhost")

        unauth = client.get("/v1/models", headers={"Host": "jarvis.internal:8000"})
        assert unauth.status_code == 401

        authed = client.get(
            "/v1/models",
            headers={
                "Host": "jarvis.internal:8000",
                "Authorization": "Bearer oj_sk_f6_deploy_key",
            },
        )
        assert authed.status_code == 200

    def test_non_loopback_enforces_host_when_env_allowlist_set(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENJARVIS_ALLOWED_HOSTS", "api.example.com")
        app = _make_app(host="0.0.0.0", api_key="oj_sk_f6_deploy_key")
        client = TestClient(app, base_url="http://localhost")

        assert (
            client.get("/v1/models", headers={"Host": "evil.com"}).status_code == 400
        )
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
                "Authorization": "Bearer oj_sk_f6_deploy_key",
            },
        )
        assert ok.status_code == 200

    def test_non_loopback_enforces_host_when_allowed_hosts_arg_set(self) -> None:
        app = _make_app(
            host="127.0.0.1",
            bind_host="0.0.0.0",
            api_key="oj_sk_f6_deploy_key",
            allowed_hosts=["jarvis.lan"],
        )
        client = TestClient(app, base_url="http://localhost")

        assert client.get("/health", headers={"Host": "evil.com"}).status_code == 400
        assert client.get("/health", headers={"Host": "jarvis.lan"}).status_code == 200

    def test_non_loopback_wildcard_only_allowlist_skips_validation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENJARVIS_ALLOWED_HOSTS", "*")
        app = _make_app(host="0.0.0.0", api_key="oj_sk_f6_deploy_key")
        client = TestClient(app, base_url="http://localhost")

        resp = client.get("/health", headers={"Host": "any.example.com"})
        assert resp.status_code == 200

    def test_load_config_failure_logs_warning_and_defaults_to_loopback(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import openjarvis.core.config as config_mod

        def _broken_load_config(*args, **kwargs):
            raise RuntimeError("sensitive_config_value_should_not_log")

        monkeypatch.setattr(config_mod, "load_config", _broken_load_config)
        with caplog.at_level(logging.WARNING, logger="openjarvis.server.app"):
            app = _make_app(use_default_config=True)

        client = TestClient(app, base_url="http://localhost")
        assert client.get("/health", headers={"Host": "evil.com"}).status_code == 400
        assert client.get("/health", headers={"Host": "localhost"}).status_code == 200
        assert "RuntimeError" in caplog.text
        assert "sensitive_config_value_should_not_log" not in caplog.text

    def test_serve_cli_forwards_bind_host_to_create_app(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        from openjarvis.cli import cli
        from openjarvis.core.config import JarvisConfig

        serve_mod = importlib.import_module("openjarvis.cli.serve")
        cfg = JarvisConfig()
        cfg.agent_manager.enabled = False
        cfg.telemetry.enabled = False
        cfg.traces.enabled = False
        cfg.channel.enabled = False
        cfg.skills.enabled = False
        cfg.server.host = "127.0.0.1"
        cfg.server.agent = ""
        cfg.intelligence.default_model = "test-model"

        engine = _make_engine()
        sec = MagicMock(
            engine=engine, capability_policy=None, rate_limiter=None, audit_logger=None
        )
        create_app_spy = MagicMock(return_value=MagicMock())

        monkeypatch.setenv("OPENJARVIS_API_KEY", "oj_sk_f6_cli_key")
        monkeypatch.setattr(serve_mod, "load_config", lambda *a, **k: cfg)
        monkeypatch.setattr(serve_mod, "get_engine", lambda *a, **k: ("mock", engine))
        monkeypatch.setattr(serve_mod, "discover_engines", lambda *a, **k: [])
        monkeypatch.setattr(serve_mod, "discover_models", lambda *a, **k: {})
        monkeypatch.setattr("openjarvis.security.setup_security", lambda *a, **k: sec)

        with (
            patch("openjarvis.server.app.create_app", create_app_spy),
            patch("openjarvis.server.daemon.run_server", lambda *a, **k: None),
        ):
            result = CliRunner().invoke(
                cli, ["serve", "--host", "0.0.0.0"], catch_exceptions=False
            )

        assert result.exit_code == 0, result.output
        assert create_app_spy.call_args.kwargs["bind_host"] == "0.0.0.0"


class TestF6NoSideEffects:
    """Confirm no API key generation, no ~/.openjarvis writes, and no leaked keys."""

    def test_no_auto_generated_api_key_on_loopback(self) -> None:
        app = _make_app(api_key="")
        assert app.state.api_key == ""

    def test_no_files_created_in_isolated_openjarvis_home(self) -> None:
        isolated_home = Path(os.environ["OPENJARVIS_HOME"]).resolve()
        real_home_dir = (Path.home() / ".openjarvis").resolve()
        assert isolated_home != real_home_dir

        def _non_digest_files(root: Path) -> set[Path]:
            return {
                p
                for p in root.rglob("*")
                if not p.name.startswith("digest.db")
            }

        before = _non_digest_files(isolated_home)

        app = _make_app(api_key="")
        client = TestClient(app, base_url="http://localhost")
        assert client.get("/health", headers={"Host": "localhost"}).status_code == 200
        assert client.get("/health", headers={"Host": "evil.com"}).status_code == 400

        after = _non_digest_files(isolated_home)
        assert after == before
        for fname in ("config.toml", ".vault_key", "credentials.toml"):
            assert not (isolated_home / fname).exists()

    def test_no_api_key_in_logs(self, caplog: pytest.LogCaptureFixture) -> None:
        secret = "oj_sk_f6_never_log_this_secret"
        with caplog.at_level(logging.DEBUG):
            app = _make_app(api_key=secret)
            client = TestClient(app, base_url="http://localhost")
            bad_resp = client.get("/v1/models", headers={"Host": "evil.com"})
            assert bad_resp.status_code == 400
            unauth_resp = client.get("/v1/models", headers={"Host": "localhost"})
            assert unauth_resp.status_code == 401
            ok_resp = client.get(
                "/v1/models",
                headers={
                    "Host": "localhost",
                    "Authorization": f"Bearer {secret}",
                },
            )
            assert ok_resp.status_code == 200
        assert secret not in caplog.text
