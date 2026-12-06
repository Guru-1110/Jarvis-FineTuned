"""N6 (Local-only data never goes to cloud) adversarial test suite.

Exercises all four runtime paths converging on ``enforce_cloud_egress``:
- ``server.cloud_router.stream_cloud``
- ``engine.cloud.CloudEngine`` (generate, stream, stream_full)
- ``server.routes`` (``/v1/chat/completions`` streaming and non-streaming)
- ``security.guardrails.GuardrailsEngine`` (generate, stream, stream_full)

Verifies fail-closed blocking on unclassified and ``local_only`` data,
F11 Merkle audit logging, allowance of explicitly tagged ``cloud_safe``
payloads, and unrestricted allowance on local models.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from openjarvis.core.config import JarvisConfig, SecurityConfig
from openjarvis.core.events import EventBus
from openjarvis.core.types import Message, Role
from openjarvis.engine.cloud import CloudEngine
from openjarvis.engine.ollama import OllamaEngine
from openjarvis.security import setup_security
from openjarvis.security.audit import AuditLogger
from openjarvis.security.boundary import SecurityBlockError, cloud_audit_scope
from openjarvis.security.guardrails import GuardrailsEngine
from openjarvis.security.types import AuditEventType
from openjarvis.server.app import create_app
from openjarvis.server.cloud_router import stream_cloud


def _local_config(tmp_path: Path, *, security_enabled: bool = True) -> JarvisConfig:
    cfg = JarvisConfig(
        security=SecurityConfig(
            enabled=security_enabled,
            audit_log_path=str(tmp_path / "sec_audit.db"),
        )
    )
    cfg.agent.default_system_prompt = ""
    cfg.agent.context_from_memory = False
    cfg.memory_files.soul_path = str(tmp_path / "NO_SOUL.md")
    cfg.memory_files.memory_path = str(tmp_path / "NO_MEMORY.md")
    cfg.memory_files.user_path = str(tmp_path / "NO_USER.md")
    return cfg


def _cloud_safe_msg(content: str = "public summary") -> Message:
    return Message(
        role=Role.USER,
        content=content,
        metadata={"data_class": "cloud_safe"},
    )


def _local_only_msg(content: str = "private local notes") -> Message:
    return Message(
        role=Role.USER,
        content=content,
        metadata={"data_class": "local_only"},
    )


def _assert_n6_audited(audit: AuditLogger, min_count: int = 1) -> None:
    events = audit.get_audit_events(limit=50)
    matches = [
        ev
        for ev in events
        if ev.event_type == AuditEventType.TOOL_CALL_DENIED
        and ev.error_code == "DataBoundaryViolation"
        and "N6" in ev.reason
    ]
    assert len(matches) >= min_count
    assert audit.verify_chain() == (True, None)


class TestN6CloudRouterChokePoint:
    @pytest.mark.asyncio
    async def test_stream_cloud_blocks_untagged_and_local_only_with_audit(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        try:
            for msg in (
                Message(role=Role.USER, content="unclassified"),
                _local_only_msg(),
                Message(
                    role=Role.USER,
                    content="internal",
                    metadata={"data_class": "internal"},
                ),
            ):
                with pytest.raises(SecurityBlockError, match="N6"):
                    async for _ in stream_cloud(
                        "gpt-4o",
                        [msg],
                        audit_logger=audit,
                    ):
                        pass
            _assert_n6_audited(audit, min_count=3)
        finally:
            audit.close()

    @pytest.mark.asyncio
    async def test_stream_cloud_allows_cloud_safe(self) -> None:
        async def _fake_openai(*args, **kwargs):
            yield "ok"

        with patch("openjarvis.server.cloud_router._stream_openai", _fake_openai):
            tokens = [tok async for tok in stream_cloud("gpt-4o", [_cloud_safe_msg()])]
        assert tokens == ["ok"]


class TestN6CloudEngineChokePoint:
    @pytest.mark.asyncio
    async def test_cloud_engine_blocks_untagged_and_local_only_on_all_methods(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        engine = CloudEngine.__new__(CloudEngine)
        mock_openai = MagicMock()
        engine._openai_client = mock_openai
        engine._anthropic_client = None
        engine._google_client = None
        engine._openrouter_client = None
        engine._atlascloud_client = None
        engine._minimax_client = None
        engine._deepseek_client = None
        engine._codex_client = None
        engine._audit_logger = audit
        engine._bus = None

        try:
            for bad_msg in (
                Message(role=Role.USER, content="untagged"),
                _local_only_msg(),
            ):
                with pytest.raises(SecurityBlockError, match="N6"):
                    engine.generate([bad_msg], model="gpt-4o")
                with pytest.raises(SecurityBlockError, match="N6"):
                    async for _ in engine.stream([bad_msg], model="gpt-4o"):
                        pass
                with pytest.raises(SecurityBlockError, match="N6"):
                    async for _ in engine.stream_full([bad_msg], model="gpt-4o"):
                        pass

            mock_openai.chat.completions.create.assert_not_called()
            _assert_n6_audited(audit, min_count=6)
        finally:
            audit.close()

    def test_cloud_engine_allows_cloud_safe_generate(self, tmp_path: Path) -> None:
        engine = CloudEngine.__new__(CloudEngine)
        fake_msg = SimpleNamespace(content="cloud ok", tool_calls=None)
        fake_resp = SimpleNamespace(
            choices=[SimpleNamespace(message=fake_msg, finish_reason="stop")],
            usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            model="gpt-4o",
        )
        mock_openai = MagicMock()
        mock_openai.chat.completions.create.return_value = fake_resp
        engine._openai_client = mock_openai
        engine._anthropic_client = None
        engine._google_client = None
        engine._openrouter_client = None
        engine._atlascloud_client = None
        engine._minimax_client = None
        engine._deepseek_client = None
        engine._codex_client = None
        engine._audit_logger = None
        engine._bus = None

        res = engine.generate([_cloud_safe_msg()], model="gpt-4o")
        assert res["content"] == "cloud ok"
        mock_openai.chat.completions.create.assert_called_once()


class TestN6RoutesChokePoint:
    def test_routes_block_untagged_and_local_only_to_cloud_even_when_sec_disabled(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        mock_engine = MagicMock()
        mock_engine.engine_id = "cloud"
        mock_engine.is_cloud = True
        mock_engine.health.return_value = True
        mock_engine.list_models.return_value = ["gpt-4o"]

        app = create_app(
            mock_engine,
            "gpt-4o",
            config=_local_config(tmp_path, security_enabled=False),
            audit_logger=audit,
            bus=EventBus(),
        )
        client = TestClient(app)
        try:
            for stream in (False, True):
                for payload_msg in (
                    {"role": "user", "content": "untagged msg"},
                    {
                        "role": "user",
                        "content": "secret",
                        "metadata": {"data_class": "local_only"},
                    },
                ):
                    resp = client.post(
                        "/v1/chat/completions",
                        json={
                            "model": "gpt-4o",
                            "messages": [payload_msg],
                            "stream": stream,
                        },
                    )
                    assert resp.status_code == 403
                    assert "N6" in resp.text

            mock_engine.generate.assert_not_called()
            mock_engine.stream.assert_not_called()
            _assert_n6_audited(audit, min_count=4)
        finally:
            audit.close()

    def test_routes_allow_cloud_safe_and_block_injected_local_memory(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        mock_engine = MagicMock()
        mock_engine.engine_id = "cloud"
        mock_engine.is_cloud = True
        mock_engine.health.return_value = True
        mock_engine.list_models.return_value = ["gpt-4o"]
        mock_engine.generate.return_value = {
            "content": "cloud answer",
            "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
            "model": "gpt-4o",
            "finish_reason": "stop",
        }

        cfg = _local_config(tmp_path)
        app = create_app(
            mock_engine,
            "gpt-4o",
            config=cfg,
            audit_logger=audit,
            bus=EventBus(),
        )
        client = TestClient(app)
        try:
            ok_resp = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": "hello",
                            "metadata": {"data_class": "cloud_safe"},
                        }
                    ],
                },
            )
            assert ok_resp.status_code == 200
            assert ok_resp.json()["choices"][0]["message"]["content"] == "cloud answer"

            # Persona files (e.g. USER.md) contain private local data -> must block!
            Path(cfg.memory_files.user_path).write_text(
                "Name: Secret User\n", encoding="utf-8"
            )
            persona_blocked = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": "hello",
                            "metadata": {"data_class": "cloud_safe"},
                        }
                    ],
                },
            )
            assert persona_blocked.status_code == 403
            assert "N6" in persona_blocked.text
            Path(cfg.memory_files.user_path).unlink()

            # Enable auto memory injection with private fact -> must block!
            class _MemSvc:
                def list_facts(self):
                    return ["User SSN is private"]

            cfg.agent.context_from_memory = True
            app.state.memory_service = _MemSvc()
            app.state.memory_backend = MagicMock()
            with patch(
                "openjarvis.tools.storage.context.inject_context",
                return_value=[
                    Message(role=Role.SYSTEM, content="Memory: private fact"),
                    _cloud_safe_msg("hello"),
                ],
            ):
                blocked_resp = client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "gpt-4o",
                        "messages": [
                            {
                                "role": "user",
                                "content": "hello",
                                "metadata": {"data_class": "cloud_safe"},
                            }
                        ],
                    },
                )
            assert blocked_resp.status_code == 403
            assert "N6" in blocked_resp.text
            _assert_n6_audited(audit, min_count=1)
        finally:
            audit.close()

    def test_routes_allow_local_only_and_untagged_on_local_models(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        local_engine = MagicMock()
        local_engine.engine_id = "ollama"
        local_engine.is_cloud = False
        local_engine.health.return_value = True
        local_engine.list_models.return_value = ["qwen3:8b"]
        local_engine.generate.return_value = {
            "content": "local reply",
            "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
            "model": "qwen3:8b",
            "finish_reason": "stop",
        }
        app = create_app(
            local_engine,
            "qwen3:8b",
            config=_local_config(tmp_path),
            audit_logger=audit,
            bus=EventBus(),
        )
        client = TestClient(app)
        try:
            for msg in (
                {"role": "user", "content": "untagged local"},
                {
                    "role": "user",
                    "content": "local secret",
                    "metadata": {"data_class": "local_only"},
                },
            ):
                resp = client.post(
                    "/v1/chat/completions",
                    json={"model": "qwen3:8b", "messages": [msg]},
                )
                assert resp.status_code == 200
                assert resp.json()["choices"][0]["message"]["content"] == "local reply"
        finally:
            audit.close()


class TestN6GuardrailsEngineChokePoint:
    @pytest.mark.asyncio
    async def test_guardrails_blocks_untagged_and_local_only_to_cloud(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        cloud_mock = MagicMock()
        cloud_mock.engine_id = "cloud"
        cloud_mock.is_cloud = True
        ge = GuardrailsEngine(cloud_mock, audit_logger=audit, bus=EventBus())

        try:
            for msg in (
                Message(role=Role.USER, content="untagged"),
                _local_only_msg(),
            ):
                with pytest.raises(SecurityBlockError, match="N6"):
                    ge.generate([msg], model="gpt-4o")
                with pytest.raises(SecurityBlockError, match="N6"):
                    async for _ in ge.stream([msg], model="gpt-4o"):
                        pass
                with pytest.raises(SecurityBlockError, match="N6"):
                    async for _ in ge.stream_full([msg], model="gpt-4o"):
                        pass

            cloud_mock.generate.assert_not_called()
            _assert_n6_audited(audit, min_count=6)
        finally:
            audit.close()

    def test_guardrails_allows_local_engine_with_all_classifications(
        self, tmp_path: Path
    ) -> None:
        cfg = _local_config(tmp_path)
        local_mock = MagicMock(spec=OllamaEngine)
        local_mock.engine_id = "ollama"
        local_mock.is_cloud = False
        local_mock.generate.return_value = {
            "content": "local ok",
            "usage": {},
            "model": "deepseek-r1:7b",
            "finish_reason": "stop",
        }
        sec = setup_security(cfg, local_mock, EventBus())
        try:
            with cloud_audit_scope(sec.audit_logger):
                res1 = sec.engine.generate(
                    [Message(role=Role.USER, content="untagged")],
                    model="deepseek-r1:7b",
                )
                res2 = sec.engine.generate(
                    [_local_only_msg()],
                    model="deepseek-r1:7b",
                )
            assert res1["content"] == "local ok"
            assert res2["content"] == "local ok"
        finally:
            if sec.audit_logger is not None:
                sec.audit_logger.close()
