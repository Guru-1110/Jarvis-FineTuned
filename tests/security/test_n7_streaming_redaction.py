"""N7 streaming pre-yield redaction tests.

Verifies that secrets inside single chunks, split across 2 or 3 chunks,
or appearing at stream end are never yielded unredacted in:
- ``GuardrailsEngine.stream``
- ``GuardrailsEngine.stream_full``
- ``server.cloud_router.stream_cloud``
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from openjarvis.core.events import EventBus
from openjarvis.core.types import Message, Role
from openjarvis.engine._stubs import StreamChunk
from openjarvis.security.audit import AuditLogger
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.guardrails import GuardrailsEngine
from openjarvis.security.types import RedactionMode
from openjarvis.server.cloud_router import stream_cloud


def _fake_secret(prefix: str, body: str) -> str:
    return "".join((prefix, body))


async def _aiter(items: list[Any]) -> AsyncIterator[Any]:
    for item in items:
        yield item


def _split_chunks(secret: str) -> dict[str, list[str]]:
    preamble = "Safe preamble sentence. " * 8  # > 150 chars so window slides
    third = len(secret) // 3
    half = len(secret) // 2
    return {
        "single_chunk": [f"{preamble}key={secret} done."],
        "two_chunks": [f"{preamble}key=", secret[:half], f"{secret[half:]} done."],
        "three_chunks": [
            f"{preamble}key=",
            secret[:third],
            secret[third : third * 2],
            f"{secret[third * 2 :]} tail words.",
        ],
        "stream_end": [preamble, "key=", secret[:half], secret[half:]],
    }


def _mock_local_engine() -> MagicMock:
    eng = MagicMock()
    eng.engine_id = "ollama"
    eng.is_cloud = False
    return eng


class TestN7StreamingPreYieldRedaction:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scenario", ["single_chunk", "two_chunks", "three_chunks", "stream_end"]
    )
    @pytest.mark.parametrize("mode", [RedactionMode.WARN, RedactionMode.REDACT])
    async def test_guardrails_stream_never_yields_secret(
        self, tmp_path: Path, scenario: str, mode: RedactionMode
    ) -> None:
        secret = _fake_secret("sk_live_", "9876543210abcdefghij123456")
        chunks = _split_chunks(secret)[scenario]
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        mock = _mock_local_engine()
        mock.stream = lambda *_a, **_kw: _aiter(chunks)
        ge = GuardrailsEngine(mock, mode=mode, audit_logger=audit, bus=EventBus())

        try:
            yielded = [
                tok
                async for tok in ge.stream(
                    [Message(role=Role.USER, content="hi")],
                    model="llama3:8b",
                )
            ]
            combined = "".join(yielded)
            assert secret not in combined
            assert secret[:12] not in combined
            assert "[REDACTED:" in combined
            assert "Safe preamble" in combined
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    @pytest.mark.asyncio
    async def test_guardrails_stream_block_raises_without_leaking(
        self, tmp_path: Path
    ) -> None:
        secret = _fake_secret("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
        chunks = _split_chunks(secret)["three_chunks"]
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        mock = _mock_local_engine()
        mock.stream = lambda *_a, **_kw: _aiter(chunks)
        ge = GuardrailsEngine(
            mock, mode=RedactionMode.BLOCK, audit_logger=audit, bus=EventBus()
        )
        yielded: list[str] = []
        try:
            with pytest.raises(SecurityBlockError):
                async for tok in ge.stream(
                    [Message(role=Role.USER, content="hi")],
                    model="llama3:8b",
                ):
                    yielded.append(tok)
            combined = "".join(yielded)
            assert secret not in combined
            assert "ghp_" not in combined
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scenario", ["single_chunk", "two_chunks", "three_chunks", "stream_end"]
    )
    async def test_guardrails_stream_full_never_yields_secret(
        self, tmp_path: Path, scenario: str
    ) -> None:
        secret = _fake_secret("AKIA", "IOSFODNN7EXAMPLE9999")
        text_parts = _split_chunks(secret)[scenario]
        chunks = [StreamChunk(content=p) for p in text_parts] + [
            StreamChunk(
                tool_calls=[
                    {
                        "id": "call_1",
                        "function": {"name": "noop", "arguments": secret},
                    }
                ],
                finish_reason="stop",
            )
        ]
        audit = AuditLogger(db_path=tmp_path / "audit.db")
        mock = _mock_local_engine()
        mock.stream_full = lambda *_a, **_kw: _aiter(chunks)
        ge = GuardrailsEngine(
            mock, mode=RedactionMode.REDACT, audit_logger=audit, bus=EventBus()
        )
        try:
            out = [
                sc
                async for sc in ge.stream_full(
                    [Message(role=Role.USER, content="hi")],
                    model="llama3:8b",
                )
            ]
            combined = "".join(sc.content for sc in out if sc.content)
            assert secret not in combined
            assert "[REDACTED:" in combined
            tc_chunks = [sc for sc in out if sc.tool_calls]
            assert len(tc_chunks) == 1
            assert secret not in str(tc_chunks[0].tool_calls)
            assert any(sc.finish_reason == "stop" for sc in out)
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scenario", ["single_chunk", "two_chunks", "three_chunks", "stream_end"]
    )
    async def test_stream_cloud_never_yields_secret(
        self, tmp_path: Path, scenario: str
    ) -> None:
        secret = _fake_secret("sk_live_", "abcde12345fghij67890klmno")
        raw_parts = _split_chunks(secret)[scenario]
        audit = AuditLogger(db_path=tmp_path / "audit.db")

        async def _fake_openai(*_a, **_kw):
            for p in raw_parts:
                yield p

        msg = Message(
            role=Role.USER,
            content="hi",
            metadata={"data_class": "cloud_safe"},
        )
        try:
            with patch("openjarvis.server.cloud_router._stream_openai", _fake_openai):
                out = [
                    tok
                    async for tok in stream_cloud("gpt-4o", [msg], audit_logger=audit)
                ]
            combined = "".join(out)
            assert secret not in combined
            assert "sk_live_" not in combined
            assert "[REDACTED:" in combined
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    @pytest.mark.asyncio
    async def test_streaming_buffer_is_bounded_and_releases_prefix_early(self) -> None:
        """Large clean streams release prefixes while the generator is still running."""
        gen_finished = False
        received_before_eof = 0

        async def _gen(*_a, **_kw):
            nonlocal gen_finished
            for i in range(40):
                yield f"word_{i:02d} "
            gen_finished = True

        mock = _mock_local_engine()
        mock.stream = _gen
        ge = GuardrailsEngine(mock, mode=RedactionMode.REDACT)

        tokens: list[str] = []
        async for tok in ge.stream(
            [Message(role=Role.USER, content="hi")],
            model="llama3:8b",
        ):
            tokens.append(tok)
            if not gen_finished:
                received_before_eof += 1
        assert received_before_eof > 5
        assert len(tokens) > 10
