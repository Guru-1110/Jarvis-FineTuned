"""Tests for F2 fix — server-managed agents must not auto-approve tools."""

from __future__ import annotations

import logging
from pathlib import Path

from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.server.agent_manager_routes import _server_deny_confirm
from openjarvis.tools._stubs import BaseTool, ToolExecutor, ToolSpec


class _GatedTool(BaseTool):
    tool_id = "gated_tool"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="gated_tool",
            description="Tool requiring confirmation",
            requires_confirmation=True,
        )

    def execute(self, **params) -> ToolResult:
        return ToolResult(tool_name="gated_tool", content="ok", success=True)


class TestServerConfirmDenial:
    """Verify server confirm callback denies tools safely."""

    def test_callback_returns_false(self):
        assert _server_deny_confirm("Allow execution?") is False

    def test_callback_logs_expected_message(self, caplog):
        with caplog.at_level(logging.WARNING):
            result = _server_deny_confirm("Allow execution with SECRET123?")
        assert result is False
        expected = "tool confirmation required - not available in server mode"
        assert any(expected in record.message for record in caplog.records)
        assert not any("SECRET123" in record.message for record in caplog.records)

    def test_no_auto_approve_lambda_in_source(self):
        source = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "openjarvis"
            / "server"
            / "agent_manager_routes.py"
        ).read_text(encoding="utf-8")
        assert "lambda _prompt: True" not in source
        assert "lambda prompt: True" not in source

    def test_tool_executor_denies_confirmation_gated_tool(self):
        tool = _GatedTool()
        executor = ToolExecutor(
            tools=[tool],
            interactive=True,
            confirm_callback=_server_deny_confirm,
        )
        result = executor.execute(
            ToolCall(id="c1", name="gated_tool", arguments="{}")
        )
        assert result.success is False
        assert "execution denied by user" in result.content.lower()
