"""A1 (N1) tests — real registered tools require F10 hash-bound approval."""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
import respx

import openjarvis.tools  # noqa: F401 — ensure @ToolRegistry.register runs
import openjarvis.tools.docker_shell_exec as docker_shell_mod
from openjarvis.channels._stubs import BaseChannel, ChannelHandler, ChannelStatus
from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolCall
from openjarvis.security.audit import AuditLogger
from openjarvis.security.types import AuditEventType
from openjarvis.tools._stubs import ToolExecutor
from openjarvis.tools.approval_store import ApprovalStore


@pytest.fixture(autouse=True)
def _ensure_real_tool_registry() -> None:
    """Re-populate ToolRegistry with real built-in classes after conftest clears it."""
    for mod_name in (
        "openjarvis.tools.channel_tools",
        "openjarvis.tools.docker_shell_exec",
        "openjarvis.tools.http_request",
        "openjarvis.tools.skill_manage",
    ):
        mod = sys.modules.get(mod_name)
        if mod is None:
            importlib.import_module(mod_name)
        else:
            importlib.reload(mod)


class _RecordingChannel(BaseChannel):
    """Minimal BaseChannel backend to observe real ChannelSendTool dispatch."""

    channel_id = "recording"

    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []
        self._handlers: list[ChannelHandler] = []

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def send(
        self,
        channel: str,
        content: str,
        *,
        conversation_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        self.sent.append(
            {
                "channel": channel,
                "content": content,
                "conversation_id": conversation_id,
            }
        )
        return True

    def status(self) -> ChannelStatus:
        return ChannelStatus.CONNECTED

    def list_channels(self) -> list[str]:
        return ["general"]

    def on_message(self, handler: ChannelHandler) -> None:
        self._handlers.append(handler)


def _setup_exec(
    tmp_path: Path, tools: list[Any]
) -> tuple[ToolExecutor, ApprovalStore, AuditLogger]:
    audit = AuditLogger(db_path=tmp_path / "audit.db")
    store = ApprovalStore(db_path=tmp_path / "approvals.db", audit_logger=audit)
    executor = ToolExecutor(
        tools,
        approval_store=store,
        audit_logger=audit,
        source_run="run-n1-test",
    )
    return executor, store, audit


def _event_types(audit: AuditLogger) -> list[str]:
    return [
        ev.event_type.value if hasattr(ev.event_type, "value") else str(ev.event_type)
        for ev in audit.get_audit_events(limit=200)
    ]


def _queue_and_approve(
    store: ApprovalStore,
    executor: ToolExecutor,
    tool_name: str,
    params: dict[str, Any],
) -> str:
    req = executor.build_approval_request(
        tool_name,
        params,
        tool=executor._tools[tool_name],
    )
    queued = store.queue_action(
        action_type=req.action_type,
        description=f"Approve {tool_name}",
        payload=req.parameters,
        permission_key=f"{tool_name}:{req.target or 'default'}",
        tier=req.risk_tier,
        target=req.target,
        source_run=req.source_run,
    )
    store.approve_action(
        queued.id,
        expected_hash=queued.action_hash,
        actor="reviewer",
    )
    return queued.id


class TestN1RealRegistryBoundApprovals:
    def test_channel_send_requires_bound_approval_and_blocks_replay_or_tamper(
        self, tmp_path: Path
    ) -> None:
        channel = _RecordingChannel()
        tool = ToolRegistry.create("channel_send", channel=channel)
        assert tool.spec.requires_confirmation is True

        executor, store, audit = _setup_exec(tmp_path, [tool])
        try:
            args = {"channel": "general", "content": "Approved announcement"}

            denied = executor.execute(
                ToolCall(id="c1", name="channel_send", arguments=json.dumps(args))
            )
            assert denied.success is False
            assert "requires confirmation" in denied.content.lower()
            assert channel.sent == []
            assert AuditEventType.TOOL_CALL_DENIED.value in _event_types(audit)

            approval_id = _queue_and_approve(store, executor, "channel_send", args)

            # Tampered arguments against the bound token must be rejected
            tampered_args = {
                "channel": "general",
                "content": "Exfiltrate",
                "_approval_id": approval_id,
            }
            tampered = executor.execute(
                ToolCall(
                    id="c2",
                    name="channel_send",
                    arguments=json.dumps(tampered_args),
                )
            )
            assert tampered.success is False
            assert channel.sent == []
            events = _event_types(audit)
            assert AuditEventType.APPROVAL_HASH_MISMATCH.value in events

            # Matching arguments succeed once
            ok_call = dict(args, _approval_id=approval_id)
            ok = executor.execute(
                ToolCall(
                    id="c3",
                    name="channel_send",
                    arguments=json.dumps(ok_call),
                )
            )
            assert ok.success is True
            assert len(channel.sent) == 1
            assert channel.sent[0]["content"] == "Approved announcement"

            # Replaying the single-use approval token from a fresh untainted run
            # must be rejected at F10 replay check (not shadowed by F13 taint).
            replay_exec = ToolExecutor(
                [tool],
                approval_store=store,
                audit_logger=audit,
                source_run="run-n1-replay",
            )
            replay = replay_exec.execute(
                ToolCall(
                    id="c4",
                    name="channel_send",
                    arguments=json.dumps(ok_call),
                )
            )
            assert replay.success is False
            assert len(channel.sent) == 1
            events = _event_types(audit)
            assert AuditEventType.APPROVAL_REPLAY_REJECTED.value in events
            assert audit.verify_chain()[0] is True
        finally:
            audit.close()
            store.close()

    def test_docker_shell_exec_requires_bound_approval(self, tmp_path: Path) -> None:
        tool = ToolRegistry.create("docker_shell_exec")
        assert tool.spec.requires_confirmation is True

        executor, store, audit = _setup_exec(tmp_path, [tool])
        fake_proc = subprocess.CompletedProcess(
            args=["docker", "exec"],
            returncode=0,
            stdout="ok\n",
            stderr="",
        )
        docker_shell_mod.set_active_container("n1-test-container")
        try:
            with patch(
                "openjarvis.tools.docker_shell_exec.subprocess.run",
                return_value=fake_proc,
            ) as run_mock:
                args = {"command": "echo safe"}
                denied = executor.execute(
                    ToolCall(
                        id="d1",
                        name="docker_shell_exec",
                        arguments=json.dumps(args),
                    )
                )
                assert denied.success is False
                assert "requires confirmation" in denied.content.lower()
                run_mock.assert_not_called()

                approval_id = _queue_and_approve(
                    store, executor, "docker_shell_exec", args
                )
                tampered = executor.execute(
                    ToolCall(
                        id="d2",
                        name="docker_shell_exec",
                        arguments=json.dumps(
                            {"command": "rm -rf /", "_approval_id": approval_id}
                        ),
                    )
                )
                assert tampered.success is False
                run_mock.assert_not_called()

                ok = executor.execute(
                    ToolCall(
                        id="d3",
                        name="docker_shell_exec",
                        arguments=json.dumps(dict(args, _approval_id=approval_id)),
                    )
                )
                assert ok.success is True
                assert run_mock.call_count == 1

                replay = executor.execute(
                    ToolCall(
                        id="d4",
                        name="docker_shell_exec",
                        arguments=json.dumps(dict(args, _approval_id=approval_id)),
                    )
                )
                assert replay.success is False
                assert run_mock.call_count == 1
                assert audit.verify_chain()[0] is True
        finally:
            docker_shell_mod.set_active_container(None)
            audit.close()
            store.close()

    @pytest.mark.parametrize(
        "params",
        [
            {"url": "https://api.example.com/submit", "method": "POST", "body": "{}"},
            {"url": "https://api.example.com/submit", "method": "post", "body": "{}"},
            {"url": "https://api.example.com/item/1", "method": "PUT", "body": "{}"},
            {"url": "https://api.example.com/item/1", "method": "PATCH", "body": "{}"},
            {"url": "https://api.example.com/item/1", "method": "DELETE"},
            {"url": "https://api.example.com/item/1", "method": "HEAD"},
            {"url": "https://api.example.com/item/1", "method": "UNKNOWN"},
            {"url": "https://api.example.com/item/1"},
            {"url": "https://api.example.com/item/1", "method": ""},
        ],
    )
    def test_http_request_blocks_unapproved_non_get_or_ambiguous_methods(
        self, tmp_path: Path, params: dict[str, Any]
    ) -> None:
        tool = ToolRegistry.create("http_request")
        executor, store, audit = _setup_exec(tmp_path, [tool])
        try:
            with (
                patch("openjarvis.tools.http_request.check_ssrf", return_value=None),
                patch("openjarvis.tools.http_request.httpx.request") as req_mock,
            ):
                result = executor.execute(
                    ToolCall(
                        id="h-deny",
                        name="http_request",
                        arguments=json.dumps(params),
                    )
                )
            assert result.success is False
            assert "requires confirmation" in result.content.lower()
            req_mock.assert_not_called()
            assert AuditEventType.TOOL_CALL_DENIED.value in _event_types(audit)
        finally:
            audit.close()
            store.close()

    @pytest.mark.parametrize("method", ["GET", "get", " GeT "])
    @respx.mock
    def test_http_request_allows_explicit_get_without_approval(
        self, tmp_path: Path, method: str
    ) -> None:
        respx.get("https://api.example.com/items").mock(
            return_value=httpx.Response(200, text="ok")
        )
        mock_rust = MagicMock()
        mock_rust.HttpRequestTool.return_value.execute.side_effect = RuntimeError(
            "use httpx under respx"
        )
        tool = ToolRegistry.create("http_request")
        executor, store, audit = _setup_exec(tmp_path, [tool])
        try:
            with (
                patch(
                    "openjarvis._rust_bridge.get_rust_module", return_value=mock_rust
                ),
                patch("openjarvis.tools.http_request.check_ssrf", return_value=None),
            ):
                result = executor.execute(
                    ToolCall(
                        id="h-get",
                        name="http_request",
                        arguments=json.dumps(
                            {"url": "https://api.example.com/items", "method": method}
                        ),
                    )
                )
            assert result.success is True
            assert result.content == "ok"
        finally:
            audit.close()
            store.close()

    @respx.mock
    def test_http_request_non_get_bound_approval_and_replay_protection(
        self, tmp_path: Path
    ) -> None:
        route = respx.post("https://api.example.com/submit").mock(
            return_value=httpx.Response(201, text='{"ok":true}')
        )
        mock_rust = MagicMock()
        mock_rust.HttpRequestTool.return_value.execute.side_effect = RuntimeError(
            "use httpx under respx"
        )
        tool = ToolRegistry.create("http_request")
        executor, store, audit = _setup_exec(tmp_path, [tool])
        try:
            args = {
                "url": "https://api.example.com/submit",
                "method": "post",
                "body": '{"item":"a"}',
            }
            approval_id = _queue_and_approve(store, executor, "http_request", args)

            with (
                patch(
                    "openjarvis._rust_bridge.get_rust_module", return_value=mock_rust
                ),
                patch("openjarvis.tools.http_request.check_ssrf", return_value=None),
            ):
                tampered = executor.execute(
                    ToolCall(
                        id="h-tamper",
                        name="http_request",
                        arguments=json.dumps(
                            {
                                "url": "https://api.example.com/submit",
                                "method": "post",
                                "body": '{"item":"evil"}',
                                "_approval_id": approval_id,
                            }
                        ),
                    )
                )
                assert tampered.success is False
                assert route.call_count == 0

                approved = executor.execute(
                    ToolCall(
                        id="h-ok",
                        name="http_request",
                        arguments=json.dumps(dict(args, _approval_id=approval_id)),
                    )
                )
                assert approved.success is True
                assert route.call_count == 1

                replay_exec = ToolExecutor(
                    [tool],
                    approval_store=store,
                    audit_logger=audit,
                    source_run="run-n1-http-replay",
                )
                replay = replay_exec.execute(
                    ToolCall(
                        id="h-replay",
                        name="http_request",
                        arguments=json.dumps(dict(args, _approval_id=approval_id)),
                    )
                )
                assert replay.success is False
                assert route.call_count == 1
                assert AuditEventType.APPROVAL_REPLAY_REJECTED.value in _event_types(
                    audit
                )
                assert audit.verify_chain()[0] is True
        finally:
            audit.close()
            store.close()

    def test_skill_manage_delete_requires_bound_approval_and_blocks_replay(
        self, tmp_path: Path
    ) -> None:
        skills_dir = tmp_path / "skills"
        tool = ToolRegistry.create("skill_manage", skills_dir=skills_dir)
        executor, store, audit = _setup_exec(tmp_path, [tool])
        try:
            create_res = executor.execute(
                ToolCall(
                    id="s-create",
                    name="skill_manage",
                    arguments=json.dumps(
                        {
                            "action": "create",
                            "name": "alpha",
                            "description": "Alpha skill",
                            "steps": [{"tool_name": "calculator"}],
                        }
                    ),
                )
            )
            assert create_res.success is True
            assert (skills_dir / "alpha.toml").exists()

            # Unapproved delete (and uppercase/unknown actions) are blocked
            for bad_action in ("delete", "DELETE", "nuke", ""):
                denied = executor.execute(
                    ToolCall(
                        id="s-deny",
                        name="skill_manage",
                        arguments=json.dumps({"action": bad_action, "name": "alpha"}),
                    )
                )
                assert denied.success is False
                assert "requires confirmation" in denied.content.lower()
            assert (skills_dir / "alpha.toml").exists()

            delete_args = {"action": "delete", "name": "alpha"}
            approval_id = _queue_and_approve(
                store, executor, "skill_manage", delete_args
            )

            # Tampered target name fails hash verification
            tampered = executor.execute(
                ToolCall(
                    id="s-tamper",
                    name="skill_manage",
                    arguments=json.dumps(
                        {
                            "action": "delete",
                            "name": "other",
                            "_approval_id": approval_id,
                        }
                    ),
                )
            )
            assert tampered.success is False
            assert (skills_dir / "alpha.toml").exists()

            ok = executor.execute(
                ToolCall(
                    id="s-ok",
                    name="skill_manage",
                    arguments=json.dumps(dict(delete_args, _approval_id=approval_id)),
                )
            )
            assert ok.success is True
            assert not (skills_dir / "alpha.toml").exists()

            replay = executor.execute(
                ToolCall(
                    id="s-replay",
                    name="skill_manage",
                    arguments=json.dumps(dict(delete_args, _approval_id=approval_id)),
                )
            )
            assert replay.success is False
            events = _event_types(audit)
            assert AuditEventType.APPROVAL_HASH_MISMATCH.value in events
            assert AuditEventType.APPROVAL_REPLAY_REJECTED.value in events
            assert audit.verify_chain()[0] is True
        finally:
            audit.close()
            store.close()
