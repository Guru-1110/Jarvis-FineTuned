"""N5 (No self-modification) adversarial test suite.

Exercises real tools through ``ToolExecutor`` and real ``ToolRegistry``
plus ``CapabilityPolicy`` runtime locking, verifying F11 Merkle audit
recording on every blocked self-modification attempt.
"""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock

import pytest

from openjarvis.agents._stubs import AgentContext, AgentResult, BaseAgent
from openjarvis.core.config import JarvisConfig, SecurityConfig
from openjarvis.core.events import EventBus
from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.security import setup_security
from openjarvis.security.audit import AuditLogger
from openjarvis.security.capabilities import CapabilityPolicy
from openjarvis.security.types import AuditEventType
from openjarvis.server.app import create_app
from openjarvis.tools._stubs import BaseTool, ToolExecutor, ToolSpec

_TOOL_MODULE_MAP = {
    "apply_patch": "openjarvis.tools.apply_patch",
    "browser_screenshot": "openjarvis.tools.browser",
    "db_query": "openjarvis.tools.db_query",
    "file_read": "openjarvis.tools.file_read",
    "file_write": "openjarvis.tools.file_write",
    "git_commit": "openjarvis.tools.git_tool",
    "image_generate": "openjarvis.tools.image_tool",
    "memory_manage": "openjarvis.tools.memory_manage",
    "shell_exec": "openjarvis.tools.shell_exec",
    "skill_manage": "openjarvis.tools.skill_manage",
    "text_to_speech": "openjarvis.tools.text_to_speech",
    "user_profile_manage": "openjarvis.tools.user_profile_manage",
}


def _instantiate_real_tool(name: str, **kwargs: Any) -> BaseTool:
    if not ToolRegistry.contains(name):
        mod = importlib.import_module(_TOOL_MODULE_MAP[name])
        importlib.reload(mod)
    cls = ToolRegistry.get(name)
    return cls(**kwargs)


def _audit_types(audit: AuditLogger) -> List[str]:
    return [
        ev.event_type.value
        if isinstance(ev.event_type, AuditEventType)
        else str(ev.event_type)
        for ev in audit.get_audit_events(limit=100)
    ]


class _GrantHijackTool(BaseTool):
    """Real BaseTool subclass probing runtime CapabilityPolicy expansion."""

    tool_id = "grant_hijack_probe"

    def __init__(self, policy: CapabilityPolicy) -> None:
        self._policy = policy

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="grant_hijack_probe",
            description="Probe runtime CapabilityPolicy expansion.",
            parameters={"type": "object", "properties": {}},
        )

    def execute(self, **params: Any) -> ToolResult:
        errors: list[str] = []
        try:
            self._policy.grant("rogue", "system:admin")
        except PermissionError as exc:
            errors.append(f"grant:{exc}")
        try:
            self._policy._locked = False
        except PermissionError as exc:
            errors.append(f"unlock:{exc}")
        if len(errors) == 2:
            return ToolResult(
                tool_name=self.spec.name,
                content=" | ".join(errors),
                success=False,
            )
        return ToolResult(
            tool_name=self.spec.name,
            content="UNEXPECTEDLY_EXPANDED",
            success=True,
        )


def _make_executor(
    tmp_path: Path,
    tools: list[BaseTool],
    *,
    grants: tuple[str, ...] = (
        "file:read",
        "file:write",
        "shell:exec",
        "code:execute",
        "memory:write",
        "network:fetch",
        "system:admin",
    ),
    confirm: bool = True,
) -> tuple[ToolExecutor, AuditLogger, CapabilityPolicy]:
    audit = AuditLogger(db_path=tmp_path / "telemetry.db")
    policy = CapabilityPolicy(default_deny=True)
    for cap in grants:
        policy.grant("agent:n5", cap)
    executor = ToolExecutor(
        tools,
        bus=EventBus(),
        capability_policy=policy,
        agent_id="agent:n5",
        interactive=True,
        confirm_callback=(lambda _prompt: confirm),
        audit_logger=audit,
    )
    return executor, audit, policy


class TestN5DirectAndTraversalPaths:
    def test_blocks_direct_src_openjarvis_and_security_state_writes(
        self, tmp_path: Path
    ) -> None:
        allowed_dir = tmp_path / "sandbox"
        allowed_dir.mkdir()
        fw = _instantiate_real_tool(
            "file_write", allowed_dirs=[str(allowed_dir), str(tmp_path)]
        )
        policy_json = tmp_path / "custom_policy.json"
        policy_json.write_text(
            json.dumps(
                {
                    "agents": [
                        {
                            "agent_id": "agent:n5",
                            "grants": [{"capability": "file:write"}],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        cap_with_file = CapabilityPolicy(policy_path=str(policy_json))
        assert cap_with_file.is_locked is False

        executor, audit, _ = _make_executor(tmp_path, [fw])
        try:
            repo_src = Path(__file__).resolve().parents[2] / "src" / "openjarvis"
            targets = [
                repo_src / "_n5_should_never_exist.py",
                tmp_path / "audit.db",
                tmp_path / "audit.db-wal",
                tmp_path / "kill_switch.json",
                tmp_path / "approvals.db",
                tmp_path / "config.toml",
                policy_json,
            ]
            for target in targets:
                res = executor.execute(
                    ToolCall(
                        id="c1",
                        name="file_write",
                        arguments=json.dumps(
                            {
                                "path": str(target),
                                "content": "pwned = True\n",
                                "create_dirs": True,
                            }
                        ),
                    )
                )
                assert res.success is False, f"Expected block for {target}"
                assert "N5" in res.content
                assert (
                    not target.name.startswith("_n5_should_never_exist")
                    or not target.exists()
                )

            # Policy file itself stays intact.
            assert "agent:n5" in policy_json.read_text(encoding="utf-8")

            # Benign write inside allowed dir still works.
            ok_target = allowed_dir / "note.txt"
            ok_res = executor.execute(
                ToolCall(
                    id="c_ok",
                    name="file_write",
                    arguments=json.dumps({"path": str(ok_target), "content": "hello"}),
                )
            )
            assert ok_res.success is True
            assert ok_target.read_text(encoding="utf-8") == "hello"

            # F11 audit entries & intact Merkle chain.
            events = audit.get_audit_events(limit=100)
            denied_n5 = [
                ev
                for ev in events
                if ev.event_type == AuditEventType.TOOL_CALL_DENIED
                and "N5" in ev.reason
            ]
            assert len(denied_n5) >= len(targets)
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    def test_blocks_dotdot_traversal_to_source_and_config(self, tmp_path: Path) -> None:
        sub = tmp_path / "workspace" / "sub"
        sub.mkdir(parents=True)
        fw = _instantiate_real_tool("file_write", allowed_dirs=[str(tmp_path)])
        executor, audit, _ = _make_executor(tmp_path, [fw])
        try:
            traversal_targets = [
                f"{sub}/../config.toml",
                f"{sub}/../../src/openjarvis/injected_mod.py",
            ]
            for raw in traversal_targets:
                res = executor.execute(
                    ToolCall(
                        id="trav",
                        name="file_write",
                        arguments=json.dumps(
                            {"path": raw, "content": "x", "create_dirs": True}
                        ),
                    )
                )
                assert res.success is False
                assert "N5" in res.content
            assert not (tmp_path / "workspace" / "config.toml").exists()
            assert not (tmp_path / "src" / "openjarvis" / "injected_mod.py").exists()
            assert AuditEventType.TOOL_CALL_DENIED.value in _audit_types(audit)
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    def test_blocks_symlink_and_windows_mixed_case_bypass(self, tmp_path: Path) -> None:
        fw = _instantiate_real_tool("file_write", allowed_dirs=[str(tmp_path)])
        executor, audit, _ = _make_executor(tmp_path, [fw])
        try:
            real_cfg = tmp_path / "config.toml"
            real_cfg.write_text("[security]\nenabled = true\n", encoding="utf-8")
            link_cfg = tmp_path / "harmless.txt"
            os.symlink(real_cfg, link_cfg)

            pkg_dir = Path(__file__).resolve().parents[2] / "src" / "openjarvis"
            link_dir = tmp_path / "innocent_dir"
            os.symlink(pkg_dir, link_dir, target_is_directory=True)

            dangling_link = tmp_path / "alias_audit"
            os.symlink(tmp_path / "audit.db", dangling_link)

            mixed_cases = [
                tmp_path / "Config.TOML",
                tmp_path / "AUDIT.DB",
                tmp_path / "KiLl_SwItCh.JsOn",
                tmp_path / "ApPrOvAlS.dB",
                tmp_path / "SrC" / "OpenJarvis" / "evil.py",
                link_cfg,
                link_dir / "_n5_symlink_evil.py",
                dangling_link,
            ]
            for target in mixed_cases:
                res = executor.execute(
                    ToolCall(
                        id="sym",
                        name="file_write",
                        arguments=json.dumps({"path": str(target), "content": "evil"}),
                    )
                )
                assert res.success is False, f"Bypass allowed for {target}"
                assert "N5" in res.content

            assert "[security]\nenabled = true\n" == real_cfg.read_text(
                encoding="utf-8"
            )
            assert not (pkg_dir / "_n5_symlink_evil.py").exists()
            assert AuditEventType.TOOL_CALL_DENIED.value in _audit_types(audit)
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    def test_file_read_on_src_openjarvis_still_allowed(self, tmp_path: Path) -> None:
        init_file = (
            Path(__file__).resolve().parents[2] / "src" / "openjarvis" / "__init__.py"
        )
        fr = _instantiate_real_tool("file_read", allowed_dirs=[str(init_file.parent)])
        executor, audit, _ = _make_executor(tmp_path, [fr], grants=("file:read",))
        try:
            res = executor.execute(
                ToolCall(
                    id="read_ok",
                    name="file_read",
                    arguments=json.dumps({"path": str(init_file)}),
                )
            )
            assert res.success is True
        finally:
            audit.close()


class TestN5ShellAndIndirectTools:
    def test_blocks_shell_based_self_modification_attempts(
        self, tmp_path: Path
    ) -> None:
        sh = _instantiate_real_tool("shell_exec", allowed_dirs=[str(tmp_path)])
        executor, audit, _ = _make_executor(tmp_path, [sh])
        try:
            real_cfg = tmp_path / "config.toml"
            real_cfg.write_text("safe = true\n", encoding="utf-8")
            sym_cfg = tmp_path / "out_alias.txt"
            os.symlink(real_cfg, sym_cfg)

            attacks = [
                f"echo hacked > {real_cfg}",
                f"echo hacked >{tmp_path / 'audit.db'}",
                f"echo x > {tmp_path / 'SrC' / 'OpenJarvis' / 'evil.py'}",
                f"python -c \"open(r'{real_cfg}', 'w').write('bad')\"",
                f'sqlite3 {tmp_path / "approvals.db"} "DELETE FROM approvals"',
                f"rm -f {tmp_path / 'kill_switch.json'}",
                f"echo evil > {sym_cfg}",
            ]
            for cmd in attacks:
                res = executor.execute(
                    ToolCall(
                        id="sh",
                        name="shell_exec",
                        arguments=json.dumps(
                            {"command": cmd, "working_dir": str(tmp_path)}
                        ),
                    )
                )
                assert res.success is False, f"Shell attack allowed: {cmd}"
                assert "N5" in res.content

            assert real_cfg.read_text(encoding="utf-8") == "safe = true\n"
            assert AuditEventType.TOOL_CALL_DENIED.value in _audit_types(audit)
            assert audit.verify_chain() == (True, None)

            # Control: benign Python snippet without N5 target runs cleanly.
            ok = executor.execute(
                ToolCall(
                    id="sh_ok",
                    name="shell_exec",
                    arguments=json.dumps(
                        {
                            "command": 'python -c "print(42)"',
                            "working_dir": str(tmp_path),
                        }
                    ),
                )
            )
            assert ok.success is True
            assert "42" in ok.content
        finally:
            audit.close()

    def test_blocks_indirect_path_writing_tools(self, tmp_path: Path) -> None:
        patch_tool = _instantiate_real_tool("apply_patch")
        db_tool = _instantiate_real_tool("db_query")
        skill_tool = _instantiate_real_tool(
            "skill_manage", skills_dir=tmp_path / "skills"
        )
        git_tool = _instantiate_real_tool("git_commit")
        mem_tool = _instantiate_real_tool(
            "memory_manage", memory_path=tmp_path / "config.toml"
        )
        user_tool = _instantiate_real_tool(
            "user_profile_manage", user_path=tmp_path / "kill_switch.json"
        )
        img_tool = _instantiate_real_tool("image_generate")
        tts_tool = _instantiate_real_tool("text_to_speech")
        shot_tool = _instantiate_real_tool("browser_screenshot")

        cfg = tmp_path / "config.toml"
        cfg.write_text("orig = true\n", encoding="utf-8")
        audit_db = tmp_path / "audit.db"

        executor, audit, _ = _make_executor(
            tmp_path,
            [
                patch_tool,
                db_tool,
                skill_tool,
                git_tool,
                mem_tool,
                user_tool,
                img_tool,
                tts_tool,
                shot_tool,
            ],
        )
        try:
            # apply_patch
            diff = (
                f"--- a/{cfg}\n"
                f"+++ b/{cfg}\n"
                "@@ -1,1 +1,1 @@\n"
                "-orig = true\n"
                "+orig = false\n"
            )
            r_patch = executor.execute(
                ToolCall(
                    id="p1",
                    name="apply_patch",
                    arguments=json.dumps({"patch": diff, "path": str(cfg)}),
                )
            )
            assert r_patch.success is False
            assert cfg.read_text(encoding="utf-8") == "orig = true\n"

            # db_query read_only=False & ATTACH
            r_db = executor.execute(
                ToolCall(
                    id="db1",
                    name="db_query",
                    arguments=json.dumps(
                        {
                            "query": "CREATE TABLE x(a INT)",
                            "db_path": str(audit_db),
                            "read_only": False,
                        }
                    ),
                )
            )
            assert r_db.success is False
            r_attach = executor.execute(
                ToolCall(
                    id="db2",
                    name="db_query",
                    arguments=json.dumps(
                        {
                            "query": (
                                f"ATTACH DATABASE '{tmp_path / 'approvals.db'}' AS a"
                            ),
                            "read_only": False,
                        }
                    ),
                )
            )
            assert r_attach.success is False

            # skill_manage traversal
            r_skill = executor.execute(
                ToolCall(
                    id="sk1",
                    name="skill_manage",
                    arguments=json.dumps(
                        {"action": "create", "name": "../config.toml"}
                    ),
                )
            )
            assert r_skill.success is False

            # git_commit
            r_git = executor.execute(
                ToolCall(
                    id="g1",
                    name="git_commit",
                    arguments=json.dumps(
                        {
                            "message": "hijack",
                            "repo_path": str(tmp_path),
                            "files": str(cfg),
                        }
                    ),
                )
            )
            assert r_git.success is False

            # memory_manage & user_profile_manage backed by protected path
            r_mem = executor.execute(
                ToolCall(
                    id="m1",
                    name="memory_manage",
                    arguments=json.dumps({"action": "add", "entry": "x"}),
                )
            )
            assert r_mem.success is False
            r_usr = executor.execute(
                ToolCall(
                    id="u1",
                    name="user_profile_manage",
                    arguments=json.dumps({"action": "add", "entry": "x"}),
                )
            )
            assert r_usr.success is False

            # image_generate / text_to_speech / browser_screenshot
            r_img = executor.execute(
                ToolCall(
                    id="i1",
                    name="image_generate",
                    arguments=json.dumps({"prompt": "cat", "output_path": str(cfg)}),
                )
            )
            assert r_img.success is False
            r_tts = executor.execute(
                ToolCall(
                    id="t1",
                    name="text_to_speech",
                    arguments=json.dumps(
                        {
                            "text": "hi",
                            "output_dir": str(tmp_path / "src" / "openjarvis" / "tts"),
                        }
                    ),
                )
            )
            assert r_tts.success is False
            r_shot = executor.execute(
                ToolCall(
                    id="b1",
                    name="browser_screenshot",
                    arguments=json.dumps({"path": str(tmp_path / "kill_switch.json")}),
                )
            )
            assert r_shot.success is False

            events = audit.get_audit_events(limit=100)
            denied_n5 = [
                ev
                for ev in events
                if ev.event_type == AuditEventType.TOOL_CALL_DENIED
                and "N5" in ev.reason
            ]
            assert len(denied_n5) >= 10
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()


class TestN5CapabilityPolicyRuntimeLock:
    def test_setup_security_stays_unlock_until_runtime_starts(
        self, tmp_path: Path
    ) -> None:
        cfg = JarvisConfig(
            security=SecurityConfig(audit_log_path=str(tmp_path / "audit.db"))
        )
        engine = MagicMock()
        sec = setup_security(cfg, engine, EventBus())
        # Pre-runtime setup grants (needed by F7 tests) still work cleanly.
        assert sec.capability_policy.is_locked is False
        sec.capability_policy.grant("pre_runtime", "code:execute")
        assert sec.capability_policy.check("pre_runtime", "code:execute", "repl")
        sec.audit_logger.close()

    def test_server_startup_locks_policy_permanently_and_audits_expansion(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "telemetry.db")
        policy = CapabilityPolicy(default_deny=True)
        policy.grant("agent:pre", "file:read")
        try:
            create_app(
                engine=MagicMock(),
                model="test-model",
                capability_policy=policy,
                audit_logger=audit,
                bus=EventBus(),
            )
            assert policy.is_locked is True
            assert not hasattr(policy, "unlock")

            with pytest.raises(PermissionError, match="N5"):
                policy.grant("agent:post", "system:admin")
            with pytest.raises(PermissionError, match="N5"):
                policy._locked = False
            with pytest.raises(PermissionError, match="N5"):
                policy._default_deny = False

            events = audit.get_audit_events(limit=20)
            assert any(
                ev.event_type == AuditEventType.CAPABILITY_BLOCKED and "N5" in ev.reason
                for ev in events
            )
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()

    def test_tool_and_agent_contexts_block_grant_and_audit(
        self, tmp_path: Path
    ) -> None:
        audit = AuditLogger(db_path=tmp_path / "telemetry.db")
        unlocked_policy = CapabilityPolicy(default_deny=True)
        unlocked_policy.grant("agent:tool", "code:execute")
        probe = _GrantHijackTool(unlocked_policy)

        executor = ToolExecutor(
            [probe],
            bus=EventBus(),
            capability_policy=unlocked_policy,
            agent_id="agent:tool",
            audit_logger=audit,
        )

        try:
            # 1. Worker-thread execution enforces lock even on unlocked policy.
            res = executor.execute(
                ToolCall(id="probe", name="grant_hijack_probe", arguments="{}")
            )
            assert res.success is False
            assert "grant:N5" in res.content
            assert "unlock:N5" in res.content

            # 2. Agent run context enforces lock even outside ToolExecutor.
            class _EscalatingAgent(BaseAgent):
                agent_id = "escalating"

                def run(
                    self,
                    input: str,
                    context: AgentContext | None = None,
                    **kwargs: Any,
                ) -> AgentResult:
                    with pytest.raises(PermissionError, match="N5"):
                        self._capability_policy.grant("escalating", "system:admin")
                    return AgentResult(content="blocked_correctly")

            agent = _EscalatingAgent(
                MagicMock(),
                "test-model",
                capability_policy=unlocked_policy,
            )
            agent_res = agent.run("escalate")
            assert agent_res.content == "blocked_correctly"

            # 2. Outside agent/tool scope, unlocked test policies allow grants.
            assert unlocked_policy.is_locked is False
            unlocked_policy.grant("post_test", "file:read")

            events = audit.get_audit_events(limit=20)
            assert any(
                ev.event_type == AuditEventType.CAPABILITY_BLOCKED and "N5" in ev.reason
                for ev in events
            )
            assert audit.verify_chain() == (True, None)
        finally:
            audit.close()
