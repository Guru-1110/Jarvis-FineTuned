# OpenJarvis Codebase & Security Chokepoint Map

> **Purpose:** Concise orientation map for every top-level package under `src/openjarvis/`, highlighting primary entry points and where the Phase 0–1 security chokepoints (capabilities, F10 approvals, F11 Merkle audit, F12 kill switch, SSRF/secret redaction, REPL sandbox, scheduler/channel/MCP gates) live. Read this plus [PROGRESS.md](PROGRESS.md) at the start of every task.

---

## Core Runtime & Enforcement Chokepoints

- **Root package (`src/openjarvis/__init__.py`, `sdk.py`, `_rust_bridge.py`):** Exposes public SDK entry points (`sdk.py`) and optional PyO3 native extension loading (`_rust_bridge.py`). Security-sensitive tools (`shell_exec`, `approval_store`) explicitly bypass the Rust fast-path when native code cannot preserve Python security invariants (`env_passthrough`, timeout, output cap, kill switch).

- **`security/`:** Central security subsystem. Contains `kill_switch.py` (F12 single source of truth, fail-closed persistent `kill_switch.json`, cooperative cancel), `audit.py` & `types.py` (F11 SHA-256 Merkle hash-chained SQLite audit log with fail-closed `AuditWriteError` and N7 secret redaction), `capabilities.py` (F5 default-deny RBAC `CapabilityPolicy`), `taint.py` (`TaintLabel`/`TaintSet` & `SINK_POLICY` — extended in F13), `credential_stripper.py`, `boundary.py`, `data_boundary_audit.py` (N6 local-only enforcement), `file_policy.py`, `file_utils.py`, `guardrails.py`, `injection_scanner.py`, `ssrf.py`, `subprocess_sandbox.py`, `rate_limiter.py`, `signing.py`, `scanner.py`, `severity_policy.py`, and `runtime.py` (`SecurityRuntime`, uniting capability checks, taint checks, kill-switch hooks, and audit logging).

- **`tools/`:** Primary tool execution & approval chokepoints. `_stubs.py` defines `BaseTool` (with `_kill_switch_blocked()`), `UnsafeCodeError` (reload-stable F9b), and `ToolExecutor.execute()` — the main chokepoint enforcing F12 kill switch, F5 capabilities, F9 confirmation, F10 hash-bound approvals, F11 fail-closed auditing, and F13 taint gating. `approval_store.py` persists SHA-256 action+param-bound, 15-minute, single-use F10 approvals (`_reject_if_kill_switch_engaged()`). `shell_exec.py` runs sanitized subprocesses only (no Rust fast-path). `repl.py`, `code_interpreter.py`, and `_repl_worker.py` enforce AST checks + subprocess isolation (`RLMRepl` IPC callbacks abort `<= 2s` on kill switch). Direct `.execute()` entry points in `file_read.py`, `file_write.py`, `git_tool.py`, `http_request.py`, `web_search.py`, `browser.py`, `mcp_adapter.py`, `agent_tools.py`, `code_interpreter_docker.py`, `docker_shell_exec.py`, `proactive_tools.py`, and `templates/loader.py` all guard on `KillSwitch`.

- **`core/`:** Global configuration, path resolution, credentials, types, and event bus. `paths.py` resolves `$OPENJARVIS_HOME > $XDG_DATA_HOME/openjarvis > ~/.openjarvis` (with Windows `CSIDL_PROFILE` fallback when env vars are cleared) and rejects repo-internal runtime dirs. `config.py` defaults security policies fail-closed (`CapabilitiesConfig.enabled=True`, `default_deny=True`, loopback host defaults). `events.py` houses `EventBus` emitting F11 audit and F12 `KILL_SWITCH_*` lifecycle events. `credentials.py` stores `0600` credentials outside workspace prompts.

---

## Agents, Orchestration & Workflows

- **`agents/`:** Standalone, managed, and hybrid agent loops. `_stubs.py` (`BaseAgent`), `manager.py` (`AgentManager` SQLite lifecycle, checkpoints, `pause_all_running()` on kill switch), and `loop_guard.py` anchor execution. `simple.py`, `native_react.py`, `native_openhands.py`, `orchestrator.py`, `proactive_agent.py`, `deep_research.py`, `channel_agent.py`, `claude_code.py`, `opencode.py`, `morning_digest.py`, `operative.py`, `monitor_operative.py`, `rlm.py`, `rlm_repl.py`, `scheduler.py`, and `hybrid/` (`_base.py`, `mini_swe_agent.py`, `skillorchestra/`) all execute tool calls through `ToolExecutor` or guarded direct helpers and check `KillSwitch` at loop/step boundaries. `tool_resolver.py` populates registries while skipping reload-sensitive `_stubs`, `agent_tools`, and `_repl_worker`.

- **`system/`:** Top-level runtime wiring (`core.py`, `builder.py`, `orchestrator.py`, `bundles.py`). `QueryOrchestrator` executes interactive and programmatic queries, enforces `KillSwitch` in `orchestrator.py`, and constructs `ToolExecutor` + `SecurityRuntime` bundles.

- **`scheduler/`:** Durable background job scheduler (`scheduler.py`, `store.py`, `tools.py`). `TaskScheduler` tick dispatch checks `get_kill_switch().is_engaged()` before running any scheduled job and emits `KILL_SWITCH_BLOCKED` audit events; all scheduler-triggered actions inherit run safety policies.

- **`workflow/`:** Multi-step DAG workflow engine (`builder.py`, `engine.py`, `graph.py`, `loader.py`, `types.py`) executing agent/tool nodes routed through `agents/` and `ToolExecutor`.

- **`operators/` & `recipes/`:** Reusable operator definitions (`operators/manager.py`) and declarative run recipes (`recipes/composer.py`, `loader.py`) orchestrated via `system/` and `agents/`.

- **`sessions/` & `traces/`:** Conversation session storage and context compression (`sessions/session.py`, `compression.py`) and execution trace collection/analysis (`traces/collector.py`, `store.py`, `analyzer.py`). Prompt/session traces undergo N7 secret sanitization before persistence.

---

## Server, Channels, CLI & Protocol Bridges

- **`server/`:** FastAPI HTTP & WebSocket API (`app.py`). Startup enforces `AuthMiddleware` (F6 auto-provisioned bearer API key even on loopback) and Host-header validation (`_HostValidationMiddleware`, DNS-rebinding defense). Routers enforce F10/F11/F12: `approval_routes.py` (F10 approve/deny/detail endpoints, `423` on kill switch), `kill_switch_routes.py` (F12 status/engage/release with auth + confirm check), `agent_manager_routes.py` (F2 non-auto-approve tool confirmation, F12 `423` resume block), `api_routes.py`, `channel_bridge.py` (channel command & chat kill-switch gates), `cloud_router.py` (N6 model routing), plus streaming/UI routes.

- **`cli/`:** Click CLI entry points (`__init__.py` root command group). User interaction routes through `ask.py` (F1 TTY-only confirm), `agent_cmd.py` (F3 `--yes` off by default), `serve.py` (F6 loopback key provisioning + Host allowlist), `killswitch_cmd.py` (F12 status/engage/release), `vault_cmd.py`, `scheduler_cmd.py`, `channel_cmd.py`, and `tool_cmd.py`, all backed by `ToolExecutor`, `KillSwitch`, and F11 `AuditLogger`.

- **`channels/`:** External messaging adapters (`gmail.py`, `email_channel.py`, `slack.py`, `slack_daemon.py`, `telegram.py`, `discord_channel.py`, `whatsapp.py`, `whatsapp_baileys.py`, `imessage_daemon.py`, `sendblue.py`, `webhook.py`, `webchat.py`, etc.). External channel messages are untrusted inputs (`server/channel_bridge.py` + F13 taint propagation); `channels/slack_daemon.py` and `channels/telegram.py` also respect kill switch and agent confirmation rules.

- **`connectors/`:** First-party data connectors (`apple_*.py`, `notion`, `dropbox`, `attachment_store.py`, `chunker.py`) and connector task scheduling (`connectors/scheduler.py`, gated on `KillSwitch`). Connector outputs retrieved from external stores enter agent context as untrusted data.

- **`mcp/`:** Model Context Protocol client (`client.py`, `transport.py`), loader (`loader.py`), and server (`server.py`). Inbound MCP tool invocations dispatch via `ToolExecutor` (`tools/mcp_adapter.py`) and `KillSwitch`; outbound MCP tool results come from external servers and must taint agent runs (F13).

- **`a2a/`:** Agent-to-Agent protocol server, client, and tool wrapper (`tool.py`). `A2ATool.execute()` checks `KillSwitch`, and external A2A peer responses must be treated as untrusted inputs.

---

## Model Backends, Data, Memory, Skills & Sandboxing

- **`engine/`:** LLM backend adapters (`litellm.py`, `cloud.py`, `multi.py`, `gemma_cpp.py`, `apple_fm.py`, `nim.py`, etc.). Routed through `server/cloud_router.py` and `security/data_boundary_audit.py` so `Local-only` data never reaches cloud backends (`N6`).

- **`memory/`:** Persistent agent memory (`store.py`, `service.py`, `extractor.py`) and memory management tools (`tools/memory_manage.py`). Phase 2 adds source provenance, expiry, and user confirmation before external content writes long-term memory (`N4`).

- **`skills/` & `templates/`:** Skill parsing, trust overlay, dependency checks, and skill execution (`skills/executor.py`, `manager.py`, `overlay.py`), plus agent prompt templates (`templates/agent_templates.py`). Skills execute via `ToolExecutor` with F5 capability and F12 kill-switch checks.

- **`sandbox/`:** OS/WASM isolation runners (`runner.py`, `wasm_runner.py`, `mount_security.py`) enforcing mount allowlists and subprocess containment for sandboxed tool/skill execution.

- **`prompt/`:** Prompt construction (`builder.py`, `time_context.py`) integrating active capability views and context formatting fed to `engine/` and `agents/`.

---

## Analytics, Telemetry, Speech, Learning, Evals & Mining

- **`analytics/` & `telemetry/`:** Local usage aggregation (`analytics/aggregator.py`, `redaction.py`) and hardware energy/performance telemetry (`telemetry/aggregator.py`, `energy_*.py`). Analytics collection is opt-in only (`cli/_analytics_consent.py`, off by default per F9).

- **`intelligence/`:** Model capability catalog and metadata (`model_catalog.py`) used by routing and configuration.

- **`speech/`:** Local and API TTS/STT adapters (`faster_whisper.py`, `kokoro_tts.py`, `openai_whisper.py`, `openai_tts.py`, etc.). Invoked optionally by voice/audio tools (`tools/audio_tool.py`, `text_to_speech.py`).

- **`learning/`:** Automated prompt/agent optimization (`learning_orchestrator.py`, `dspy_optimizer.py`, `gepa_optimizer.py`, `ace_optimizer.py`, `agent_evolver.py`, `skill_discovery.py`). Any tool-using eval/optimization run dispatches through `agents/` and `ToolExecutor`.

- **`bench/` & `evals/`:** Benchmarking (`bench/latency.py`, `throughput.py`, `energy.py`) and agent evaluation harnesses (`evals/jarvis_agent.py`, `jarvis_direct.py`, `terminalbench_native.py`, `skill_benchmark.py`). No production bypasses.

- **`daemon/`:** Background gateway/daemon lifecycle (`gateway.py`, `service.py`, `session_expiry.py`) integrating server gateway startup and session expiry cleanup.

- **`mining/`:** Opt-in Pearl telemetry/trace mining helpers (`_constants.py`, `_docker.py`, `_install.py`, `_collector.py`). Kept disabled by default; Docker/remote source refs documented only (`UPGRADE_PLAN.md` F10).
