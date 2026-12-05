# Phase 1 Closeout Report (`F10`–`F14` & Never-List Gap Remediation)

> **Date:** 2026-12-05
> **Branch:** `phase-1` (base `main` / Phase 0 `3b288db5`, F14 closeout at `aef78e1a`)
> **PRD Reference:** [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (`§4` Never List `N1`–`N8`, `§7.1`, `§8`, `§14`)

---

## 1. Executive Summary

Phase 1 delivered the five planned security and reliability pillars (`F10`–`F14`), closed all five real-path enforcement gaps uncovered during the `F14` Never-list adversarial audit (`A1`–`A5`), and passed the full repository pytest gate with **zero regressions (`new_failures=0`)** against the saved 168-failure baseline captured on `9d80ed54`.

Phase 1 execution is ready for **Gate 1 review** prior to branching/starting Phase 2.

---

## 2. What Was Built (`F10`–`F14` & `A1`–`A5`)

| Item | Commit Hash | Scope & Enforcing Code | Key Verification |
|---|---|---|---|
| **P1-Docs** | `cce1cacc` | Created `docs/upgrade/PROGRESS.md` & `docs/upgrade/CODEMAP.md` mapping chokepoints across `src/openjarvis/`. | Reviewed |
| **F10** | `0f12a153` | **Approval Engine v2:** SHA-256 action+parameter hash binding (`compute_action_hash`), 15-minute expiry (`900s`), single-use consumption (`consume_approved`), and full approval-screen metadata (`action_type`, `target`, `parameters`, `risk_tier`, `source_run`) across `tools/_stubs.py`, `tools/approval_store.py`, `tools/proactive_tools.py`, and `server/approval_routes.py`. | `tests/security/test_f10_approval_binding.py`: `13 passed` (`0.54s`) |
| **F11** | `8d1fa579` | **Tamper-Evident Merkle Audit Log:** Append-only SQLite hash chain + binary SHA-256 Merkle root checkpoints in `security/audit.py` & `security/types.py`, N7 secret redaction (`redact()`), and fail-closed `AuditWriteError` propagation across `ToolExecutor` and `ApprovalStore`. | `tests/security/test_f11_audit_logging.py`: `10 passed` (`2.82s`); `test_merkle_audit.py`: `9 passed`; `test_audit.py`: `9 passed` |
| **F12** | `25c5c891` | **Global Kill Switch:** Single-source fail-closed state (`kill_switch.json`) in `security/kill_switch.py`, cooperative cancellation across `ToolExecutor`, direct tool `.execute()`, `_repl_worker.py` (`RLMRepl` IPC), standalone/hybrid/managed agents, `TaskScheduler`, channel bridge, HTTP (`kill_switch_routes.py`), and CLI (`killswitch_cmd.py`). | `tests/security/test_f12_kill_switch.py`: `20 passed` (`5.33s`) |
| **F13** | `0e15a124` | **Untrusted Capability Separation (`N2`):** Sticky `RunTaintState`, model schema stripping and `ToolExecutor` + direct-`.execute()` sink blocking, `CAPABILITY_BLOCKED` audit logging, sub-agent/loop/MCP/channel propagation, F10 single-use clear, F12 precedence, and fail-closed corrupt/unknown state handling (`9d80ed54` PROGRESS update). | `tests/security/test_f13_untrusted_capability_separation.py`: `25 passed` (`3.34s`) |
| **A1 (`N1`)** | `9ef15358` | Set `requires_confirmation=True` on real implementations of `channel_send`, `docker_shell_exec`, method-aware `http_request` (GET free; non-GET or missing/unknown method requires confirmation), and destructive `skill_manage` (`delete`), enforced through `ToolExecutor.execute()` (`tools/_stubs.py`). Direct `tool.execute()` unit tests stayed intact; dispatch audit confirmed agent loops (`BaseAgent`), `ToolExecutor`, `ToolResolver`, and MCP `tools/call` (`mcp/server.py`) route through `ToolExecutor` (`tavily_search_context` in `agents/hybrid/_base.py` only invokes read-only `WebSearchTool` with kill-switch check). | `tests/security/test_n1_real_tool_approvals.py`: `16 passed` (`2.10s`) |
| **A2 (`N5`)** | `aba29a1f` | Added non-disableable N5 self-modification guard (`security/file_policy.py`: `protected_path_reason`, `is_protected_system_path`, `detect_protected_shell_write`, `extract_patch_paths`, `check_tool_self_modification`, `register_protected_policy_path`) protecting `src/openjarvis/**`, `audit.db*`, `kill_switch.json`, `approvals.db*`, `config.toml`, and active policy files (realpath, `..`, symlinks, Windows case-insensitivity) across file, shell, and indirect write tools. Added one-way `CapabilityPolicy.lock()` (`security/capabilities.py`, `capability_runtime_scope`) wired at startup (`server/app.py`, `system/builder.py`, `sdk.py`, `cli/*`, `channels/slack_daemon.py`) and inside active `BaseAgent`/`ToolExecutor` scopes without breaking pre-runtime setup or `test_f7_repl_sandbox.py`. | `tests/security/test_n5_no_self_modification.py`: `9 passed` (`2.49s`); `test_f7_repl_sandbox.py`: `49 passed, 1 skipped` |
| **A3 (`N6`)** | `b4364854`, `d43d6f01` | Enforced strict unconditional fail-closed N6 data boundary at one central chokepoint (`security/boundary.py:enforce_cloud_egress`), funneled by `GuardrailsEngine`, `CloudEngine`, `server/cloud_router.py`, and `server/routes.py`. Unclassified payloads are treated as `local_only` and audited before any cloud egress; local models remain unrestricted. Tagged legacy synthetic cloud prompts via shared `tests/conftest.py:cloud_safe_synthetic_prompts` across **8** test files without weakening any behavioral assertions. | `tests/security/test_n6_local_only_cloud_block.py`: `9 passed` (`1.09s`); `tests/cli/test_cli_picker_integration.py`: `23 passed` |
| **A4 (`N7`)** | `d6fc51ee` | Closed pre-yield streaming redaction gap with bounded rolling holdback buffer `StreamingRedactor` (`128`-char holdback window, `128`-char delimiter extension, flush at EOF, plus structured `tool_calls`/`content_blocks`/`tool_results` scrubbing) wired into `GuardrailsEngine.stream()`, `GuardrailsEngine.stream_full()`, and `cloud_router.stream_cloud()`. Updated the 7 legacy `*_post_hoc` tests in `tests/security/test_guardrails.py`. | `tests/security/test_n7_streaming_redaction.py`: `18 passed` (`1.19s`); `tests/security/test_guardrails.py`: `70 passed` (`0.24s`) |
| **A5 (`N4`)** | `b01f7385` | Implemented minimal fail-closed Phase 1 `N4` gate (`security/taint.py`, `tools/_stubs.py`, `memory/service.py`, direct memory/knowledge/storage/profile tools): unapproved writes from tainted runs or external sources (`email`, `channel`, `web`, etc.) are blocked (`UntrustedMemoryWriteBlocked`) and audited; automated `MemoryService.submit()` extraction quarantines external/tainted facts into `TRUST_UNTRUSTED` (`UntrustedMemoryQuarantined`). Deferred full provenance schema/UX/expiry to Phase 2 `F15` in `docs/phase1_deferred.md`. | `tests/security/test_n4_memory_taint_audit.py`: `3 passed` (`0.36s`) |
| **F14** | `aef78e1a` | Created `tests/security/test_never_list.py` covering `N1`–`N8` (`test_N<k>_*`) + PRD meta-test parsing `docs/JARVIS_PRD.md`, asserting block + F11 Merkle audit + N7 zero secret leaks (`_fake_secret()` runtime concatenation). Strict `xfail` used only for deferred Phase 3 (`N3`) and Phase 4 (`N8`). | `tests/security/test_never_list.py`: `7 passed, 2 xfailed` (`0.86s` in full suite) |

---

## 3. Legacy Cloud Test Files Tagged (`A3` / `N6`)

All 8 files below received `@pytest.mark.usefixtures("cloud_safe_synthetic_prompts")` (from `tests/conftest.py`) solely so legacy synthetic cloud test prompts carry explicit `cloud_safe` classification; **no behavioral assertions were weakened**, and dedicated untagged-payload block+audit tests pass for every cloud path in `tests/security/test_n6_local_only_cloud_block.py`:

1. `tests/engine/test_cloud.py`
2. `tests/engine/test_cloud_atlascloud.py`
3. `tests/engine/test_cloud_extended.py`
4. `tests/engine/test_cloud_minimax.py`
5. `tests/engine/test_cloud_stream_full.py`
6. `tests/engine/test_structured_output.py`
7. `tests/server/test_cloud_router.py`
8. `tests/cli/test_cli_picker_integration.py` (method `TestChatPickerIntegration.test_cloud_chat_never_receives_ollama_runtime_kwargs` — caught by the full-suite baseline diff)

---

## 4. Measured SLAs & Verification Metrics

### Full-Suite Regression Gate vs `9d80ed54` Baseline
- **Baseline (`9d80ed54`):** `9947 passed, 168 failed, 281 skipped` (`10396 total`)
- **Final Phase 1 Run (`d43d6f01`/`aef78e1a` state):** `10010 passed, 167 failed, 281 skipped, 2 xfailed` (`10460 total` in `548.95s` / `9m08s`)
- **Diff (`scratch/diff_junit.py`):** `baseline_hits_in_run=167`, **`new_failures=0`** (`tests.agents.test_trace_recording::test_executor_records_trace` from the 168-ID baseline passed in this run).

### Runtime Security SLA Measurements
- **Approval TTL (`F10`):** `DEFAULT_APPROVAL_TTL_SECONDS = 900` (15 minutes), single-use cryptographic action+param SHA-256 binding.
- **Kill Switch Halt SLA (`F12`):** PRD/test target `<= 2.0s` enforced across cooperative tool cancellation, `RLMRepl` IPC abort, `AgentManager`, scheduler, and HTTP routes (`test_f12_kill_switch.py`: `20 passed` in `5.33s`); local `KillSwitch.engage()` durable write latency measured `62.11 ms`.
- **Merkle Audit Throughput (`F11`):** Avg append latency `9.92 ms/event` across 50 SQLite Merkle-chained events; `verify_chain()` across 50 records measured `1.78 ms` (`chain_ok=True`).
- **Pre-Yield Streaming Redactor Overhead (`A4` / `N7`):** Bounded rolling window `_window = 128` chars (+ `_max_extra = 128` chars delimiter tail); measured `0.0022 ms/chunk` across 1,000 chunks (128-char bounded tail latency until EOF flush).

---

## 5. Known Limitations, Baseline Failures & Residual Risks

1. **Retired `*_post_hoc` Streaming Alert Modes (`A4` / `N7`):**
   - `GuardrailsEngine.stream()`, `stream_full()`, and `cloud_router.stream_cloud()` now redact **pre-yield** (`stream_pre_yield`, `stream_full_pre_yield`, `cloud_stream_pre_yield`). Legacy `*_post_hoc` mode strings in older callers/reports are retired/meaningless and all 7 legacy tests in `tests/security/test_guardrails.py` were updated to expect pre-yield redaction.
2. **Pre-Existing Baseline Failures Touching Security Tests (Unchanged from `9d80ed54`):**
   - `tests/security/test_data_boundary_audit.py` (**3 failures**): vendor model name classification assertions for `deepseek-r1:7b`, `google/gemma-3-4b-it`, and `openai/gpt-oss-20b`.
   - `tests/security/test_file_permissions.py` (**5 failures**): Windows chmod/POSIX file-mode (`700`/`600`) permission assertions.
   - `tests/security/test_subprocess_sandbox.py` (**7 failures**): POSIX `TestRunSandboxed` & `TestKillProcessTree` subprocess sandbox tests failing on Windows.
   - Note also pre-existing test-order sensitivity outside alphabetical order: running `tests/cli/test_serve_single_build.py` before `tests/agents/test_executor_error_detail.py` triggers an `importlib.reload(openjarvis.agents.errors)` identity mismatch (`2` failures); standard alphabetical order (`tests/agents` before `tests/cli`) passes both.
3. **N3 & N8 Deferred to Phases 3 & 4:**
   - `test_N3_unverified_resume_claims_blocked` (career master record faithfulness gate, `F20`–`F21`) and `test_N8_interview_ready_requires_explain_it_check` (DefenseCheck gate, `F22`) remain strict `xfail` until Phases 3 and 4 land.
4. **N4 Full Provenance & Pending-Suggestion UX (`F15`):**
   - Phase 1 blocks unapproved external/tainted memory writes fail-closed and quarantines auto-extracted external facts under `TRUST_UNTRUSTED`, while full provenance metadata (`source_type`, `confidence`, `expires_at`, `confirmed_by`) and the pending-suggestion review queue/UI remain scheduled for Phase 2 (`F15`, see [docs/phase1_deferred.md](../phase1_deferred.md)).
5. **Direct `tool.execute()` Usage & Credential Patterns (Residual Risks):**
   - **Direct `tool.execute()`:** Confirmation-gated `N1` checks live at `ToolExecutor.execute()`, so unit tests calling `tool.execute()` directly intentionally bypass confirmation. An audit of `agents/`, `mcp/server.py`, `server/`, and `cli/` verified agent loops and MCP `tools/call` route through `ToolExecutor`; future callers must continue using `ToolExecutor` rather than invoking destructive tools directly.
   - **Regex-Based N7 Redaction:** Secrets matching fixed formats (e.g., AWS Access Key IDs strictly `AKIA` + 16 `[0-9A-Z]` chars) or novel proprietary token formats without matching key names/patterns rely on `_SECRET_TEXT_PATTERNS` + `_SENSITIVE_KEY_TOKENS`; keeping custom secret prefixes registered or key-named reduces residual leakage risk.
   - **Static Scanner Boundary (`data_boundary_audit.py`) vs Runtime (`enforce_cloud_egress`):** `jarvis scan` static vendor-name classification (`test_data_boundary_audit.py`) still carries the 3 pre-existing vendor-name failures; runtime cloud calls enforce fail-closed egress independently in `security/boundary.py`.
   - **Network/Interactive CLI UX (`N6`):** Because unclassified data unconditionally fails closed as `local_only`, interactive CLI cloud chat prompts without explicit classification are blocked until tagged; any intentional cloud feature added in Phases 2–6 must explicitly classify sanitized non-sensitive payloads (`shareable` / `cloud_safe`) at its boundary.
