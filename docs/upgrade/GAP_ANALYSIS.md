# Security Gap Analysis — Findings F1 to F6

**Date:** 22 Nov 2026
**Scope:** Verify the six security findings from `UPGRADE_PLAN.md` section 2 against the current codebase.
**Method:** Static code review only (no code executed, no servers started).
**Result:** All six findings confirmed. None are wrong or already fixed.

---

## F1 — Auto-approve lambda in `jarvis ask`

**Status:** Confirmed

**Files:**
- `src/openjarvis/cli/ask.py` line 443 — `confirm_callback=lambda prompt: True` in `ToolExecutor()` for the skill pipeline.
- `src/openjarvis/cli/ask.py` line 481 — `agent_kwargs["confirm_callback"] = lambda prompt: True` passed to the agent.

**What it does:**
Every tool call that declares `requires_confirmation=True` (including `shell_exec`, `git_commit`, `file_write`) is silently auto-approved without any user prompt. The interactive CLI session that should be asking the user rubber-stamps everything.

---

## F2 — Same auto-approve in server-managed agent routes (4 places)

**Status:** Confirmed

**Files (all in `src/openjarvis/server/agent_manager_routes.py`):**

| Line | Context |
|------|---------|
| 1034 | `DeepResearchAgent(… confirm_callback=lambda _prompt: True …)` — deep research SSE endpoint |
| 1323 | `ToolExecutor(… confirm_callback=lambda _prompt: True …)` — SSE chat streaming for managed agents |
| 1894 | `DeepResearchAgent(… confirm_callback=lambda _prompt: True …)` — iMessage daemon binding |
| 1977 | `DeepResearchAgent(… confirm_callback=lambda _prompt: True …)` — SendBlue channel binding |

**What it does:**
Every server-managed agent path auto-approves all tool calls, including shell execution. These paths are reachable over the HTTP API, so a remote caller can instruct the agent to run arbitrary shell commands and they will be approved without any human review.

---

## F3 — `agent ask --yes` defaults to ON

**Status:** Confirmed

**File:** `src/openjarvis/cli/agent_cmd.py` lines 824–852.

```python
@click.option(
    "--yes/--no-yes",
    "auto_approve",
    default=True,          # <-- unsafe default
    …
)
```

**What it does:**
When a user runs `jarvis agent ask <id> "do something"`, the `--yes` flag is on by default. Any tool call requiring confirmation (shell, git, file write) is auto-approved. The user must explicitly pass `--no-yes` to get confirmation prompts.

---

## F4 — Rust fast-path in `shell_exec` bypasses safeguards

**Status:** Confirmed

**Files:**
- `src/openjarvis/tools/shell_exec.py` lines 150–177 (Python wrapper)
- `rust/crates/openjarvis-tools/src/builtin/shell.rs` (Rust implementation)
- `rust/crates/openjarvis-python/src/tools.rs` lines 116–137 (PyO3 binding)

**Sub-findings (all confirmed):**

1. **Rust fast-path ignores sanitized environment.** The Rust `Command` (shell.rs lines 43–55) inherits the full parent environment. The carefully built `env` dict in the Python code (lines 137–148) is never passed to the Rust path.

2. **No timeout.** The Rust path calls `cmd.output()` with no timeout. The Python path uses `subprocess.run(… timeout=timeout …)` capped at 300 seconds.

3. **No output cap.** The Rust path returns the full output. The Python path truncates at 100 KB per stream.

4. **Python wrapper hardcodes success.** The Python wrapper (lines 155–164) always returns `success=True` and `returncode=0` regardless of the Rust-side exit code, because the PyO3 binding (tools.rs line 136) returns only the content string — the exit status is lost.

5. **`env_passthrough` unrestricted.** Lines 144–148: any environment variable name the model requests is passed through — no allowlist, no blocklist. The model can request `AWS_SECRET_ACCESS_KEY`, `OPENJARVIS_API_KEY`, etc.

---

## F5 — Default-open capability system and unrestricted file access

**Status:** Confirmed

**Files:**
- `src/openjarvis/core/config.py` lines 1422–1428 (`CapabilitiesConfig`)
- `src/openjarvis/core/config.py` line 1455 (`allowed_dirs`)
- `src/openjarvis/security/capabilities.py` lines 80–87, 144–146 (`CapabilityPolicy`)

**Sub-findings:**

1. **`enabled: bool = False`** (config.py line 1426) — the RBAC capability system is off by default.
2. **`default_deny: bool = False`** (config.py line 1428) — even when enabled, any agent with no explicit policy is allowed every capability.
3. **`allowed_dirs: List[str] = field(default_factory=list)`** (config.py line 1455) — empty list means file tools are unrestricted and can read/write anywhere on disk.

---

## F6 — No Host-header validation; API key optional on loopback

**Status:** Confirmed

**Files:**
- `src/openjarvis/server/app.py` lines 506–512 (middleware registration)
- `src/openjarvis/server/auth_middleware.py` line 49 (guard condition)
- `src/openjarvis/server/middleware.py` (security headers — no Host check)
- `src/openjarvis/cli/serve.py` lines 721–735 (API key lookup)

**Sub-findings:**

1. **No Host-header validation.** Searched all files in `src/openjarvis/server/` for `TrustedHost`, `host.*header`, `host.*valid`, `dns.*rebind`. Zero matches. Starlette provides `TrustedHostMiddleware` but it is not used.

2. **API key optional on loopback.** `serve.py` reads the key from env/config. If empty, the server starts on `127.0.0.1` without any auth. `app.py` line 506: `if api_key:` — when empty, `AuthMiddleware` is never added, so the API is completely unauthenticated.

3. **DNS-rebinding risk.** A malicious web page can make JavaScript requests to `http://localhost:PORT/v1/…` (or via DNS rebinding to `127.0.0.1`). Without Host-header validation and without an API key, the browser-sent request is fully accepted and can invoke agent tool calls.
