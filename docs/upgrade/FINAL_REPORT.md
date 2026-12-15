# OpenJarvis Upgrade Final Integration Report (Phases 0–6, `F1`–`F30` & `FIX-1`–`FIX-6`)

> Follow-up after PR #22. Windows imports now defer optional dependencies.
> The historical results below predate the [follow-up checks](PHASE6_REPORT.md).

> **Fork:** `Guru-1110/Jarvis-FineTuned` (`phase-6-completion` stacked on `phase-5-email-calendar` -> `fix/tunnel-preflight-guard` -> `fix/privacy-safe-defaults` -> `main`)  
> **Upstream Base:** `5a9b5268` (`origin/main`, read-only upstream) · **Baseline Snapshot:** `9d80ed54` (`168` upstream baseline IDs)  
> **Date:** 2026-12-14 (updated from `v1.0.0` `release/v1` report dated `2026-12-06`; includes pre-merge fixes `16246830` & `b8e3501a`)

---

## 1. Executive Summary

All PRD v4.0 Phases 0–6 (**`F1`–`F30`**) and Privacy Safe Defaults (**`FIX-1`–`FIX-6`**) are implemented and integrated across security, memory provenance, quiet-hours scheduling, grounded planning/DSA, career core/defense/prep/review, read-only Gmail/Calendar triage, sanctioned discovery, GitHub assistant, AI tutor, N6-partitioned semantic search, gated automations, read-only installer/Pearl hygiene audit, and the runnable security walkthrough.

On `phase-6-completion` (`2026-12-14`, `b8e3501a`), every PRD Never-list item (**N1–N8**) remains fail-closed in runtime code and passes [`tests/security/test_never_list.py`](../../tests/security/test_never_list.py) (`9 passed, 0 failed, 0 skipped, 0 xfailed`, exit `0`), [`tests/security/test_f30_security_demo.py`](../../tests/security/test_f30_security_demo.py) executes all 5 offline walkthrough snippets in [`docs/SECURITY_DEMO.md`](../SECURITY_DEMO.md) (`1 passed`), and the full Windows pytest suite runs **`total=10568 passed=10119 failed=168 skipped=281 xfailed=0`** (`baseline_hits_in_run = 165`, **`new_failures = 3`**, all 3 cold-import `subprocess.TimeoutExpired` on Windows diagnosed in §4/§6 below after pre-merge fixes `16246830` resolved `test_f19`/`test_f24` to `4/4` & `2/2 passed` and `b8e3501a` resolved `LocalFactStore._flush` to `36/36 passed` + `30/30` stress passes). Frontend Vitest (`25 files / 126 passed`), TypeScript (`0` errors), Vite production build (`3665` modules in `1m 36s`), `npm audit` (`0 vulnerabilities` across `660` deps), Ruff (`All checks passed!`, `1510 files already formatted`), and Bandit `-lll -iii` (`No issues identified` across `175,936` LOC at `7197981e`) also pass offline; `cargo build` was not run (`cargo`/`rustc` not installed on this Windows host).

---

## 2. Shipped Features (`F1`–`F30` & `FIX-1`–`FIX-6`)

### Phase 0 — Critical Security Baseline (`3b288db5`)
- **F1:** Interactive confirmation in `jarvis ask` (deny without TTY; never auto-approve).
- **F2:** Server-managed agents deny confirmation-gated tools instead of `lambda: True`.
- **F3:** `jarvis agent ask --yes` defaults to `False`.
- **F4:** `shell_exec` Python-only path enforcing sanitized env, 300s timeout, 100 KB output cap, real exit code, and `env_passthrough` allowlist.
- **F5:** Default-deny `CapabilityPolicy` (`enabled=True`, `default_deny=True`) and single-workspace `allowed_dirs = ["."]` default.
- **F6:** Loopback `Host`-header validation (DNS-rebinding defense) and auto-provisioned API key on first `jarvis serve`.
- **F7–F9b:** AST-validated, subprocess-isolated REPL & `rlm_repl` worker (`_repl_worker.py`), explicit confirmation for `repl`/`code_interpreter`, analytics opt-out default, reload-stable `UnsafeCodeError`.

### Phase 1 — Security Core & Never-List Remediation (`403cc2fb`)
- **F10:** Approval Engine v2 — SHA-256 action+parameter hash binding, `900s` TTL, single-use tokens, metadata approval screen (`approval_store.py`, `server/approval_routes.py`).
- **F11:** Tamper-evident SHA-256 Merkle audit log (`security/audit.py`), fail-closed on write error, N7 secret redaction across audit records and `EventBus` alerts.
- **F12:** Global Kill Switch (`security/kill_switch.py`) — `<= 2.0s` halt, durable fail-closed state (`kill_switch.json`), HTTP `423` enforcement across server routes, CLI `jarvis killswitch` / `jarvis halt`.
- **F13:** Untrusted-content capability separation (`security/taint.py`) — sticky per-run `RunTaintState`, stripped model tool schemas & runtime blocking on send/write/shell/exec (`N2`).
- **F14 (`A1`–`A5`):** Adversarial Never-list test suite (`tests/security/test_never_list.py`) + direct enforcement closures for `N1`, `N4` (minimal), `N5`, `N6`, `N7`.

### Phase 2 — Memory Provenance, Scheduler, Planner & DSA (`902090a5`)
- **F15:** Full memory provenance (`source`, `source_type`, `confidence`, `expires_at`, `confirmed_by`), TTL expiry filtering & pruning, `TRUST_UNTRUSTED` quarantine + `PendingMemoryStore` review (`N4`), `jarvis memory review/prune`, `/v1/memory/pending*` (`8 passed`).
- **F16:** Deadline & recurring `todo_tasks` (`daily`/`weekly`/`every N days`/`cron:...`), automatic `7d`/`1d`/`2h` `task_reminders`, `QuietHoursConfig` deferral unless `urgent=True`, F12 halt & F11 audit, `DEFAULT_TOOL_CAPABILITIES` registration, `jarvis scheduler` CLI (`5 passed`).
- **F17:** `PlannerStore` (`agents/planner.py`) — weekly `FreeSlot` CRUD, duration-fitted `build_daily_plan()`, grounded `build_grounded_briefing()` (`(source_type, source_id)` links), 2-min `evening_checkin` rollover, `jarvis plan` CLI & `/api/digest/*` (`4 passed`).
- **F18:** `DSAEngine` (`learning/dsa_engine.py`) — `DSAProblem` logging, `1/3/7/21`-day spaced repetition (hinted failures reset cleanly to Day 1), overdue roll-forward, weak patterns, debug drills, weekly hint-free rate, `jarvis dsa` CLI & `/v1/dsa/*` (`4 passed`).

### Phase 3 — Career Core MVP (`fd136276`)
- **F19:** `CareerTrackerStore` (`career/tracker.py`) — SQLite+FTS5 store, 13-stage pipeline, duplicate detection, manual-only `Applied` guard (`actor="user", user_confirmed=True`), `TestRound` child records synced to F16 tasks/reminders & F17 briefings, `career_list`/`career_track` tools, `jarvis career` & `/v1/career/*` (`4 passed`).
- **F20:** `MasterResumeStore` & `JDAnalyzer` (`career/master_resume.py`, `career/jd_analyzer.py`) — 3 base variants (`sde_fullstack`, `ai_ml`, `java_backend`), `CompanyFormatNote`, user-confirmed `verified=True`, paste/SSRF-URL/PDF JD ingestion marking runs TAINTED (`N2`) & stripping injections, honest match/gap vs keyword scores, reversible `strip_pii_for_cloud()`/`restore_pii_locally()` (`N6`) (`4 passed`).
- **F21 (`N3`):** `TailoringEngine`, `verify_faithfulness()`, `ATSExporter` (`career/{tailoring,faithfulness,exporter}.py`) & `CareerPage.tsx` — select/reorder/rephrase diffs with accept/reject review, grounded companion drafts, independent fail-closed `N3` gate resolving `test_N3_unverified_resume_claims_blocked`, zero-dependency 1-page ATS `.docx`/`.pdf` export + SHA-256 `ResumeVersion` (`4 passed`).

### Phase 4 — Defense Mode, Prep Kits & Programs (`4b1613dc`)
- **F22 (`N8`):** `DefenseStore` (`career/defense.py`) — explain-it checks probing `overview`/`design_why`/`failure_mode`/`scaling`, fail-closed `mark_interview_ready()` & anti-self-grading (`DefenseRequiredError`), `"not defended yet"` resume annotations, `career_defense` tool, CLI & API, resolving `test_N8_interview_ready_requires_explain_it_check` (`2 passed` + Never-list `9 passed, 0 xfailed`).
- **F23:** `PrepKitStore` (`career/prep_kits.py`) — 1-page per-company prep sheets reusing `TestRound` sections/mode/syllabus links and `DSAEngine.weak_patterns()`, countdowns, SSRF/scheme-safe reference links, `render_one_page_markdown()`, CLI & API (`2 passed`).
- **F24:** `ProgramTrackerStore` & `build_weekly_review()` (`career/programs.py`) — fellowships/courses/hackathons tracking, mandatory pause reason + resume date with F16 reminder sync, grounded weekly review metrics & next-week adjustments, CLI, API & `CareerPage.tsx` panels (`2 passed`).

### Final Integration (`release/v1` — `v1.0.0`)
- **End-to-End Smoke Suite:** [`tests/e2e/test_smoke_flow.py`](../../tests/e2e/test_smoke_flow.py) (`1 passed`).
- **Fork Quick-Start & Security Docs:** [`README.md`](../../README.md) updated with Windows PowerShell setup, `config.toml` essentials, server & React UI launch commands, CLI cheat sheet (`career`, `plan`, `dsa`, `scheduler`, `memory`, `killswitch`), and Never-list N1–N8 summary.

### Privacy Safe Defaults & Tunnel Guard (`FIX-1`–`FIX-6`, `8aa9502d`..`752fc10b`)
- **FIX-1 (`8aa9502d`):** Removed `["."]` default from `SecurityConfig.allowed_dirs`; defaults to `$OPENJARVIS_WORKSPACE` or `<OPENJARVIS_HOME>/workspace` (`get_workspace_dirs()`), with `allowed_dirs = []` denying all path access unless `allow_unrestricted_paths = true`.
- **FIX-2 (`f13a4b33`):** CLI refuses startup from user profile or personal root directories (`~`, `Desktop`, `Documents`, `Downloads`, `OneDrive` roots) without `--allow-personal-cwd` or `OPENJARVIS_ALLOW_PERSONAL_CWD=1`.
- **FIX-3 (`cef395e3`):** Shared symlink/junction/`..`/case-aware `security/path_guard.py` wired across 13 tools (`file_read`, `file_write`, `memory_index`, `pdf_extract`, `git_*`, `audio_transcribe`, `apply_patch`, `db_query`, `browser_screenshot`, `shell_exec`), `/v1/memory/index`, filesystem connectors, and CLI commands.
- **FIX-4 (`e1d0120a`):** Enforced `allowed_dirs` on `ShellExecTool.working_dir` and detectable command path arguments (`detect_shell_outside_path()`), defaulting child `cwd` to workspace alongside `code:execute` default-deny.
- **FIX-5 (`8f2c7ddb`, `76ee4233`):** Removed silent `~/.openjarvis` creation from read-only `load_config()` and `_version_check.py`; `jarvis`, `init`, and `quickstart` require interactive confirmation, `--confirm-default-home`, or `OPENJARVIS_ACCEPT_DEFAULT_HOME=1` (`25 passed` in `test_privacy_safe_defaults.py`).
- **FIX-6 (`752fc10b`):** Added [`src/openjarvis/cli/tunnel_cmd.py`](../../src/openjarvis/cli/tunnel_cmd.py) failing closed unless `OPENJARVIS_API_KEY` or `[server.auth].api_key` is set and a non-personal absolute `allowed_dirs` workspace allowlist is active (`10 passed` in `test_fix6_tunnel_preflight.py`).

### Phase 5 — Read-Only Email Triage & Calendar Conflicts (`F25`–`F26`, `27e49623`..`28dbfd8d`)
- **F25 (`27e49623`):** Replaced `gmail.modify` with `gmail.readonly` in `connectors/oauth.py`, `channels/gmail.py`, and `connectors/gmail.py`; removed automatic `UNREAD` label mutation on poll; added `EmailTriageEngine` (`connectors/email_triage.py`) tainting runs (`N2`), stripping injections (`sanitize_untrusted_text`), staging candidate deadlines into `PendingMemoryStore` (`N4`), storing draft-only replies, and gating `email_send` behind F10 single-use SHA-256 approvals (`6 passed` in `test_f25_gmail_triage.py`).
- **F26 (`3cf31650`, `28dbfd8d`):** Switched default calendar scope to `calendar.readonly`; added `CalendarManager` (`connectors/calendar_sync.py`) detecting clashes across calendar events, `TestRound` interviews, `TodoTask` deadlines, and `PlannerStore` `FreeSlot`s; wired `/v1/comms/*`, `jarvis email`/`calendar`, `comms_tools`, and `ExecutePendingActionsTool` behind F10 + F12 (`HTTP 423`, `3 passed` in `test_f26_calendar_conflicts.py`).

### Phase 6 — Discovery, GitHub, Tutor, Semantic Search, Automations, Hygiene & Demo (`F27`–`F30`, `6a029339`..`727412fd`)
- **F27 (`6a029339`):** Added `DiscoveryStore` (`career/discovery.py`) requiring `terms_acknowledged=True`, `http`/`https` + `check_ssrf()`, `robots.txt` rules, `N2` tainting + sanitization, duplicate detection, and `pending_review` quarantine (`promote_to_tracker` never sets `"Applied"`); added `GitHubAssistant` (`connectors/github_assistant.py`) with sanitized triage, `path_guard` repo inspection, and F10/N2/F12-gated comment drafts (`4 passed` in `test_f27_discovery_github.py`).
- **F28 (`05e6d30b`):** Added `LearningTutorStore` (`learning/tutor.py`), `PartitionedSemanticSearch` (`connectors/semantic_search.py` — FTS5 + 128-dim BLAKE2b cosine + fail-closed `local_only`/`restricted`/`shareable` N6/N7 boundaries), `AutomationManager` (`scheduler/automations.py` — F12/N2/F10 gates), `phase6_tools.py`, `/v1/*` (`phase6_routes.py`), and `jarvis discover/github/tutor/search/automation` (`phase6_cmd.py`, `4 passed` in `test_f28_tutor_search_automations.py`).
- **F29 (`f0a98e16`):** Read-only audit of `scripts/install/*.sh` and `src/openjarvis/mining/{_constants.py,_install.py}` in [`INSTALLER_MINING_AUDIT.md`](INSTALLER_MINING_AUDIT.md) with zero runtime changes.
- **F30 (`727412fd`):** Added runnable 5-snippet offline security walkthrough [`docs/SECURITY_DEMO.md`](../SECURITY_DEMO.md), verified via [`tests/security/test_f30_security_demo.py`](../../tests/security/test_f30_security_demo.py) (`1 passed`), updated [`README.md`](../../README.md), and closed out in [`PHASE6_REPORT.md`](PHASE6_REPORT.md).
- **Pre-Merge Stabilization (`16246830`, `b8e3501a`):**
  - **`16246830` (`test(career): freeze clock and use relative dates in F19 and F24 tests`):** Verified product code (`career/tracker.py`, `career/programs.py`, `scheduler/scheduler.py`) was **not at fault** (`TaskScheduler.create_deadline_task` intentionally omits reminders earlier than `created_dt`); froze `datetime.now` via `_freeze_utc_now` and used relative future dates in `test_f19_opportunity_tracker.py` (`4/4 passed`) and `test_f24_programs_weekly_review.py` (`2/2 passed`).
  - **`b8e3501a` (`fix(memory): retry transient Windows PermissionError in LocalFactStore._flush`):** Added `_replace_with_retry` in [`src/openjarvis/memory/store.py`](../../src/openjarvis/memory/store.py) with bounded exponential+jittered backoff (`10` attempts, `0.005s`–`0.1s`) around `os.replace` on Windows (`WinError 5`/`32`, `EACCES`), plus 4 mock unit tests in [`tests/memory/test_fact_store.py`](../../tests/memory/test_fact_store.py) (`36/36 passed`; `30/30` multiprocess stress passes).

---

## 3. Enforced Invariants

1. **Single-Use Parameter-Bound Approvals (F10/N1):** Mutating/external tools, `email_send`, `calendar_*` writes, `github_comment`, and external `AutomationManager` rules require human approval bound via SHA-256 to `(tool/action, target, params)` with `900s` TTL; career `Applied` transitions, `PendingMemoryStore` promotions, discovery promotions, and defense passing verdicts require explicit `actor="user", user_confirmed=True`.
2. **Fail-Closed Merkle Audit Log (F11/N7):** Every sensitive approval, block, tailoring failure, defense check, N6 egress rejection, and kill-switch toggle appends a SHA-256 chained audit entry; writes fail closed on error and pre-strip secrets via `CredentialStripper` / `redact()`.
3. **Emergency Kill Switch (F12):** `KillSwitch.engage()` halts execution in `<= 2.0s`, persists durable state, blocks direct tool `.execute()`, Discovery/GitHub/Tutor/SemanticSearch/Automation operations, and returns HTTP `423` from `/v1/career/*`, `/v1/comms/*`, `/v1/discovery/*`, `/v1/github/*`, `/v1/learning/*`, `/v1/search/semantic`, `/v1/automations/*`, and `/v1/*` routes.
4. **Untrusted Capability Separation & Tainting (F13/N2):** JD ingestion, external URLs, emails (`EmailTriageEngine`), discovery feeds (`DiscoveryStore`), and GitHub triage (`GitHubAssistant`) taint `RunTaintState` and block send/write/shell/exec capabilities.
5. **Memory & Discovery Quarantine (F15/F25/F27/N4):** External memories and extracted email deadlines enter `TRUST_UNTRUSTED` / `PendingMemoryStore`, and discovered jobs enter `pending_review`, until accepted or edited by a human reviewer.
6. **Locked Policy, Workspace Isolation & Cloud Boundary (FIX-1..6 / N5 / N6 / N7):** `CapabilityPolicy` locks read-only against self-modification; `path_guard` restricts tools, `shell_exec`, and tunnels to explicit non-personal workspace directories; `local_only` data never egresses to cloud models across `CloudEngine`, `cloud_router`, or `PartitionedSemanticSearch`; `strip_pii_for_cloud()` strips phones, addresses, and secret tokens before cloud checks.
7. **Career Integrity & Readiness Gates (N3/N8):** Unverified resume claims cannot export (`FaithfulnessViolationError`); un-defended projects/skills cannot be marked interview-ready (`DefenseRequiredError`).

---

## 4. Verification Summary (`phase-6-completion`, 2026-12-14 on `b8e3501a`)

| Check | Command / Scope | Result |
|---|---|---|
| **PRD Never-list (`N1`–`N8`)** | `uv run pytest tests/security/test_never_list.py -q --junitxml=...` + `check_junit_baseline.py --strict --expected-passed 9` | **`9 passed, 0 failed, 0 skipped, 0 xfailed`** (exit `0`, `12.90s`) |
| **Offline E2E Smoke (`a`–`g`)** | `tests/e2e/test_smoke_flow.py` (in `full-v2.junitxml`) | **`1/1 passed`** |
| **F30 Security Demo** | `tests/security/test_f30_security_demo.py` (in `full-v2.junitxml`) | **`1/1 passed`** |
| **Phase 6 Suites (`F27`–`F28`)** | `test_f27_` (`4/4`), `test_f28_` (`4/4`) (in `full-v2.junitxml`) | **`8/8 passed`** |
| **Phase 5 & Privacy (`F25`–`F26`, `FIX-1`–`6`)** | `test_f25_` (`6/6`), `test_f26_` (`3/3`), `test_privacy_safe_defaults` (`25/25`), `test_fix6_` (`10/10`) (in `full-v2.junitxml`) | **`44/44 passed`** |
| **F19, F24 & Memory Store (`16246830`, `b8e3501a`)** | `test_f19_` (`4/4`), `test_f24_` (`2/2`), `test_fact_store` (`36/36` + `30/30` stress passes on `test_multiprocess_instances_do_not_lose_writes`) | **`42/42 passed`** (`0 failed, 0 skipped, 0 xfailed`) |
| **Full Suite vs `9d80ed54` Baseline** | `uv run pytest -q --tb=line --junitxml=...` + `scripts/ci/check_junit_baseline.py --baseline tests/baseline_failures.txt` | **`total=10568, passed=10119, failed=168, skipped=281, xfailed=0`** (`baseline_hits_in_run = 165`, **`new_failures = 3`** — see §6) |
| **Frontend Tests & Typecheck (`frontend/`)** | `npm test` (`vitest run`) & `npx tsc --noEmit` | **`25 files / 126 passed`, `0 TS errors`** |
| **Frontend Build & Dependency Audit (`frontend/`)** | `npm run build` (`tsc -b && vite build`) & `npm audit` / `node scripts/check-audit.mjs` | **Build exit `0`** (`3665` modules in `1m 36s`; restored `tsconfig.tsbuildinfo`), **`0 vulnerabilities`** across **`660` deps** |
| **Lint, Format & Bandit (`.py`)** | `uv run ruff check src/ tests/`, `uv run ruff format --check src/ tests/`, `uvx --from bandit==1.9.4 bandit -r src/openjarvis -lll -iii` (`7197981e`) | **`All checks passed!`**, **`1510 files already formatted`**, **`No issues identified.`** (`175,936` LOC scanned) |
| **Cargo / Rust & Live Net** | `cargo build` / `openjarvis_rust`, `-m live/cloud/hub` | **Not verified / not run** (`cargo` and `rustc` not installed on this Windows host; live external APIs offline) |

---

## 5. Consolidated Deferred Items (Phases 0–6)

1. **Dedicated React UI Pages Beyond `/career`:** `CareerPage.tsx`, `App.tsx`, and `Sidebar.tsx` pass `vitest` (`25 files / 126 passed`), `tsc --noEmit` (`0` errors), `vite build` (`3665` modules in `1m 36s`), and `npm audit` (`0 vulnerabilities` across `660` deps), while dedicated React UI views and interactive TUI wizards for Phase 2 (`F15`–`F18`), Phase 5 (`/v1/comms/*`), and Phase 6 (`/v1/discovery/*`, `/v1/github/*`, `/v1/learning/*`, `/v1/search/semantic`, `/v1/automations/*`) remain deferred (`phase2_deferred.md`, `PHASE6_REPORT.md`).
2. **Native Rust Storage Provenance, `cargo build` & Rust Security Advisories (`openjarvis_rust`):** Adding provenance/TTL SQLite columns inside the native Rust extension (`tools/storage/sqlite.py`), running `cargo build`, and running `cargo update` on `rust/` + `frontend/src-tauri/` on a Rust `1.89+` host to re-enable `security-sast.yml -> rust-advisories` remain deferred (`cargo` and `rustc` are not installed on this Windows host; pure-Python SQLite stores enforce provenance & expiry fail-closed today).
3. **Optional LLM Polish & Live Connector Write Adapters:** Disabled-by-default LLM prose summarization over verified `DailyBriefing` (`phase2_deferred.md`), optional N3/N6-guarded LLM rephrase polish in `TailoringEngine` (`phase3_deferred.md`), optional Socratic LLM follow-ups in `DefenseStore` / `LearningTutorStore` (`phase4_deferred.md`, `PHASE6_REPORT.md`), neural embeddings for `PartitionedSemanticSearch`, built-in HTTP discovery fetcher, and live GitHub REST comment posting adapter (currently `poster` callback / `local_stub`) remain deferred.
4. **Installer / Mining Pinning Follow-Up (`F29`) & Visual Demo Captures:** `scripts/install/install.sh` floating ref and `src/openjarvis/mining/_constants.py` (`PEARL_PINNED_REF = "master"`) remain unmodified at runtime pending release SHA pinning (`INSTALLER_MINING_AUDIT.md`); optional screen captures in `docs/assets/` (`demo.gif`, `career-dashboard.png`, `defense-gate.png`, `kill-switch-audit.png`) remain queued for local recording (`DEMO_SCRIPT.md`).
5. **Pre-Existing Upstream & Cold-Import Test Debt:** Retired `*_post_hoc` redaction strings; test-order reload sensitivity if `test_serve_single_build.py` precedes `test_executor_error_detail.py` inside a shared worker; cold-import `subprocess.TimeoutExpired` failures on Windows (`test_repeated_opening_word_does_not_block_scoring[first]`, `[write]` at `timeout=10`, and `test_timed_out_tool_does_not_delay_process_exit` at `timeout=3`); and baseline Windows/vendor failures below (while `16246830` & `b8e3501a` resolved the earlier F19/F24 date tests and `LocalFactStore._flush` Windows race).

---

## 6. Known Baseline Failures & Phase 6 Run Triage (`165` Baseline Hits + `3` New Failures)

In the `2026-12-14` `phase-6-completion` (`b8e3501a`) full suite run (`168` failed total), **`165`** match the recorded `9d80ed54` baseline (`tests/baseline_failures.txt` — `3` baseline items passed in this run: `tests.agents.test_manager.TestCheckpoints::test_checkpoint_retention_max_5`, `tests.agents.test_manager.TestCheckpoints::test_get_latest_checkpoint`, and `tests.agents.test_trace_recording::test_executor_records_trace`), and **`3`** were flagged as `new_failures`:

### A. `3` New Failures Flagged vs `9d80ed54` (All Cold-Import `subprocess.TimeoutExpired` on Windows)
*(Pre-merge fixes `16246830` and `b8e3501a` resolved the prior F19/F24 hardcoded-date failures (`4/4` & `2/2 passed`) and `LocalFactStore._flush` `WinError 5` race (`36/36 passed`; `30/30` stress passes).)*
1. `tests.learning.routing.test_complexity.TestScoreComplexity::test_repeated_opening_word_does_not_block_scoring[first]` (`timeout=10`)
2. `tests.learning.routing.test_complexity.TestScoreComplexity::test_repeated_opening_word_does_not_block_scoring[write]` (`timeout=10`) — isolated `tests/learning/routing/test_complexity.py` ran `2 failed, 44 passed in 34.86s`; timing check measured `import=11.172s`, `score_complexity('first '*40000)=0.309s`, `score_complexity('write '*40000)=0.297s`.
3. `tests.tools.test_tool_timeout.TestToolTimeout::test_timed_out_tool_does_not_delay_process_exit` (`timeout=3`) — failed `5/5` in isolated runs (`exit 1`), where cold subprocess import of `openjarvis.tools._stubs` (`tools/__init__.py` imports 40 `_BUILTIN_TOOL_MODULES`) took `~10.8–14.6s` (`14.560s` import vs `0.084s` exec, `14.644s` total, `15.593s` wall, `rc=0`).

### B. Recorded `9d80ed54` Baseline Categories (`165` Hits in Run; `168` in Baseline Snapshot)

| Category | Snapshot Count (`v1.0.0`) | Root Cause & Affected Suites | Classification |
|---|---:|---|---|
| **Missing Rust Extension (`openjarvis_rust`)** | **49** | Native Rust binary unavailable in Windows Python venv: `tests.memory.test_retrieval_quality` (`15`), `tests.memory.test_sqlite` (`14`), `tests.memory.test_storage_suite` (`11`), `tests.cli.test_memory_cmd` (`5`), `tests.cli.test_ask_context` (`2`), `tests.core.test_rust_bridge` (`1`), `tests.integration.test_integration_extended` (`1`). | Test-environment / native build |
| **Windows vs POSIX OS Semantics** | **65** | POSIX process groups (`setsid`), octal `chmod` bits, symlink privileges (`WinError 1920`), POSIX binaries/shell scripts (`WinError 2`/`193`), file locks (`WinError 32`), or Linux-specific test assertions: `tests.cli.test_daemon_identity` (`32`), `tests.security.test_subprocess_sandbox` (`7`), `tests.security.test_file_permissions` (`5`), `tests.deployment.test_desktop_notarization_preflight` (`5`), `tests.deployment.test_windows_arm64_desktop` (`5`), `tests.deploy.test_render_blueprint` (`2`), `tests.tools.test_template_loader_security` (`2`), `tests.deployment.{test_desktop_release_publish,test_packaging}` (`2`), `tests.channels.test_channel_contract` (`1`), `tests.connectors.test_live_smoke` (`1`), `tests.core.test_credentials` (`1`), `tests.core.test_utils` (`1`), `tests.cli.test_scan` (`1`). | Test-environment / Windows OS |
| **Offline Sandbox / External Network & Weights** | **37** | Offline DNS/git restrictions or missing external Ollama/Gemma weights & live OAuth fixture paths: `tests.install.test_version_history` (`9`), `tests.evals.datasets.test_external_agent_datasets` (`5`), `tests.evals.test_dataset_splits_integration` (`5`), `tests.tools.test_browser` (`5`), `tests.engine.test_gemma_cpp` (`4`), `tests.skills.test_integration_live` (`4`), `tests.connectors.test_new_connectors_live` (`4`), `tests.server.test_connectors_router` (`1`). | Test-environment / offline sandbox |
| **Pre-Existing Upstream Code / Test Bugs** | **14** | Pre-existing upstream defects independent of fork changes: `tests.connectors.test_apple_calendar` (`4`, POSIX `%-I` strftime on Windows MSVC), `tests.security.test_data_boundary_audit` (`3`, local engine vendor-name heuristic + uninspected frontend storage check), `tests.agents.test_native_openhands` (`2`), `tests.agents.test_opencode_v2_protocol` (`2`), `tests.agents.test_loop_guard` (`1`), `tests.cli.test_model_convert` (`1`), `tests.bench.test_throughput` (`1`, sub-ms timer `0.0`). | Pre-existing upstream bug |
| **Note on `baseline_hits_in_run = 165`** | **165** | Matches the `v1.0.0` breakdown above (`49 + 65 + 37 + 14 = 165`; all `3` passing baseline items — `test_checkpoint_retention_max_5`, `test_get_latest_checkpoint`, and `test_executor_records_trace` — passed in the `2026-12-14` run as well, leaving `168 - 3 = 165` baseline hits). | Pre-existing upstream baseline |
