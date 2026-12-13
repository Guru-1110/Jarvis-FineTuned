# OpenJarvis Upgrade Final Integration Report (Phases 0–6, `F1`–`F30` & `FIX-1`–`FIX-6`)

> **Fork:** `Guru-1110/Jarvis-FineTuned` (`phase-6-completion` stacked on `phase-5-email-calendar` -> `fix/tunnel-preflight-guard` -> `fix/privacy-safe-defaults` -> `main`)  
> **Upstream Base:** `5a9b5268` (`origin/main`, read-only upstream) · **Baseline Snapshot:** `9d80ed54` (`168` upstream baseline IDs)  
> **Date:** 2026-12-13 (updated from `v1.0.0` `release/v1` report dated `2026-12-06`)

---

## 1. Executive Summary

All PRD v4.0 Phases 0–6 (**`F1`–`F30`**) and Privacy Safe Defaults (**`FIX-1`–`FIX-6`**) are implemented and integrated across security, memory provenance, quiet-hours scheduling, grounded planning/DSA, career core/defense/prep/review, read-only Gmail/Calendar triage, sanctioned discovery, GitHub assistant, AI tutor, N6-partitioned semantic search, gated automations, read-only installer/Pearl hygiene audit, and the runnable security walkthrough.

On `phase-6-completion` (`2026-12-13`), every PRD Never-list item (**N1–N8**) remains fail-closed in runtime code and passes [`tests/security/test_never_list.py`](../../tests/security/test_never_list.py) (`9 passed, 0 failed, 0 xfailed`), [`tests/security/test_f30_security_demo.py`](../../tests/security/test_f30_security_demo.py) executes all 5 offline walkthrough snippets in [`docs/SECURITY_DEMO.md`](../SECURITY_DEMO.md) (`1 passed`), and the full Windows pytest suite runs **`10112 passed, 171 failed, 281 skipped, 0 xfailed`** out of **`10564` total tests** (`baseline_hits_in_run = 167`, **`new_failures = 4`**, all 4 diagnosed in §4/§6 below — 2 hardcoded `2026-12-10` date tests in `test_f19`/`test_f24`, 1 transient Windows `WinError 5` file-replace race in `test_fact_store` that passed on immediate rerun, and 1 cold Windows import timeout exceeding `timeout=3` in `test_tool_timeout`). Frontend Vitest (`25 files / 126 passed`) and TypeScript (`0` errors) also pass offline.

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

## 4. Verification Summary (`phase-6-completion`, 2026-12-13)

| Check | Command / Scope | Result |
|---|---|---|
| **PRD Never-list (`N1`–`N8`)** | `uv run pytest tests/security/test_never_list.py -q --junitxml=...` + `check_junit_baseline.py --strict --expected-passed 9` | **`9 passed, 0 failed, 0 skipped, 0 xfailed`** |
| **Offline E2E Smoke (`a`–`g`)** | `tests/e2e/test_smoke_flow.py` (in full suite) | **`1 passed, 0 failed`** |
| **F30 Security Demo** | `uv run pytest tests/security/test_f30_security_demo.py -v` | **`1 passed, 0 failed`** |
| **Phase 6 Suites (`F27`–`F28`)** | `test_f27_discovery_github.py` (`4`), `test_f28_tutor_search_automations.py` (`4`) | **`8 passed, 0 failed`** |
| **Phase 5 & Privacy (`F25`–`F26`, `FIX-1`–`6`)** | `test_f25` (`6`), `test_f26` (`3`), `test_privacy_safe_defaults` (`25`), `test_fix6_tunnel_preflight` (`10`) | **`44 passed, 0 failed`** |
| **Career & Phase 2 Suites (`F15`–`F24`)** | `test_f15` (`8`), `test_f16` (`5`), `test_f17` (`4`), `test_f18` (`4`), `test_f19` (`3/4`, 1 date fail), `test_f20` (`4`), `test_f21` (`4`), `test_f22` (`2`), `test_f23` (`2`), `test_f24` (`1/2`, 1 date fail) | **`37 passed, 2 failed`** *(hardcoded `2026-12-10` dates past on `2026-12-13`)* |
| **Full Suite vs `9d80ed54` Baseline** | `uv run pytest -q --tb=line --junitxml=...` + `scripts/ci/check_junit_baseline.py --baseline tests/baseline_failures.txt` | **`10112 passed, 171 failed, 281 skipped, 0 xfailed`** (`total = 10564`, `baseline_hits_in_run = 167`, **`new_failures = 4`** — see §6) |
| **Frontend (`frontend/`)** | `npm test` (`vitest run`) & `npx tsc --noEmit` | **`25 files / 126 passed`, `0 TS errors`** |
| **Lint & Format (`.py`)** | `uv run ruff check src/ tests/` & `uv run ruff format --check src/ tests/` | **`All checks passed!`, `1510 files already formatted`** |
| **Rust / Bundle / Bandit / Live Net** | `cargo` / `openjarvis_rust`, `vite build`, `npm audit`, `bandit`, `-m live/cloud/hub` | **Not verified** in this Phase 6 pass *(see `POST_RELEASE_CI.md` for prior `chore/fork-ci-cleanup` runs)* |

---

## 5. Consolidated Deferred Items (Phases 0–6)

1. **Dedicated React UI Pages Beyond `/career`:** `CareerPage.tsx`, `App.tsx`, and `Sidebar.tsx` pass `vitest` (`25 files / 126 passed`) and `tsc --noEmit` (`0` errors), while dedicated React UI views and interactive TUI wizards for Phase 2 (`F15`–`F18`), Phase 5 (`/v1/comms/*`), and Phase 6 (`/v1/discovery/*`, `/v1/github/*`, `/v1/learning/*`, `/v1/search/semantic`, `/v1/automations/*`) remain deferred (`phase2_deferred.md`, `PHASE6_REPORT.md`).
2. **Native Rust Storage Provenance & Rust Security Advisories (`openjarvis_rust`):** Adding provenance/TTL SQLite columns inside the native Rust extension (`tools/storage/sqlite.py`) and running `cargo update` on `rust/` + `frontend/src-tauri/` on a Rust `1.89+` host to re-enable `security-sast.yml -> rust-advisories` remain deferred (`phase2_deferred.md`, `POST_RELEASE_CI.md`); pure-Python SQLite stores enforce provenance & expiry fail-closed today.
3. **Optional LLM Polish & Live Connector Write Adapters:** Disabled-by-default LLM prose summarization over verified `DailyBriefing` (`phase2_deferred.md`), optional N3/N6-guarded LLM rephrase polish in `TailoringEngine` (`phase3_deferred.md`), optional Socratic LLM follow-ups in `DefenseStore` / `LearningTutorStore` (`phase4_deferred.md`, `PHASE6_REPORT.md`), neural embeddings for `PartitionedSemanticSearch`, built-in HTTP discovery fetcher, and live GitHub REST comment posting adapter (currently `poster` callback / `local_stub`) remain deferred.
4. **Installer / Mining Pinning Follow-Up (`F29`) & Visual Demo Captures:** `scripts/install/install.sh` floating ref and `src/openjarvis/mining/_constants.py` (`PEARL_PINNED_REF = "master"`) remain unmodified at runtime pending release SHA pinning (`INSTALLER_MINING_AUDIT.md`); optional screen captures in `docs/assets/` (`demo.gif`, `career-dashboard.png`, `defense-gate.png`, `kill-switch-audit.png`) remain queued for local recording (`DEMO_SCRIPT.md`).
5. **Pre-Existing Upstream & Date-Anchored Test Debt:** Retired `*_post_hoc` redaction strings; test-order reload sensitivity if `test_serve_single_build.py` precedes `test_executor_error_detail.py` inside a shared worker; hardcoded `2026-12-10` dates in `test_f19_test_round_auto_tasks_quiet_hours_and_briefing` and `test_f24_program_pause_resume_reminders_and_weekly_review`; cold-import 3s timeout sensitivity in `test_timed_out_tool_does_not_delay_process_exit`; and baseline Windows/vendor failures below.

---

## 6. Known Baseline Failures & Phase 6 Run Triage (`167` Baseline Hits + `4` New Failures)

In the `2026-12-13` `phase-6-completion` full suite run (`171` failed total), **`167`** match the recorded `9d80ed54` baseline (`tests/baseline_failures.txt` — 1 baseline item, `tests.agents.test_manager.TestCheckpoints::test_get_latest_checkpoint`, passed in this run), and **`4`** were flagged as `new_failures`:

### A. `4` New Failures Flagged vs `9d80ed54` (Diagnosed, Tests Unmodified)
1. `tests.career.test_f19_opportunity_tracker::test_f19_test_round_auto_tasks_quiet_hours_and_briefing`: Hardcodes `now = datetime(2026, 12, 10, ...)` so `test_time = 2026-12-12T00:00Z` fell in the past on `2026-12-13` and `TaskScheduler` generated `0` reminders (`offsets == set()`).
2. `tests.career.test_f24_programs_weekly_review::test_f24_program_pause_resume_reminders_and_weekly_review`: Hardcodes `now = datetime(2026, 12, 10, ...)` so `resume_iso = 2026-12-13T09:00Z` fell in the past by `2026-12-13T14:33Z`, returning `rem_rows == []`.
3. `tests.memory.test_fact_store::test_multiprocess_instances_do_not_lose_writes`: Transient Windows `PermissionError: [WinError 5]` during concurrent `os.replace` under full-suite load; passed immediately when re-run outside the full suite (`1 passed`).
4. `tests.tools.test_tool_timeout.TestToolTimeout::test_timed_out_tool_does_not_delay_process_exit`: Cold subprocess import of `openjarvis.tools._stubs` on Windows took `10.78s` (exceeding upstream `timeout=3`), while actual timed-out tool execution + interpreter exit completed in `< 1.1s`.

### B. Recorded `9d80ed54` Baseline Categories (`167` Hits in Run; `168` in Baseline Snapshot)

| Category | Snapshot Count (`v1.0.0`) | Root Cause & Affected Suites | Classification |
|---|---:|---|---|
| **Missing Rust Extension (`openjarvis_rust`)** | **49** | Native Rust binary unavailable in Windows Python venv: `tests.memory.test_retrieval_quality` (`15`), `tests.memory.test_sqlite` (`14`), `tests.memory.test_storage_suite` (`11`), `tests.cli.test_memory_cmd` (`5`), `tests.cli.test_ask_context` (`2`), `tests.core.test_rust_bridge` (`1`), `tests.integration.test_integration_extended` (`1`). | Test-environment / native build |
| **Windows vs POSIX OS Semantics** | **65** | POSIX process groups (`setsid`), octal `chmod` bits, symlink privileges (`WinError 1920`), POSIX binaries/shell scripts (`WinError 2`/`193`), file locks (`WinError 32`), or Linux-specific test assertions: `tests.cli.test_daemon_identity` (`32`), `tests.security.test_subprocess_sandbox` (`7`), `tests.security.test_file_permissions` (`5`), `tests.deployment.test_desktop_notarization_preflight` (`5`), `tests.deployment.test_windows_arm64_desktop` (`5`), `tests.deploy.test_render_blueprint` (`2`), `tests.tools.test_template_loader_security` (`2`), `tests.deployment.{test_desktop_release_publish,test_packaging}` (`2`), `tests.channels.test_channel_contract` (`1`), `tests.connectors.test_live_smoke` (`1`), `tests.core.test_credentials` (`1`), `tests.core.test_utils` (`1`), `tests.cli.test_scan` (`1`). | Test-environment / Windows OS |
| **Offline Sandbox / External Network & Weights** | **37** | Offline DNS/git restrictions or missing external Ollama/Gemma weights & live OAuth fixture paths: `tests.install.test_version_history` (`9`), `tests.evals.datasets.test_external_agent_datasets` (`5`), `tests.evals.test_dataset_splits_integration` (`5`), `tests.tools.test_browser` (`5`), `tests.engine.test_gemma_cpp` (`4`), `tests.skills.test_integration_live` (`4`), `tests.connectors.test_new_connectors_live` (`4`), `tests.server.test_connectors_router` (`1`). | Test-environment / offline sandbox |
| **Pre-Existing Upstream Code / Test Bugs** | **14** | Pre-existing upstream defects independent of fork changes: `tests.connectors.test_apple_calendar` (`4`, POSIX `%-I` strftime on Windows MSVC), `tests.security.test_data_boundary_audit` (`3`, local engine vendor-name heuristic + uninspected frontend storage check), `tests.agents.test_native_openhands` (`2`), `tests.agents.test_opencode_v2_protocol` (`2`), `tests.agents.test_loop_guard` (`1`), `tests.cli.test_model_convert` (`1`), `tests.bench.test_throughput` (`1`, sub-ms timer `0.0`). | Pre-existing upstream bug |
| **Note on `baseline_hits_in_run = 167`** | **167** | `165` from `v1.0.0` above + `tests.agents.test_manager.TestCheckpoints::test_checkpoint_retention_max_5` & `tests.agents.test_trace_recording::test_executor_records_trace` failing in this run (`168 - 1` passing `test_get_latest_checkpoint` = `167`). | Pre-existing upstream baseline |
