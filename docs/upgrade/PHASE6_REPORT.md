# Phase 6 Closeout Report (`F27`–`F30`: Discovery, GitHub, Tutor, Semantic Search, Automations, Hygiene & Security Demo)

> **Date:** 2026-12-13  
> **Branch:** `phase-6-completion` (stacked on `phase-5-email-calendar`)  
> **PRD Reference:** [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (`§4 N1–N8`, `§5`, `§6.5`, `§13`), [`UPGRADE_PLAN.md`](../../UPGRADE_PLAN.md) (`§2 F10`, `§3`, `§4`), [`PHASE6_PLAN.md`](PHASE6_PLAN.md)

---

## 1. Executive Summary

Phase 6 completed **`F27`–`F30`**, bringing all planned Python upgrade phases (`F1`–`F30` across Phases 0–6) and privacy safe-default fixes (`FIX-1`–`FIX-6`) to implementation completeness on `phase-6-completion`:

- **`F27` (`6a029339`):** Sanctioned opportunity discovery (`DiscoveryStore`) gated by explicit `terms_acknowledged=True`, SSRF checks, and `robots.txt` rules plus sticky `N2` tainting and duplicate checks against `CareerTrackerStore`; and read-first GitHub assistant (`GitHubAssistant`) with sanitized triage, `path_guard`-bounded local repo inspection (`FIX-3`), and draft-only reply staging behind F10 single-use SHA-256 approvals (`N1`).
- **`F28` (`05e6d30b`):** Personalized study-path & Socratic AI tutor (`LearningTutorStore`), `N6`/`N7`-partitioned hybrid FTS5 + cosine semantic search (`PartitionedSemanticSearch`), F10/F12-gated automations (`AutomationManager`), plus built-in tools (`phase6_tools.py`), FastAPI endpoints (`phase6_routes.py`), and CLI groups (`phase6_cmd.py`).
- **`F29` (`f0a98e16`):** Read-only supply-chain and opt-in telemetry audit of `scripts/install/` and `src/openjarvis/mining/` documented in [`INSTALLER_MINING_AUDIT.md`](INSTALLER_MINING_AUDIT.md) with zero runtime modifications.
- **`F30` (`727412fd`):** Runnable offline security walkthrough in [`docs/SECURITY_DEMO.md`](../SECURITY_DEMO.md), automated markdown-snippet execution test [`tests/security/test_f30_security_demo.py`](../../tests/security/test_f30_security_demo.py), and fork [`README.md`](../../README.md) architecture/security documentation updates.

---

## 2. What Was Built (`F27`–`F30`)

| ID | Commit Hash | Scope & Key Files | Targeted Verification |
|---|---|---|---|
| **F27** | `6a029339` (`3 files`, `+1630`) | **Sanctioned Job Discovery & Read-First GitHub Assistant:** [`src/openjarvis/career/discovery.py`](../../src/openjarvis/career/discovery.py) (`DiscoveryStore`, `validate_source_url`, `parse_robots_rules`, `is_url_allowed_by_robots`, SQLite `discovery.db`, quarantine `pending_review`, manual `promote_to_tracker(..., user_confirmed=True)` never setting `"Applied"`), [`src/openjarvis/connectors/github_assistant.py`](../../src/openjarvis/connectors/github_assistant.py) (`GitHubAssistant`, `summarize_items` with `N2` taint + `sanitize_untrusted_text`, `create_comment_draft`, `queue_comment_approval`, `execute_approved_comment`, `inspect_workspace_repo` with `path_guard`), and [`tests/career/test_f27_discovery_github.py`](../../tests/career/test_f27_discovery_github.py). | `test_f27_discovery_github.py`: **`4 passed`** |
| **F28** | `05e6d30b` (`16 files`, `+2533/-8`) | **AI Tutor, N6 Semantic Search, Automations & Surfaces:** [`src/openjarvis/learning/tutor.py`](../../src/openjarvis/learning/tutor.py) (`LearningTutorStore`), [`src/openjarvis/connectors/semantic_search.py`](../../src/openjarvis/connectors/semantic_search.py) (`PartitionedSemanticSearch`, FTS5 + 128-dim BLAKE2b cosine scoring, `local_only`/`restricted`/`shareable` N6/N7 gates + `enforce_cloud_egress`), [`src/openjarvis/scheduler/automations.py`](../../src/openjarvis/scheduler/automations.py) (`AutomationManager` enforcing F12 `KillSwitch`, `N2` taint block, and F10 SHA-256 single-use approvals for external actions), [`src/openjarvis/tools/phase6_tools.py`](../../src/openjarvis/tools/phase6_tools.py) (`job_discover`, `semantic_search_local`), [`src/openjarvis/server/phase6_routes.py`](../../src/openjarvis/server/phase6_routes.py) (`/v1/discovery/*`, `/v1/github/*`, `/v1/learning/*`, `/v1/search/semantic`, `/v1/automations/*` with `HTTP 423`), [`src/openjarvis/cli/phase6_cmd.py`](../../src/openjarvis/cli/phase6_cmd.py) (`jarvis discover`, `github`, `tutor`, `search`, `automation`), capability/taint/tool/router registrations, circular-import safe guards (`connectors/_stubs.py`, `knowledge_search.py`, `knowledge_sql.py`, `scan_chunks.py`), and [`tests/learning/test_f28_tutor_search_automations.py`](../../tests/learning/test_f28_tutor_search_automations.py). | `test_f28_tutor_search_automations.py`: **`4 passed`** |
| **F29** | `f0a98e16` (`1 file`, `+51`) | **Read-Only Installer & Pearl Mining Audit:** [`docs/upgrade/INSTALLER_MINING_AUDIT.md`](INSTALLER_MINING_AUDIT.md) auditing `scripts/install/*.sh` (analytics opt-out default, uninstall path/marker guards, SHA-256 model pull staging) and `src/openjarvis/mining/{_constants.py,_install.py}` (documenting floating repo ref & `PEARL_PINNED_REF = "master"` pinning recommendations without altering runtime behavior). | Read-only audit; zero runtime edits |
| **F30** | `727412fd` (`3 files`, `+295/-8`) | **Runnable Security Demo & Final README:** [`docs/SECURITY_DEMO.md`](../SECURITY_DEMO.md) (5 offline Python snippets + pytest step covering `FIX-1`–`FIX-6`, `N2`, `F10`, `F12` `HTTP 423`, `N6`, and `F11` Merkle tamper detection), [`tests/security/test_f30_security_demo.py`](../../tests/security/test_f30_security_demo.py) executing all 5 markdown snippets offline (aligned `EmailTriageResult.injection_findings`, rule creation before kill switch engage, `security_events` table target, and deterministic SQLite connection close on Windows), and [`README.md`](../../README.md) updates. | `test_f30_security_demo.py`: **`1 passed`** |

---

## 3. Verification Results (Phase 6 Closeout Pass — 2026-12-13)

### Executed & Verified
- **PRD Never-List Hard Gate (`tests/security/test_never_list.py`):**
  - `uv run pytest tests/security/test_never_list.py -q --junitxml=...` + `check_junit_baseline.py --strict --expected-passed 9`
  - **Result:** **`9 passed, 0 failed, 0 skipped, 0 xfailed`** (exit `0`).
- **Targeted Phase 6 Suite (`test_f27_discovery_github.py`, `test_f28_tutor_search_automations.py`, `test_f30_security_demo.py`, `test_never_list.py`):**
  - **Result:** **`18 passed, 0 failed`** (`38.93s`).
- **Full Pytest Suite vs `9d80ed54` Baseline (`tests/baseline_failures.txt`):**
  - Command: `uv run pytest -q --tb=line --junitxml=...` + `uv run python scripts/ci/check_junit_baseline.py --junit ... --baseline tests/baseline_failures.txt`
  - **Exact Counts:** **`10112 passed, 171 failed, 281 skipped, 0 xfailed`** out of **`10564` total tests** (`1203.34s` / `20m03s`).
  - **Baseline Diff:** `baseline_hits_in_run = 167` (1 baseline item, `tests.agents.test_manager.TestCheckpoints::test_get_latest_checkpoint`, passed in this run), **`new_failures = 4`**:
    1. `tests.career.test_f19_opportunity_tracker::test_f19_test_round_auto_tasks_quiet_hours_and_briefing`: Hardcoded `now = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)` (`test_time = 2026-12-12T00:00Z`), so running on `2026-12-13` caused `TaskScheduler` to skip past-dated `1d`/`2h` reminders (`offsets == set()`). Also fails when run in isolation (`2026-12-13`); test file left unmodified per no-test-edit policy.
    2. `tests.career.test_f24_programs_weekly_review::test_f24_program_pause_resume_reminders_and_weekly_review`: Hardcoded `now = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)` (`resume_iso = 2026-12-13T09:00Z`), which became in the past at `2026-12-13T14:33Z`, yielding `rem_rows == []`. Also fails when run in isolation; left unmodified per no-test-edit policy.
    3. `tests.memory.test_fact_store::test_multiprocess_instances_do_not_lose_writes`: Transient Windows `PermissionError: [WinError 5]` during concurrent `os.replace` under full-suite load; passed immediately when re-run outside the full suite (`1 passed`).
    4. `tests.tools.test_tool_timeout.TestToolTimeout::test_timed_out_tool_does_not_delay_process_exit`: Cold subprocess import of `openjarvis.tools._stubs` on Windows took `10.78s` (exceeding the upstream test's hardcoded `timeout=3`), though actual timed-out tool execution + interpreter exit after import completed in `< 1.1s` (`11.799s` total in timed probe).
  - **Phase 5, Phase 6 & Privacy Regression Counts Inside Full Run:**
    - `test_f25_gmail_triage.py`: `6 passed`
    - `test_f26_calendar_conflicts.py`: `3 passed`
    - `test_f27_discovery_github.py`: `4 passed`
    - `test_f28_tutor_search_automations.py`: `4 passed`
    - `test_f30_security_demo.py`: `1 passed`
    - `test_privacy_safe_defaults.py`: `25 passed`
    - `test_fix6_tunnel_preflight.py`: `10 passed`
    - `test_smoke_flow.py`: `1 passed`
- **Frontend Suite (`frontend/`):**
  - `npm test` (`vitest run`): **`25 test files passed (25), 126 tests passed (126)`** (`12.26s`).
  - `npx tsc --noEmit`: **`0` TypeScript errors** (exit `0`).
- **Lint & Format (`src/` & `tests/`):**
  - `uv run ruff check src/ tests/`: **`All checks passed!`**
  - `uv run ruff format --check src/ tests/`: **`1510 files already formatted`**.

### Not Verified in This Phase 6 Pass
- **Native Rust Toolchain & Extension (`openjarvis_rust`, `cargo test`, `cargo clippy`, `cargo-deny`):** **Not verified** (`cargo` / native Windows Rust wheel not active in this session; leaves the `49` baseline `openjarvis_rust` pytest failures unchanged).
- **Frontend Production Bundle & npm Audit (`npm run build`, `npm audit`):** **Not verified** in this Phase 6 pass (last verified on `chore/fork-ci-cleanup` in [`POST_RELEASE_CI.md`](POST_RELEASE_CI.md)).
- **Bandit Static Security Scan & Lockfile Advisory Script:** **Not verified** in this Phase 6 pass (last verified in [`POST_RELEASE_CI.md`](POST_RELEASE_CI.md)).
- **Live External Services (`-m live`, `-m cloud`, `-m hub`, Gmail/Calendar/GitHub network APIs):** **Not verified** (all tests run offline using mocks and isolated temp stores).

---

## 4. Known Limits & Residual Risks

1. **Callback / Adapter Boundaries (`F27`–`F28`):**
   - `DiscoveryStore.fetch_and_ingest()` validates allowlist, terms, SSRF, and `robots.txt` locally and ingests via caller-supplied `items`, `fetcher`, or `robots_fetcher` callbacks (returns `[]` when neither `items` nor `fetcher` is provided; no automatic background crawler).
   - `GitHubAssistant.execute_approved_comment()` enforces F12, N2 taint, and F10 single-use SHA-256 approvals and calls a supplied `poster` callback or records `{"mode": "local_stub"}` (live GitHub REST write adapter is not wired by default).
   - `AutomationManager` stores and gates automation executions (`run_rule`) via F12/N2/F10 without spawning a separate background cron daemon (callers invoke via `TaskScheduler`, CLI, or `/v1/automations/*`).
2. **Deterministic Offline AI Tutor & Embeddings (`F28`):**
   - `LearningTutorStore` builds study paths from `DSAEngine` + `CareerTrackerStore` and scores Socratic drills deterministically via concept coverage without requiring an LLM.
   - `PartitionedSemanticSearch` combines SQLite FTS5 BM25 with deterministic pure-Python 128-dim BLAKE2b hashed n-gram cosine similarity; neural embedding backends are not enabled offline.
3. **Unmodified Installers & Mining Constants (`F29`):**
   - `scripts/install/install.sh` floating repo clone and `src/openjarvis/mining/_constants.py` (`PEARL_PINNED_REF = "master"`) remain unchanged at runtime per read-only audit scope; pinning immutable tags/SHAs is documented in [`INSTALLER_MINING_AUDIT.md`](INSTALLER_MINING_AUDIT.md).
4. **Frontend UI Coverage for Phase 5 & Phase 6:**
   - Phase 5 (`/v1/comms/*`) and Phase 6 (`/v1/discovery/*`, `/v1/github/*`, `/v1/learning/*`, `/v1/search/semantic`, `/v1/automations/*`) are exposed via CLI and FastAPI routes; dedicated React UI pages beyond `/career` remain deferred.
5. **Pre-Existing & Date-Anchored Test Debt:**
   - `test_f19_test_round_auto_tasks_quiet_hours_and_briefing` and `test_f24_program_pause_resume_reminders_and_weekly_review` still use hardcoded `2026-12-10` dates (unlike `test_smoke_flow.py`), and `test_timed_out_tool_does_not_delay_process_exit` uses a 3-second subprocess timeout that cold Windows imports of `openjarvis.tools._stubs` now exceed (`10.78s`).
   - Visual screen captures in `docs/assets/` remain queued for local recording per [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md).
