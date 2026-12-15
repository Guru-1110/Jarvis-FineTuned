# Phase 6 Closeout Report (`F27`–`F30`: Discovery, GitHub, Tutor, Semantic Search, Automations, Hygiene & Security Demo)

## Windows import follow-up after PR #22 · 2026-12-15

The approved Guard 1 exception covers incidental registrations on bare tools
and learning imports. CLI and server entry points load agents explicitly.
Fresh processes registered the same 22 agents after explicit import. The tools
registry contained 64 tools and learning initialization registered 7 learners
and 2 router policies without loading the OpenAI SDK.

All 5 import checks, 9 Never-list checks and the offline smoke flow passed.
The frontend passed 126 tests, TypeScript and Vite compilation. Ruff passed.
Existing timeout limits and the baseline failure list remain unchanged.

> **Date:** 2026-12-14  
> **Branch:** `phase-6-completion` (stacked on `phase-5-email-calendar`; includes pre-merge fixes `16246830` & `b8e3501a`)  
> **PRD Reference:** [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (`§4 N1–N8`, `§5`, `§6.5`, `§13`), [`UPGRADE_PLAN.md`](../../UPGRADE_PLAN.md) (`§2 F10`, `§3`, `§4`), [`PHASE6_PLAN.md`](PHASE6_PLAN.md)

---

## 1. Executive Summary

Phase 6 completed **`F27`–`F30`** plus two pre-merge stabilization fixes (`16246830` and `b8e3501a`), bringing all planned Python upgrade phases (`F1`–`F30` across Phases 0–6) and privacy safe-default fixes (`FIX-1`–`FIX-6`) to implementation and verification completeness on `phase-6-completion`:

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
| **Pre-Merge Fix 1** | `16246830` (`2 files`, `+74/-10`) | **Clock Isolation & Relative Dates in F19/F24 Tests:** Product code (`career/tracker.py`, `career/programs.py`, `scheduler/scheduler.py`) was verified **not at fault** (`TaskScheduler.create_deadline_task` intentionally omits reminders earlier than `created_dt`). Froze module `datetime.now` via `_freeze_utc_now` and replaced hardcoded `2026-12-20`/`22`/`25` route literals with relative future dates in [`tests/career/test_f19_opportunity_tracker.py`](../../tests/career/test_f19_opportunity_tracker.py) and [`tests/career/test_f24_programs_weekly_review.py`](../../tests/career/test_f24_programs_weekly_review.py). | `test_f19_`: **`4/4 passed`**; `test_f24_`: **`2/2 passed`** |
| **Pre-Merge Fix 2** | `b8e3501a` (`2 files`, `+194/-1`) | **Windows Atomic-Replace Retry in `LocalFactStore._flush`:** Added `_replace_with_retry` (`_WINDOWS_REPLACE_MAX_ATTEMPTS = 10`, `0.005s`–`0.1s` bounded exponential+jittered backoff via `SystemRandom`) in [`src/openjarvis/memory/store.py`](../../src/openjarvis/memory/store.py) around `os.replace` for transient Windows `PermissionError` (`WinError 5`/`32`, `EACCES`) from unguarded readers (`__init__`, `list`, `count`) or AV/indexer locks, plus 4 mock unit tests in [`tests/memory/test_fact_store.py`](../../tests/memory/test_fact_store.py). | `test_fact_store.py`: **`36/36 passed`** (`30/30` multiprocess stress passes) |

---

## 3. Verification Results (Phase 6 Closeout Pass — 2026-12-14 on `b8e3501a`)

### Executed & Verified
- **PRD Never-List Hard Gate (`tests/security/test_never_list.py`):**
  - `uv run pytest tests/security/test_never_list.py -q --junitxml=...` + `check_junit_baseline.py --strict --expected-passed 9`
  - **Result:** **`9 passed, 0 failed, 0 skipped, 0 xfailed`** (exit `0`, `12.90s`).
- **Full Pytest Suite vs `9d80ed54` Baseline (`tests/baseline_failures.txt`, 168 entries):**
  - Command: `uv run pytest -q --tb=line --junitxml=...` + `uv run python scripts/ci/check_junit_baseline.py --junit ... --baseline tests/baseline_failures.txt`
  - **Exact Counts:** **`total=10568, passed=10119, failed=168, skipped=281, xfailed=0`** (`1274.41s` / `0:21:14`, exit `1`).
  - **Baseline Diff:** `baseline_hits_in_run = 165` (`3` baseline items passed in this run: `tests.agents.test_manager.TestCheckpoints::test_checkpoint_retention_max_5`, `tests.agents.test_manager.TestCheckpoints::test_get_latest_checkpoint`, and `tests.agents.test_trace_recording::test_executor_records_trace`), **`new_failures = 3`** (all `3` are cold-import `subprocess.TimeoutExpired` on Windows):
    1. `tests.learning.routing.test_complexity.TestScoreComplexity::test_repeated_opening_word_does_not_block_scoring[first]` (`timeout=10`)
    2. `tests.learning.routing.test_complexity.TestScoreComplexity::test_repeated_opening_word_does_not_block_scoring[write]` (`timeout=10`) — isolated `tests/learning/routing/test_complexity.py` ran `2 failed, 44 passed in 34.86s`; timing check measured `import=11.172s` vs `score_complexity('first '*40000)=0.309s` and `score_complexity('write '*40000)=0.297s`.
    3. `tests.tools.test_tool_timeout.TestToolTimeout::test_timed_out_tool_does_not_delay_process_exit` (`timeout=3`) — failed `5/5` in isolated runs (`exit 1`), where cold subprocess import of `openjarvis.tools._stubs` (`tools/__init__.py` imports 40 `_BUILTIN_TOOL_MODULES`) took `~10.8–14.6s` (`14.560s` import vs `0.084s` exec, `14.644s` total, `15.593s` wall, `rc=0` in read-only diagnostic).
  - **Targeted Regression Counts Inside Full Run (`full-v2.junitxml`, all `0 failed, 0 skipped, 0 xfailed`):**
    - `test_f19_` (`test_f19_opportunity_tracker.py`): **`4/4 passed`**
    - `test_f24_` (`test_f24_programs_weekly_review.py`): **`2/2 passed`**
    - `test_fact_store` (`test_fact_store.py`): **`36/36 passed`** (plus **`30/30`** standalone stress passes on `test_multiprocess_instances_do_not_lose_writes`)
    - `test_f25_`: **`6/6 passed`**
    - `test_f26_`: **`3/3 passed`**
    - `test_f27_`: **`4/4 passed`**
    - `test_f28_`: **`4/4 passed`**
    - `test_f30_`: **`1/1 passed`**
    - `test_privacy_safe_defaults`: **`25/25 passed`**
    - `test_fix6_`: **`10/10 passed`**
    - `test_smoke_flow`: **`1/1 passed`**
    - `test_never_list`: **`9/9 passed`**
- **Frontend Suite, Bundle & Audit (`frontend/`):**
  - `npm test` (`vitest run`): **`25 test files passed (25), 126 tests passed (126)`** (`12.26s`).
  - `npx tsc --noEmit`: **`0` TypeScript errors** (exit `0`).
  - `npm run build` (`tsc -b && vite build`): exit `0`, **`3665` modules transformed** in **`1m 36s`** (emitted gitignored `src/openjarvis/server/static/` PWA bundle; restored tracked `frontend/tsconfig.tsbuildinfo` via `git checkout -- frontend/tsconfig.tsbuildinfo`).
  - `npm audit` / `npm audit --json` / `node scripts/check-audit.mjs`: exit `0`, **`0 vulnerabilities`** across **`660` deps** (`246 prod, 369 dev, 101 optional, 1 peer`).
- **Lint, Format & Static Security (`src/` & `tests/`):**
  - `uv run ruff check src/ tests/`: **`All checks passed!`** (exit `0`).
  - `uv run ruff format --check src/ tests/`: **`1510 files already formatted`** (exit `0`).
  - `uvx --from bandit==1.9.4 bandit -r src/openjarvis -lll -iii -f screen` (run at `7197981e`): exit `0`, **`No issues identified.`** (`175,936` LOC scanned, `0` `#nosec` skipped, `0` files skipped).

### Not Verified / Not Run in This Phase 6 Pass
- **Cargo / Native Rust Extension (`cargo build`, `openjarvis_rust`, `cargo test`, `cargo clippy`, `cargo-deny`):** **Not verified / not run** (`cargo` and `rustc` are not installed on this Windows host; `rust/Cargo.toml` and `frontend/src-tauri/Cargo.toml` exist, and missing `openjarvis_rust` leaves the `49` baseline `openjarvis_rust` pytest failures unchanged).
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
5. **Windows Cold-Import Subprocess Timeout Debt & Visual Demo Assets:**
   - Pre-merge commits `16246830` and `b8e3501a` resolved the `test_f19`/`test_f24` date failures and the `LocalFactStore._flush` Windows `PermissionError` race.
   - The `3` remaining new failures vs `9d80ed54` (`test_repeated_opening_word_does_not_block_scoring[first]`, `test_repeated_opening_word_does_not_block_scoring[write]` at `timeout=10`, and `test_timed_out_tool_does_not_delay_process_exit` at `timeout=3`) stem from cold Windows Python subprocess import times (`11.172s` and `~10.8–14.6s` vs `<0.31s` and `0.084s` runtime execution).
   - Visual screen captures in `docs/assets/` remain queued for local recording per [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md).
