# Phase 2 Closeout Report (`F15`–`F18`)

> **Date:** 2026-12-06
> **Branch:** `phase-2` (base `main` at `403cc2fb`, implementation head `a9b47237`)
> **PRD Reference:** [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (`§6.2`, `§6.4`, `§6.5`, `§7`, `§13`; carried-over `N4` from `docs/phase1_deferred.md`)

---

## 1. Executive Summary

Phase 2 delivered features **`F15`–`F18`** on top of the merged Phase 1 security baseline, resolved the remaining `N4` provenance/pending-review UX work from [docs/phase1_deferred.md](../phase1_deferred.md), preserved **all Phase 1 security invariants** (`tests/security/test_never_list.py`: `7 passed, 2 strict xfail` for Phase 3 `N3` / Phase 4 `N8`), and passed the full repository pytest suite with **zero regressions (`new_failures=0`)** against the saved 168-ID baseline from `9d80ed54`.

Phase 2 is ready for **Gate 2 review** before branching Phase 3 (`F19`–`F21`).

---

## 2. What Was Built (`F15`–`F18`)

| ID | Commits | Summary & Key Modules | Verification (from Final Full Suite) |
|---|---|---|---|
| **F15** | `c4fb36a9` (`14 files`, `+2228/-85`) | **Memory Provenance, Expiry & N4 Review UX:** Added `source_type`, `confidence`, `expires_at`, `confirmed_by`, `is_expired()`, expiry recall fail-closed filtering & `prune_expired()` in `memory/store.py`, `memory/service.py`, `memory/extractor.py`, and `tools/storage/context.py`; created SQLite `PendingMemoryStore` (`memory/pending.py`); added non-mutating `action="suggest"` in `tools/memory_manage.py` & `security/taint.py` + provenance metadata in `tools/storage_tools.py`; added `jarvis memory review`/`prune` CLI (`cli/memory_cmd.py`) and `/v1/memory/{facts,pending,pending/{id}/decision,prune}` routes (`server/api_routes.py`, F11 audited & F12 `423` gated). | `test_f15_memory_provenance.py`: `8 passed` (`0.98s`); `test_fact_store.py`: `32 passed`; `test_fact_extractor.py`: `12 passed`; `test_memory_service.py`: `22 passed`; `test_context.py`: `32 passed`; `test_n4_memory_taint_audit.py`: `3 passed` |
| **F16** | `fc7526c2`, `a9b47237` (`10 files`, `+1613/-16`) | **Tasks with Deadlines/Recurrence & Quiet-Hours Reminders:** Added `todo_tasks` and deduplicated `task_reminders` tables (`7d`/`1d`/`2h` offsets) in `scheduler/store.py`; added `TaskItem`, `TaskReminder`, `QuietHoursConfig` (default `22:00`–`07:00`, overnight-safe + timezone-aware deferral unless `urgent=True`), `advance_deadline()` (`daily`, `weekly`, `every N days`, `interval:`, `cron:`), F12 kill-switch halt & F11 audit logging in `scheduler/scheduler.py` (re-entrant `RLock`); added `create_task`, `complete_task`, `list_tasks` in `scheduler/tools.py` + `DEFAULT_TOOL_CAPABILITIES` (`security/capabilities.py`); added `jarvis scheduler` subcommands (`cli/scheduler_cmd.py`) & `/v1/scheduler/*` routes (`server/scheduler_routes.py`, `server/api_routes.py`). | `test_f16_tasks_reminders.py`: `5 passed` (`0.53s`); `test_store.py`: `14 passed`; `test_scheduler.py`: `29 passed`; `test_tools.py`: `15 passed`; `test_digest_schedule.py`: `7 passed`; `test_capabilities.py`: `44 passed, 44 skipped` |
| **F17** | `24f2f5dd` (`6 files`, `+1520/-2`) | **Weekly Free-Slot Map, Today Planner, Grounded Briefing & Evening Check-in:** Created `PlannerStore` (`agents/planner.py`) with `FreeSlot` CRUD (`class_gap`, `evening`, `weekend`), duration-aware bin-packing `build_daily_plan()` fitting small tasks into short gaps, zero-fabrication `build_grounded_briefing()` enforcing non-empty `(source_type, source_id)` provenance across tasks/7d deadlines/tests/follow-ups/approvals/DSA revisions, and 2-min `evening_checkin()` rolling unfinished tasks forward without duplication; integrated `agents/morning_digest.py`, `/api/digest/{slots,plan,briefing,checkin}` (`server/digest_routes.py`), and `jarvis plan` CLI (`cli/plan_cmd.py`, `cli/__init__.py`). | `test_f17_planner_briefing.py`: `4 passed` (`0.72s`); `test_digest_store.py`: `4 passed`; `test_morning_digest.py`: `3 passed`; `test_digest_routes.py`: `5 passed`; `test_digest_cmd.py`: `25 passed` |
| **F18** | `1d3c08bc` (`8 files`, `+1448/-2`) | **DSA Revision Engine (`PRD §6.5`):** Created `DSAEngine` (`learning/dsa_engine.py`, exported in `learning/__init__.py`) logging `DSAProblem` (`platform`, `pattern`, `brute_force`, `final_idea`, `mistakes`, `time_minutes`, `solved_without_help`), `1/3/7/21`-day spaced re-solves (resets to Day 1 when solved with help; cancels duplicates), overdue roll-forward (`roll_forward_overdue()`/`get_due_revisions()`), weak-pattern ranking, timed debug drills (`start_debug_drill`/`finish_debug_drill`), weekly hint-free rate, `PlannerStore`/`jarvis plan` hook, `jarvis dsa` CLI (`cli/dsa_cmd.py`), and `/v1/dsa/*` routes (`server/dsa_routes.py`, `server/api_routes.py`). | `test_f18_dsa_engine.py`: `4 passed` (`0.43s`) |

---

## 3. Full Verification & Phase 1 Security Gate

- **Full Pytest Suite vs `9d80ed54` Baseline (`task-4151`, run on final code commit `a9b47237`):**
  - **Result:** `10036 passed, 165 failed, 281 skipped, 2 xfailed` out of `10484` tests in `485.71s` (`8m05s`).
  - **Baseline Diff (`diff_junit.py`):** `baseline_hits_in_run=165`, **`new_failures=0`** (vs baseline `9947 passed, 168 failed, 281 skipped` on `9d80ed54`; 3 baseline items passed in this run: `test_checkpoint_retention_max_5`, `test_get_latest_checkpoint`, `test_executor_records_trace`).
- **Never-List Adversarial Suite (`tests/security/test_never_list.py`):**
  - `7 passed, 2 xfailed` (`0.75s`), with `N3` (Phase 3) and `N8` (Phase 4) remaining strict `xfail`.
- **Lint & Secret Hygiene:**
  - `uv run ruff check` + `uv run ruff format --check` passed across all 31 touched Python files (`0` errors).
  - Secret-scanner grep across commits `403cc2fb..a9b47237` returned zero secret-shaped literals.

---

## 4. Known Limitations & Residual Risks

1. **Windows Native Extension (`openjarvis_rust`):** The pre-existing `SQLiteMemory` Rust-backend failures (`tests/memory/test_sqlite.py`, `test_storage_suite.py`, `test_memory_cmd.py` index/search/stats) remain unchanged from baseline; all Phase 2 stores (`pending_memories.db`, `scheduler.db`, `planner.db`, `dsa.db`) run on pure-Python `sqlite3` + WAL without requiring Rust compilation.
2. **Pre-Existing Baseline Failures in `tests/security/`:** `test_data_boundary_audit.py` (3), `test_file_permissions.py` (5 Windows chmod), and `test_subprocess_sandbox.py` (7 POSIX sandbox on Windows) remain unchanged from the `9d80ed54` baseline.
3. **Frontend / Interactive Wizard Scope:** Phase 2 shipped complete CLI commands (`jarvis memory review/prune`, `jarvis scheduler ...`, `jarvis plan ...`, `jarvis dsa ...`) and authenticated FastAPI JSON endpoints, while browser React UI views and full-screen interactive TUI wizards are documented in [phase2_deferred.md](phase2_deferred.md).
4. **Future Phase Integrations (`F19`–`F26`):** Opportunity `TestRound` records (Phase 3 `F19`) and Gmail/Calendar ingestion (Phase 5 `F25`–`F26`) will automatically plug into F16 (`source_type="test_round"`, `source_type="followup"`) and F17 (`build_grounded_briefing` / `build_daily_plan`) once built.
