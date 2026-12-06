# Phase 3 Closeout Report (`F19`–`F21` & `N3`)

> **Date:** 2026-12-06
> **Branch:** `phase-3` (base `main` at `902090a5`, implementation head `76b59c36`)
> **PRD Reference:** [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (`§4 N3`, `§6.2`, `§6.3`, `§14`)

---

## 1. Executive Summary

Phase 3 delivered Career Core MVP features **`F19`–`F21`** inside additive package `src/openjarvis/career/`, wired them into built-in agent tools, FastAPI `/v1/career/*` endpoints, the `jarvis career` CLI, and the React UI (`CareerPage.tsx`), and **legitimately resolved `N3`** (`test_N3_unverified_resume_claims_blocked` promoted from strict `xfail` to a passing real-path test).

All Phase 0–2 invariants held cleanly, **`tests/security/test_never_list.py` now stands at `8 passed, 1 xfailed`** (only Phase 4 `N8` remains strict `xfail`), and the full repository pytest suite passed with **zero regressions (`new_failures=0`)** against the `9d80ed54` baseline.

Phase 3 is ready for **Gate 3 review** before Phase 4 (`F22`–`F24`).

---

## 2. What Was Built (`F19`–`F21`)

| ID | Commit | Scope & Key Modules | Verification (Final Full Suite on `76b59c36`) |
|---|---|---|---|
| **F19** | `3249036e` (`11 files`, `+2108`) | **Opportunity & Test/Round Tracker:** `CareerTrackerStore` (`career/tracker.py`, SQLite + FTS5) with 13-stage pipeline (`Discovered`..`Closed`), manual-only `Applied` guard (`actor="user"` + `user_confirmed=True`) + F11 audit, normalized duplicate warnings on `(company, role)` and `link`, child `TestRound` records, auto-created F16 tasks & quiet-hours `7d`/`1d`/`2h` reminders (`source_type="opportunity"` / `"test_round"` visible in F17 briefing), built-in tools (`tools/career_tools.py`, `DEFAULT_TOOL_CAPABILITIES`, `security/taint.py`), `jarvis career` CLI (`cli/career_cmd.py`), and `/v1/career/*` routes (`server/career_routes.py`). | `test_f19_opportunity_tracker.py`: `4 passed`; `test_capabilities.py`: `44 passed, 44 skipped`; `test_f13_untrusted_capability_separation.py`: `25 passed` |
| **F20** | `18e90541` (`6 files`, `+2407`) | **Master Resume Store & Untrusted JD Match/Gap Analyzer:** `MasterResumeStore` (`career/master_resume.py`) with 3 base variants (`sde_fullstack`, `ai_ml`, `java_backend`), `CompanyFormatNote` (Honeywell layout), user-confirmed `verified=True` enforcement, and `JDAnalyzer` (`career/jd_analyzer.py`) ingesting paste/SSRF-validated URL/PDF while unconditionally marking runs TAINTED (`N2`) and neutralizing prompt-injection lines; `strong`/`partial`/`missing` breakdown with separated `honest_match_score` vs `keyword_score`, and reversible `strip_pii_for_cloud()`/`restore_pii_locally()` enforcing N6 `enforce_cloud_egress`. | `test_f20_master_resume_jd.py`: `4 passed` |
| **F21** | `76b59c36` (`11 files`, `+2886/-16`) | **Truthful Tailoring Diff, `N3` Faithfulness Gate & ATS Export:** `TailoringEngine` (`career/tailoring.py`) selecting/reordering/conservatively rephrasing verified items with per-change diffs + accept/reject + grounded companion drafts (`cover_letter`, `recruiter_message`, `follow_up`); independent fail-closed `verify_faithfulness()` (`career/faithfulness.py`) blocking fabricated employers, titles, dates, metrics, or skills with F11 Merkle audit logs; zero-dependency single-column 1-page `ATSExporter` (`career/exporter.py`) writing OpenXML `.docx` (0 tables) and PDF 1.4 (`/Count 1`) + SHA-256 immutable `ResumeVersion` + `CareerPage.tsx`; removed `xfail` on `N3` in `test_never_list.py` (`allowed_xfail = {"N8"}`). | `test_f21_tailoring_faithfulness_export.py`: `4 passed`; `test_never_list.py`: `8 passed, 1 xfailed` |

---

## 3. Full Verification & Security Gate (Evaluated on Commit `76b59c36`)

- **Full Pytest Suite vs `9d80ed54` Baseline (`task-4450`):**
  - **Result:** `10051 passed, 165 failed, 281 skipped, 1 xfailed` out of `10498` tests in `640.64s` (`10m40s`).
  - **Baseline Diff (`diff_junit.py`):** `baseline_hits_in_run=165`, **`new_failures=0`** (vs `9d80ed54` baseline `168` pre-existing failures).
- **Never-List Adversarial Suite (`tests/security/test_never_list.py`):**
  - `8 passed, 1 xfailed` (`N1`–`N7` + meta-test enforced; only Phase 4 `N8` remains strict `xfail`).
- **Lint & Format Hygiene:**
  - `uv run ruff check` & `uv run ruff format --check` passed on all `19` changed `.py` files (`0` errors).
- **Secret Scan:**
  - Diff grep scan across commits `902090a5..76b59c36` found `0` exposed secret literals.

---

## 4. Residual Risks & Deferred Items

1. **Frontend TypeScript/Vitest Offline Verification (`frontend/`):** `CareerPage.tsx`, `App.tsx`, and `Sidebar.tsx` were added in strict TypeScript alignment, but `frontend/node_modules` is absent in this offline environment (`npm`/`tsc`/`vitest` deferred — tracked in [phase3_deferred.md](phase3_deferred.md)).
2. **Pre-Existing Baseline Failures:** Unchanged Windows native `openjarvis_rust` (`tests/memory/test_sqlite.py`, `test_storage_suite.py`) and Windows POSIX permission/sandbox baseline failures (`165` hits in baseline; `new_failures=0`).
3. **Future Phase Integrations (`F22`–`F30`):** Phase 4 `DefenseCheck` (`N8`), company prep kits, and Programs tracker build cleanly on `MasterResumeStore` & `TestRound`.
