# Phase 4 Deferred Items

> **Date:** 2026-12-06 (branch `phase-4`, commit `d6713152`)
> **Related Report:** [PHASE4_REPORT.md](PHASE4_REPORT.md)

---

## Non-Blocking Technical & UI Deferrals for Gate 4

1. **Frontend TypeScript / Vitest Verification (`frontend/src/pages/CareerPage.tsx`):**
   - `CareerPage.tsx` was extended cleanly with Interview Defense checks (`not defended yet` flag), Assessment Prep Kits, and Programs Tracker + Weekly Review panels using `apiFetch`.
   - `tsc --noEmit` and `vitest run` could not run offline because `frontend/node_modules` is absent and registry access is blocked in sandbox; run `npm install && npm run build && npm test` inside `frontend/` when Node dependencies are available.
2. **Optional Interactive LLM Coaching Layer in `DefenseStore` (`career/defense.py`):**
   - `DefenseStore` currently uses deterministic project/skill-specific adversarial probes (`overview`, `design_why`, `failure_mode`, `scaling`) with fail-closed user grading (`N8`).
   - An optional Socratic follow-up question generator routed via `N6` (`strip_pii_for_cloud()` + `enforce_cloud_egress()`) can layer atop `start_check()` later without altering `N8` human-pass requirements.
3. **`SQLiteMemory` Native Rust Extension Columns (`openjarvis_rust`):**
   - Pre-existing Windows native build gap carried from earlier phases (`tools/storage/sqlite.py`).
4. **Remaining PRD Roadmap (`PROGRESS.md` Phases 5–6):**
   - **Phase 5 (`F25`–`F26`):** Read-only Gmail ingestion replacing `gmail.modify`, categorization/pending suggestions (`N4`), draft-only replies (`N1` bound approval to send), and Calendar read/conflict detection + approved writes.
   - **Phase 6 (`F27`–`F30`):** Sanctioned job discovery (`F27`), semantic search/AI tutor/automations (`F28`), installer/Pearl mining scope doc (`F29`), and final security documentation + runnable `docs/SECURITY_DEMO.md` (`F30`).
