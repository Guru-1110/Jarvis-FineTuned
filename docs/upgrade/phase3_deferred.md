# Phase 3 Deferred Items

> **Date:** 2026-12-06 (branch `phase-3`, commit `76b59c36`)
> **Related Report:** [PHASE3_REPORT.md](PHASE3_REPORT.md)

---

## Non-Blocking Technical & UI Deferrals for Gate 3

1. **Frontend TypeScript / Vitest Verification (`frontend/src/pages/CareerPage.tsx`):**
   - Added `CareerPage.tsx`, `/career` router entry (`frontend/src/App.tsx`), and Sidebar navigation (`frontend/src/components/Sidebar/Sidebar.tsx`) wired to `/v1/career/*` via `apiFetch`.
   - Local `tsc --noEmit` and `vitest run` could not execute offline because `frontend/node_modules` is not installed and the sandbox blocks registry access; run `npm install && npm run build && npm test` inside `frontend/` when Node dependencies are available.
2. **Optional Cloud/Local LLM Rephrase Polish Toggle (`career/tailoring.py`):**
   - `TailoringEngine` deterministically selects, reorders, and conservatively upgrades leading verbs strictly within verified claims; optional LLM-assisted stylistic rephrasing (gated behind `strip_pii_for_cloud()` + `N6` `enforce_cloud_egress()` + `verify_faithfulness()` post-check) can layer directly atop `create_tailored_draft()` later without changing `N3` guarantees.
3. **`SQLiteMemory` Native Rust Extension Columns (`openjarvis_rust`):**
   - Pre-existing Windows native build gap carried from Phase 2 (`tools/storage/sqlite.py`); unrelated to `src/openjarvis/career/`, which uses pure-Python WAL `sqlite3`.
4. **Remaining PRD Roadmap (`PROGRESS.md` Phases 4–6):**
   - **Phase 4 (`F22`–`F24`):** Interview-defense explain-it gate (`N8` — currently the sole remaining strict `xfail` in `tests/security/test_never_list.py`), company assessment prep kits reusing `TestRound`, and Programs tracker.
   - **Phase 5 (`F25`–`F26`):** Read-only Gmail ingestion (`gmail.modify` scope removal) & Calendar integration.
   - **Phase 6 (`F27`–`F30`):** Job discovery, GitHub assistant, semantic search/AI tutor, installer/Pearl hygiene doc, and `docs/SECURITY_DEMO.md`.
