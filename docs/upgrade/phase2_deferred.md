# Phase 2 Deferred Items

> **Date:** 2026-12-06 (branch `phase-2`, commit `a9b47237`)
> **Related Report:** [PHASE2_REPORT.md](PHASE2_REPORT.md)

---

## Deferred Technical & UX Polish (Non-Blocking for Gate 2)

1. **`SQLiteMemory` Rust Schema Provenance Columns (`memory/tools/storage/sqlite.py`):**
   - `Fact`/`LocalFactStore`, `PendingMemoryStore`, `MemoryStoreTool` metadata, and `tools/storage/context.py` enforce full Phase 2 provenance (`source_type`, `confidence`, `expires_at`, `confirmed_by`) and TTL expiry filtering today.
   - Mirroring first-class SQL columns inside the compiled Rust `openjarvis_rust.SQLiteMemory` binary store was deferred because the Windows environment lacks `openjarvis_rust` builds; document recall already checks `metadata["trust"]` and `metadata["expires_at"]` fail-closed inside `tools/storage/context.py`.
2. **Frontend Web UI / TUI Interactive Wizards:**
   - Phase 2 delivers full programmatic APIs, CLI flags/JSON outputs (`jarvis memory review`, `jarvis scheduler ...`, `jarvis plan ...`, `jarvis dsa ...`), and HTTP endpoints (`/v1/memory/*`, `/v1/scheduler/*`, `/api/digest/{slots,plan,briefing,checkin}`, `/v1/dsa/*`).
   - Dedicated React/Tauri frontend screens and multi-step interactive TUI review prompts were deferred so Phase 2 stays modular before Phase 3 Career UI arrives.
3. **LLM-Assisted Natural-Language Briefing Summarization Toggle:**
   - `PlannerStore.build_grounded_briefing()` currently emits deterministic markdown/JSON strictly grounded in stored IDs (`0` fabricated items guarantee); optional spoken TTS/LLM polishing on top of the verified `BriefingItem` list (`MorningDigestAgent`) can be layered after Phase 3 career trackers connect.
4. **Remaining PRD Phases (`PROGRESS.md` Phases 3–6):**
   - **Phase 3 (`F19`–`F21`):** Opportunity & `TestRound` tracker, Master Resume store, JD analysis & tailoring, Faithfulness Gate (`N3`), ATS DOCX/PDF export.
   - **Phase 4 (`F22`–`F24`):** Defense-mode explain-it check (`N8`), company assessment prep kits, programs tracker.
   - **Phase 5 (`F25`–`F26`):** Read-only Gmail (`gmail.modify` removal) & Calendar integration.
   - **Phase 6 (`F27`–`F30`):** Discovery, GitHub assistant, learning/semantic search, installer/Pearl hygiene doc, final security demo (`README.md` + `docs/SECURITY_DEMO.md`).
