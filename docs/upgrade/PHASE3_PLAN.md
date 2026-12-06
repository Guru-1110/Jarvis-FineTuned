# Phase 3 Implementation Plan (`F19`–`F21`)

> **Branch:** `phase-3` (from `main` at `902090a5`)
> **Sources:** `UPGRADE_PLAN.md`, `docs/JARVIS_PRD.md` (`§4 N3`, `§6.2`–`§6.3`), `docs/upgrade/phase2_deferred.md`, `docs/upgrade/PROGRESS.md`

---

## Dependency Graph
`F19 (Opportunity & Test/Round Tracker)` ──▶ `F20 (Master Resume & Untrusted JD Match/Gap)` ──▶ `F21 (Tailoring Diff, N3 Faithfulness Gate & ATS Export)`
*(Reuses Phase 1 F10/F11/F12/F13/N1/N2/N6/N7 guards + Phase 2 F16 `TaskScheduler` & F17 `PlannerStore` hooks. `N3` xfail in `tests/security/test_never_list.py` is resolved in F21.)*

---

## Carried-Over Items from `docs/upgrade/phase2_deferred.md`
- **Phase 3 Career Integration (`TestRound` + `Opportunity` -> F16/F17):** F19 auto-creates F16 deadline tasks/reminders (`source_type="opportunity"` / `"test_round"`) so F17 `PlannerStore.build_grounded_briefing()` surfaces upcoming tests and deadlines automatically.
- **Career UI Exposure (`frontend/src/pages/CareerPage.tsx`):** Provide clean React page + route/sidebar wiring aligned with FastAPI `/v1/career/*` endpoints; TypeScript test/build verification noted if `frontend/node_modules` remains absent offline.
- **Deferred (Not Assigned to Phase 3):** Rust `SQLiteMemory` binary schema columns (`openjarvis_rust` absent on Windows); Phases 4–6 (`F22`–`F30`).

---

## F19 — Opportunity & Test/Round Tracker (`PRD §6.2`)
- **Scope:**
  1. SQLite + FTS5 store (`CareerTrackerStore` in `src/openjarvis/career/tracker.py`) with WAL + `RLock`.
  2. Opportunities with `company`, `role`, `location`, `eligibility`, `graduation_year`, `deadline_at`, `link`, `source`, `last_verified`, `status`, `notes`, `applied_at`; duplicate warning on normalized `(company, role)` or `link`.
  3. Full 13-stage pipeline (`Discovered`, `Interested`, `Preparing`, `Awaiting approval`, `Ready to submit`, `Applied`, `Assessment pending`, `Interview scheduled`, `Shortlisted`, `Selected`, `Rejected`, `Withdrawn`, `Closed`); manual-only transition to `Applied` (`actor="user"` & `user_confirmed=True` required; agent/auto attempts blocked & F11 audited).
  4. Child `TestRound` records (`scheduled_at`, `mode`, `sections`, `syllabus_link`, `result`); creating/updating an `Opportunity` deadline or `TestRound` auto-creates/updates F16 `TaskScheduler` tasks + `7d`/`1d`/`2h` quiet-hours reminders (`source_type="opportunity"` / `"test_round"`).
  5. Wire agent tools (`career_list`, `career_track`), CLI (`jarvis career ...`), FastAPI `/v1/career/opportunities*` routes (F12 kill-switch `423` + F11 audit), and `DEFAULT_TOOL_CAPABILITIES` / `taint.py`.
- **Files Touched:** `src/openjarvis/career/{__init__.py,tracker.py,tools.py}`, `src/openjarvis/cli/{career_cmd.py,__init__.py}`, `src/openjarvis/server/{career_routes.py,api_routes.py}`, `src/openjarvis/security/{capabilities.py,taint.py}`.
- **Tests:** `tests/career/test_f19_opportunity_tracker.py`, `tests/security/{test_capabilities.py,test_never_list.py}`.
- **Acceptance Criteria:**
  - [x] All 13 pipeline stages supported; `Applied` blocked for non-user actors; duplicate warning detects matching `(company, role)` or `link`.
  - [x] `TestRound` records persist sections/mode/syllabus/result and auto-create F16 tasks/reminders visible in F17 briefing.

## F20 — Master Resume Store & Untrusted JD Match/Gap Analyzer (`PRD §6.3`)
- **Scope:**
  1. `MasterResumeStore` (`src/openjarvis/career/master_resume.py`): `CandidateProfile` + `MasterResumeItem` (`education`, `experience`, `project`, `skill`, `achievement`) with verified `BulletVariant`s, 3 base variants (`sde_fullstack`, `ai_ml`, `java_backend`), and `CompanyFormatNote` (e.g. Honeywell layout). Only explicit `user_confirmed` items are marked `verified=True`.
  2. Untrusted JD ingestion (`src/openjarvis/career/jd_analyzer.py`) via paste, SSRF-validated URL, or PDF extraction: scans via `InjectionScanner`, neutralizes instruction blocks, and **unconditionally marks run TAINTED** (`N2`).
  3. Match & gap analysis classifying each extracted JD requirement as `strong`, `partial`, or `missing` against verified master items only, outputting separate `honest_match_score` and `keyword_score`.
  4. Reversible `strip_pii_for_cloud()` / `restore_pii_locally()` stripping phone & address (plus credentials) before any cloud call (`enforce_cloud_egress`), plus CLI (`jarvis career master/jd`) and `/v1/career/{master,jd}/*` routes.
- **Files Touched:** `src/openjarvis/career/{master_resume.py,jd_analyzer.py,__init__.py}`, `src/openjarvis/cli/career_cmd.py`, `src/openjarvis/server/career_routes.py`.
- **Tests:** `tests/career/test_f20_master_resume_jd.py`, `tests/security/test_never_list.py`.
- **Acceptance Criteria:**
  - [x] 3 base variants & verified master items stored cleanly; JD ingestion (paste/URL/PDF) always taints run (`N2`) and neutralizes injections.
  - [x] Match/gap report classifies requirements accurately with separate `honest_match_score` and `keyword_score`; phone/address stripped before any cloud payload and restored locally.

## F21 — Truthful Tailoring Diff, `N3` Faithfulness Gate & ATS DOCX/PDF Export (`PRD §6.3`)
- **Scope:**
  1. Tailoring engine (`src/openjarvis/career/tailoring.py`) selecting/reordering/conservatively rephrasing verified master items only, emitting per-change diff linked to `(source_item_id, source_bullet_id)` + accept/reject review; companion drafts (`cover_letter`, `recruiter_message`, `follow_up`) obeying identical provenance + PII strip/restore rules.
  2. Independent faithfulness verifier (`src/openjarvis/career/faithfulness.py`) blocking export fail-closed on any ungrounded employer, role, date, skill, metric, or outcome (`N3`) and emitting F11 Merkle audit logs.
  3. Zero-dependency ATS-safe single-column 1-page `.docx` and `.pdf` exporter (`src/openjarvis/career/exporter.py`) enforcing 1-page fit, writing immutable `ResumeVersion` rows with SHA-256 hash linked to opportunity/application, plus plain-text round-trip extractor.
  4. Resolve strict `xfail` on `test_N3_unverified_resume_claims_blocked` in `tests/security/test_never_list.py` + optional frontend `CareerPage.tsx`.
- **Files Touched:** `src/openjarvis/career/{tailoring.py,faithfulness.py,exporter.py,__init__.py}`, `src/openjarvis/cli/career_cmd.py`, `src/openjarvis/server/career_routes.py`, `tests/security/test_never_list.py`.
- **Tests:** `tests/career/test_f21_tailoring_faithfulness_export.py`, `tests/security/test_never_list.py`.
- **Acceptance Criteria:**
  - [x] Tailoring diff links every change to verified master source; accept/reject controls final text; companion drafts obey same rule.
  - [x] Independent `N3` gate blocks fabricated employers/skills/dates/metrics/outcomes and audits via F11; `test_N3_unverified_resume_claims_blocked` passes without `xfail`.
  - [x] ATS single-column 1-page `.docx` & `.pdf` export round-trips plain text cleanly and persists immutable `ResumeVersion` with SHA-256 hash.
