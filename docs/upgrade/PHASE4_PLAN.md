# Phase 4 Implementation Plan (`F22`–`F24` & `N8`)

> **Branch:** `phase-4` (from `main` at `fd136276`)
> **Sources:** `UPGRADE_PLAN.md`, `docs/JARVIS_PRD.md` (`§4 N8`, `§7`), `docs/upgrade/phase3_deferred.md`, `docs/upgrade/PROGRESS.md`

---

## Dependency Graph
`F22 (Interview Defense & N8 Gate)` ──┐
                                      ├──▶ `F24 (Programs Tracker & Weekly Review)`
`F23 (Company Assessment Prep Kits)` ─┘
*(Reuses Phase 0–3 invariants: F10/F11/F12/F13/N1–N7, `MasterResumeStore`, `CareerTrackerStore`, `TaskScheduler`, `PlannerStore`, `DSAEngine`. `N8` strict `xfail` in `tests/security/test_never_list.py` is resolved in F22.)*

---

## Carried-Over Items from `docs/upgrade/phase3_deferred.md`
- **Frontend UI Expansion (`frontend/src/pages/CareerPage.tsx`):** Extend `CareerPage.tsx` cleanly for F22 Defense checks (`not defended yet` flag), F23 Prep Kits, and F24 Programs + Weekly Review; TypeScript/Vitest verification noted in `phase4_deferred.md` while `frontend/node_modules` remains absent offline.
- **Deferred (Not Assigned to Phase 4):** Windows `openjarvis_rust` native `SQLiteMemory` SQL columns; Phases 5–6 (`F25`–`F30`).

---

## F22 — Interview-Defense Explain-It Mode & `N8` Gate (`PRD §4 N8`, `§7`)
- **Scope:**
  1. SQLite `DefenseStore` (`src/openjarvis/career/defense.py`, WAL + `RLock`) managing `DefenseCheck` sessions for projects, skills, and `MasterResumeItem`s.
  2. Probe generator emitting 4 explain-it questions per item (`overview`, `design_why`, `failure_mode`, `scaling`) from verified `MasterResumeItem` records; user records answers and explicitly grades `pass`/`fail` (`actor="user"` required; agent self-grading blocked fail-closed).
  3. **`N8` Enforcement Gate (`mark_interview_ready` / `is_interview_ready`):** Refuses marking any project or skill `"interview-ready"` without a user-passed `DefenseCheck` (`DefenseRequiredError(SecurityBlockError)`) and emits an F11 Merkle audit record.
  4. Tailored resume / draft flagging: attach `"not defended yet"` indicator for unpassed/failed items in `TailoringEngine` and export metadata/API/CLI/UI.
  5. Resolve strict `xfail` on `test_N8_interview_ready_requires_explain_it_check` in `tests/security/test_never_list.py` (`allowed_xfail = set()`), plus `career_defense_check` built-in tool (`tools/career_tools.py`, `capabilities.py`, `taint.py`), CLI (`jarvis career defense-*`), and `/v1/career/defense/*`.
- **Files Touched:** `src/openjarvis/career/{defense.py,tailoring.py,__init__.py}`, `src/openjarvis/tools/career_tools.py`, `src/openjarvis/security/{capabilities.py,taint.py}`, `src/openjarvis/cli/career_cmd.py`, `src/openjarvis/server/career_routes.py`, `tests/security/test_never_list.py`.
- **Tests:** `tests/career/test_f22_defense_mode.py`, `tests/security/{test_never_list.py,test_capabilities.py}`.
- **Acceptance Criteria:**
  - [x] Explain-it + follow-up questions generated per project/skill; only explicit user grading passes; agent attempts blocked & audited in F11.
  - [x] `N8` enforced: setting `interview-ready` without passing fails closed; failed/unpassed items flagged `"not defended yet"` on tailored resumes; `test_never_list.py` passes with 0 xfails.

## F23 — Company Assessment Prep Kits (`PRD §7`)
- **Scope:**
  1. `PrepKitStore` (`src/openjarvis/career/prep_kits.py`) building one-page company prep kits by reusing `CareerTrackerStore` `Opportunity` + `TestRound` records (sections, mode, syllabus link), `DSAEngine.weak_patterns()`, live countdown calculations, and SSRF-validated past-question links.
  2. Exportable one-page markdown summary (`render_one_page_markdown`) plus CLI (`jarvis career prep-kit`, `prep-link`, `prep-show`) and `/v1/career/prep-kits*` routes.
- **Files Touched:** `src/openjarvis/career/{prep_kits.py,__init__.py}`, `src/openjarvis/cli/career_cmd.py`, `src/openjarvis/server/career_routes.py`.
- **Tests:** `tests/career/test_f23_prep_kits.py`.
- **Acceptance Criteria:**
  - [x] One-page prep kit aggregates `TestRound` format/sections, timing, countdown, past-question links, and `DSAEngine` weak patterns.

## F24 — Programs Tracker & Weekly Review (`PRD §7`)
- **Scope:**
  1. `ProgramTrackerStore` (`src/openjarvis/career/programs.py`) for courses/programs (Amazon ML Summer School, Google, OpenAI Student Collective, lablab AMD, Infosys Springboard, Kaggle, etc.) with `status`, `deadline_at`, `next_step`, `pause_reason`, `resume_at`, auto-creating F16 tasks/reminders for deadlines and pause resume dates.
  2. Strict pause rule: transitioning to `paused` requires both non-empty `pause_reason` and `resume_at` timestamp (with scheduled resume reminder).
  3. `build_weekly_review()` aggregating real counts across `CareerTrackerStore`, `TestRound`, `DSAEngine`, `DefenseStore`, and `ProgramTrackerStore` + one grounded next-week adjustment, wired into CLI, `/v1/career/{programs,weekly-review}`, and `frontend/src/pages/CareerPage.tsx`.
- **Files Touched:** `src/openjarvis/career/{programs.py,__init__.py}`, `src/openjarvis/cli/career_cmd.py`, `src/openjarvis/server/career_routes.py`, `frontend/src/pages/CareerPage.tsx`.
- **Tests:** `tests/career/test_f24_programs_weekly_review.py`.
- **Acceptance Criteria:**
  - [x] Program CRUD enforces non-empty pause reason + resume date, syncing F16 reminders; weekly review outputs real grounded metrics + recommendation.
