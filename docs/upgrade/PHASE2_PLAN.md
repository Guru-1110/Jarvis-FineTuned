# Phase 2 Implementation Plan (`F15`–`F18`)

> **Branch:** `phase-2` (from `main` at `403cc2fb`)
> **Sources:** `UPGRADE_PLAN.md`, `docs/upgrade/GAP_ANALYSIS.md`, `docs/phase1_deferred.md`, `docs/JARVIS_PRD.md`, `docs/upgrade/PROGRESS.md`

---

## Dependency Graph
`F15 (Memory Provenance & N4 Review UX)` ──┐
                                         ├──▶ `F17 (Free-Slot Planner, Grounded Briefing & Evening Check-in)` ──▶ `F18 (DSA Revision Engine)`
`F16 (Tasks, Recurrence & Quiet Reminders)`──┘
*(All features preserve Phase 1 invariants: F10 bound approvals, F11 Merkle audit, F12 kill switch <=2s, F13 taint separation, N1/N5/N6/N7, locked `CapabilityPolicy`, `test_never_list.py`)*

---

## F15 — Memory Provenance, Expiry & User-Confirmed Writes (`N4` Full)
- **Scope (incl. `phase1_deferred.md`):**
  1. Persist `source`, `source_type` (`user_explicit`|`session_extract`|`external`|`manual_review`), `confidence`, `expires_at`, `confirmed_by` on `Fact` (`LocalFactStore`) and SQLite/storage memory records.
  2. Dedicated `pending_memories` suggestion queue: external/tainted extractions (`MemoryService.submit()` and untrusted tool/connector ingestion) create `TRUST_UNTRUSTED` pending suggestions instead of promoting `TRUST_AUTO` or mutating `MEMORY.md`/trusted store; require explicit user review (`accept`, `edit`, `reject`) to promote to `TRUST_TRUSTED` with `confirmed_by`, F11 Merkle audit, and optional F10 approval binding.
  3. TTL filtering (`expires_at <= now` excluded on recall) and explicit `prune_expired()` cleanup sweep.
  4. Review UX: CLI `jarvis memory review` (`list`/`accept`/`edit`/`reject`/`prune`) and FastAPI endpoints (`/v1/memory/pending`, `/v1/memory/pending/{id}/decision`, `/v1/memory/prune`).
- **Files Touched:** `src/openjarvis/memory/{store.py,service.py,extractor.py,__init__.py}`, `src/openjarvis/tools/storage/_store.py` (or SQLite memory schema), `src/openjarvis/tools/memory_manage.py`, `src/openjarvis/cli/memory_cmd.py`, `src/openjarvis/server/{routes.py or memory_routes.py,app.py}`, `src/openjarvis/security/taint.py`.
- **Tests:** `tests/memory/test_f15_memory_provenance.py`, `tests/memory/test_fact_store.py`, `tests/memory/test_memory_service.py`, `tests/cli/test_memory_cmd.py`, `tests/security/test_never_list.py`.
- **Acceptance Criteria:**
  - [x] Every stored fact/memory persists `source`, `source_type`, `confidence`, `expires_at`, `confirmed_by`.
  - [x] External/tainted writes stage pending suggestions; zero silent `TRUST_AUTO` promotion or `MEMORY.md` mutation; N4 adversarial test passes.
  - [x] Expired entries excluded from recall and removed by prune; accept/edit/reject audited in F11.

## F16 — Tasks with Deadlines/Recurrence & Reminders with Quiet Hours
- **Scope:**
  1. Extend `TaskStore` (`scheduler/store.py`) with `deadline_at`, `recurrence_spec` (`daily`|`weekly`|`cron:<expr>`|`interval:<n>s`), `source_type`, `source_id`, `priority`, and `status` (`pending`|`done`|`overdue`|`rolled_over`).
  2. Multi-offset reminders (`7d`, `1d`, `2h` before `deadline_at`) persisted with deduplication; `quiet_hours` window enforcement (`QuietHoursConfig`, default `22:00`–`07:00` local/UTC configurable, deferring non-urgent reminders until window end unless `urgent=True`).
  3. Extend `TaskScheduler` (`scheduler/scheduler.py`) and `scheduler/tools.py` for recurring occurrence advance, reminder evaluation, F12 kill-switch `<=2s` pause (`KILL_SWITCH_BLOCKED`), F11 audit logging, plus CLI (`jarvis scheduler ...` task/reminder subcommands) and `/v1/scheduler/...` routes.
- **Files Touched:** `src/openjarvis/scheduler/{store.py,scheduler.py,tools.py}`, `src/openjarvis/core/config.py`, `src/openjarvis/cli/scheduler_cmd.py`, `src/openjarvis/server/{scheduler_routes.py or routes.py,app.py}`.
- **Tests:** `tests/scheduler/test_f16_tasks_reminders.py`, `tests/scheduler/test_store.py`, `tests/scheduler/test_scheduler.py`, `tests/scheduler/test_tools.py`.
- **Acceptance Criteria:**
  - [x] Tasks support deadlines, recurrence advance, and source links (`source_type`/`source_id`).
  - [x] Automated `7d`/`1d`/`2h` reminders fire once per threshold, defer during quiet hours unless `urgent=True`, and halt under kill switch.

## F17 — Weekly Free-Slot Map, Today Planner, Grounded Briefing & Evening Check-in
- **Scope:**
  1. `FreeSlot` persistence (weekday, start/end HH:MM, category e.g. `class_gap`, `evening`, `weekend`, capacity minutes) in `agents/digest_store.py` (or `planner.py` backed by SQLite).
  2. Morning Today Planner fitting DSA practice (`F18`), spaced revisions, tasks/deadlines (`F16`), and pending reviews (`F15`) into real slots sized to fit slot duration.
  3. Grounded Daily Briefing generator: strictly enumerates real `F15`/`F16`/`F18` records with `(source_type, source_id)` provenance citations (`0` fabricated items).
  4. 2-minute Evening Check-in: marks tasks `done`/`not_done`, rolls unfinished items forward cleanly to next day, updates telemetry/briefing state, exposed via CLI (`digest_cmd.py`) & server (`digest_routes.py`).
- **Files Touched:** `src/openjarvis/agents/{digest_store.py,morning_digest.py,planner.py}`, `src/openjarvis/server/digest_routes.py`, `src/openjarvis/cli/digest_cmd.py`.
- **Tests:** `tests/agents/test_f17_planner_briefing.py`, `tests/agents/test_digest_store.py`, `tests/agents/test_morning_digest.py`, `tests/server/test_digest_routes.py`, `tests/cli/test_digest_cmd.py`.
- **Acceptance Criteria:**
  - [x] `FreeSlot` CRUD + duration-aware Today plan across 3-day fixture week matches source tasks/revisions/slots accurately.
  - [x] Every daily briefing entry cites an existing source record (`0` fabricated items).
  - [x] Evening check-in marks outcomes and rolls unfinished tasks forward without duplicates.

## F18 — DSA Revision Engine (`PRD §6.5`)
- **Scope:**
  1. SQLite store for `DSAProblem` (`name`, `platform`, `pattern`, `brute_force`, `final_idea`, `mistakes`, `time_minutes`, `solved_without_help`) and `Revision` (`problem_id`, `interval_day` in `1,3,7,21`, `due_date`, `done_date`, `solved_without_help`, `attempt_type`).
  2. Spaced re-solve scheduler (`1, 3, 7, 21` days from blank): overdue reviews roll forward to today cleanly without silent pileup; weekly hint-free re-solve rate & weak-pattern dashboard (`arrays`, `linked_lists`, `stacks`, `trees`, `sql`, `javascript`, etc.).
  3. Timed debugging drill session mode + integration hooks into `F17` Today planner/briefing + CLI (`jarvis dsa ...`) & HTTP routes (`/v1/dsa/...`).
- **Files Touched:** `src/openjarvis/learning/{dsa_engine.py,__init__.py}`, `src/openjarvis/agents/planner.py`, `src/openjarvis/cli/{dsa_cmd.py,__init__.py}`, `src/openjarvis/server/{dsa_routes.py,app.py}`.
- **Tests:** `tests/learning/test_f18_dsa_engine.py`, `tests/agents/test_f17_planner_briefing.py`, `tests/security/test_never_list.py`.
- **Acceptance Criteria:**
  - [x] Full `DSAProblem` logging, `1/3/7/21`-day spaced revision scheduling, and overdue roll-forward without stacking duplicate reviews.
  - [x] Weak-pattern ranking, timed debug drills, and weekly hint-free solve-rate calculations verified.
