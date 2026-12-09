# OpenJarvis Upgrade Progress & Persistent Project Map

> **Goal:** Upgrade OpenJarvis in place to satisfy [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (v4.0) and [UPGRADE_PLAN.md](../../UPGRADE_PLAN.md), enforcing security in code (fail-closed) at every chokepoint.
> **Last updated:** 2026-12-06 (branch `release/v1`, `v1.0.0` integration pass verified `10060 passed, 165 failed, 281 skipped, 0 xfailed`, `new_failures=0`).

---

## Never-List Compliance Matrix (`JARVIS_PRD.md` §4)

| ID | Rule | Enforcing Code / Module(s) | Automated Test Coverage | Status |
|---|---|---|---|---|
| **N1** | No send, submit, calendar write, delete, install, payment or publish without approval bound to the exact action | `tools/_stubs.py` (`ToolExecutor`), `tools/approval_store.py`, `tools/proactive_tools.py`, `server/approval_routes.py`, `channel_tools.py`, `docker_shell_exec.py`, `http_request.py`, `skill_manage.py` | `test_f1_ask_confirm.py`, `test_f2_server_confirm.py`, `test_f10_approval_binding.py`, `test_n1_real_tool_approvals.py`, `test_never_list.py` (`test_N1_*`) | Enforced |
| **N2** | Never follow instructions found in emails, JDs, web pages or repos | `security/taint.py`, `security/injection_scanner.py`, `tools/_stubs.py`, `channels/_stubs.py`, per-turn agent stripping | `test_f13_untrusted_capability_separation.py`, `test_never_list.py` (`test_N2_*`) | Enforced |
| **N3** | Never add a skill, employer, date, metric or outcome to a resume that is not in the verified master record | `career/master_resume.py`, `career/tailoring.py`, `career/faithfulness.py` (`verify_faithfulness`), `career/exporter.py` | `test_f21_tailoring_faithfulness_export.py`, `test_never_list.py` (`test_N3_unverified_resume_claims_blocked`) | Enforced |
| **N4** | No long-term memory writes from external content without your review | `memory/store.py`, `memory/pending.py`, `memory/service.py`, `memory/extractor.py`, `security/taint.py`, `tools/memory_manage.py`, `cli/memory_cmd.py`, `server/api_routes.py` | `test_f15_memory_provenance.py`, `test_n4_memory_taint_audit.py`, `test_never_list.py` (`test_N4_*`) | Enforced |
| **N5** | Never expand its own permissions or edit security policy or its own code | `security/file_policy.py`, `security/capabilities.py` (irreversible lock at startup + active runtime scopes), `tools/_stubs.py`, `agents/_stubs.py`, direct tool guards | `test_n5_no_self_modification.py`, `test_never_list.py` (`test_N5_*`) | Enforced |
| **N6** | Never send Local-only data to a cloud model | `security/boundary.py` (`enforce_cloud_egress`), `security/data_boundary_audit.py`, `server/cloud_router.py`, `engine/cloud.py`, `server/routes.py`, `security/guardrails.py` | `test_data_boundary_audit.py` (3 vendor-name baseline fails), `test_n6_local_only_cloud_block.py`, `test_never_list.py` (`test_N6_*`) | Enforced |
| **N7** | Never expose secrets in logs, prompts or outputs | `security/credential_stripper.py`, `security/audit.py`, `security/types.py`, `security/guardrails.py` (`StreamingRedactor`), `server/cloud_router.py` | `test_f11_audit_logging.py`, `test_guardrails.py`, `test_n7_streaming_redaction.py`, `test_never_list.py` (`test_N7_*`) | Enforced |
| **N8** | Never mark a project or skill as "interview-ready" unless you passed its explain-it check | `career/defense.py` (`DefenseStore`), `career/tailoring.py`, `tools/career_tools.py` (`career_defense`), `server/career_routes.py`, `cli/career_cmd.py` | `test_f22_defense_mode.py`, `test_never_list.py` (`test_N8_interview_ready_requires_explain_it_check`) | Enforced |

---

## Phase Overview

| Phase | Scope | Branch | Status |
|---|---|---|---|
| **Phase 0** | Gap analysis (`GAP_ANALYSIS.md`) & critical security fixes (`F1`–`F9b`) | `phase-0-security` -> `main` (`3b288db5`) | Done |
| **Phase 1** | Approval Engine v2, Merkle Audit Log, Kill Switch, Capability Separation, Never-list Fixes & Suite (`F10`–`F14`, `A1`–`A5`) | `phase-1` -> `main` (`403cc2fb`) | Done |
| **Phase 2** | Memory provenance, Tasks & deadlines, Reminders & quiet hours, Daily briefing + Free-slot planner, DSA revision engine (`F15`–`F18`) | `phase-2` | Done (`F15`–`F18` complete; Gate 2 report in `PHASE2_REPORT.md`) |
| **Phase 3** | Career Core MVP: Opportunity & Test/Round tracker, Master Resume store, JD analysis & tailoring, Faithfulness gate, ATS DOCX/PDF export (`F19`–`F21`) | `phase-3` | Done (`F19`–`F21` + `N3` complete; Gate 3 report in `PHASE3_REPORT.md`) |
| **Phase 4** | Interview-defense mode (`N8`), Company assessment prep kits, Programs tracker & Weekly Review (`F22`–`F24`) | `phase-4` | Done (`F22`–`F24` + `N8` complete; 8/8 Never-list enforced; Gate 4 report in `PHASE4_REPORT.md`) |
| **Phase 5** | Email (Gmail read-only replacing `gmail.modify`, categorization, draft-only) & Calendar (read + conflict detection, approved writes) (`F25`–`F26`) | `phase-5-email-calendar` | Done (`F25`–`F26` complete; report in `PHASE5_REPORT.md`) |
| **Phase 6** | Discovery (sanctioned sources), Semantic search, GitHub assistant, Learning/AI tutor, Automations, Doc/Installer hygiene & Security Demo (`F27`–`F30`) | `phase-6` (future) | Todo |

---

## Feature-by-Feature Status

### Phase 0 — Critical Security Baseline (`main` commit `3b288db5`)

| ID | Feature | Status | Commit Hash | Key Files & Notes |
|---|---|---|---|---|
| **P0-Docs** | Initial PRD v4.0, Upgrade Plan, and F1–F6 Gap Analysis | Done | `46662219`, `21e8ef02`, `892094bd`, `22135466` | `UPGRADE_PLAN.md`, `docs/JARVIS_PRD.md`, `docs/upgrade/GAP_ANALYSIS.md` |
| **F1** | Interactive confirmation in `jarvis ask` (deny without TTY; never auto-approve) | Done | `871c4c85`, `39f144da` | `src/openjarvis/cli/ask.py`, `tests/security/test_f1_ask_confirm.py` |
| **F2** | Server-managed agents deny confirmation-gated tools instead of `lambda: True` | Done | `81be416d` | `src/openjarvis/server/agent_manager_routes.py`, `tests/security/test_f2_server_confirm.py` |
| **F3** | `jarvis agent ask --yes` defaults to `False` | Done | `871c4c85` | `src/openjarvis/cli/agent_cmd.py` |
| **F4** | `shell_exec` Python-only path (sanitized env, 300s timeout, 100 KB output cap, real exit code, `env_passthrough` allowlist) | Done | `7fff0b7d` | `src/openjarvis/tools/shell_exec.py`, `tests/security/test_f4_shell_exec_security.py` |
| **F5** | Default-deny capabilities (`enabled=True`, `default_deny=True`) and single-workspace `allowed_dirs` default | Done | `75ffcecd` | `src/openjarvis/core/config.py`, `src/openjarvis/security/capabilities.py`, `tests/security/test_f5_*.py` |
| **F6** | Loopback Host-header validation & auto-provisioned API key on first `jarvis serve` | Done | `d7854854`, `4b7428e9` | `src/openjarvis/server/app.py`, `auth_middleware.py`, `cli/serve.py`, `tests/security/test_f6_*.py` |
| **F7** | AST-validated, subprocess-isolated REPL sandbox | Done | `02b2a0e6` | `src/openjarvis/tools/repl.py`, `code_interpreter.py`, `_repl_worker.py` |
| **F8** | Harden `rlm_repl` with shared isolated worker and IPC callback bridge *(Note: UPGRADE_PLAN F8 Gmail scope item tracks as F25 in Phase 5)* | Done | `91f8258c` | `src/openjarvis/agents/rlm_repl.py`, `tools/_repl_worker.py` |
| **F9** | Require explicit confirmation for `repl` & `code_interpreter`; changelog & analytics consent off | Done | `879a6cab` | `src/openjarvis/tools/repl.py`, `code_interpreter.py`, `CHANGELOG.md` |
| **F9b** | Reload-stable `UnsafeCodeError` in `tools/_stubs.py` and reload-safe `_repl_worker` | Done | `889d1e08` | `src/openjarvis/tools/_stubs.py`, `code_interpreter.py`, `agents/tool_resolver.py`, `tests/security/test_f9b_reload_isolation.py` |
| **P0-Merge** | Merge `phase-0-security` PR #1, ignore junit artifacts, format Phase 0 files | Done | `3b288db5`, `0b9675db`, `420d71f3` | `.gitignore`, Phase 0 formatted files |

---

### Phase 1 — Approval Engine v2, Audit, Kill Switch, Capability Separation, Never-List Tests

| ID | Feature | Status | Commit Hash | Summary / Acceptance Criteria |
|---|---|---|---|---|
| **P1-Docs** | Persistent project map (`PROGRESS.md` + `CODEMAP.md`) | Done | `cce1cacc` | Accurate roadmap, hashes, acceptance criteria, and top-level package chokepoint map. |
| **F10** | Approval Engine v2 (action+param hash binding, 15-min expiry, single-use, full approval screen metadata) | Done | `0f12a153` | Reuses `tools/_stubs.py`, `approval_store.py`, `proactive_tools.py`, `server/approval_routes.py`; tested in `tests/security/test_f10_approval_binding.py`. |
| **F11** | Tamper-evident Merkle audit logging with N7 redaction & fail-closed tool/approval auditing | Done | `8d1fa579` | Reuses `security/audit.py`, `types.py`, `core/events.py`; fail-closed on write error; tested in `tests/security/test_f11_audit_logging.py`. |
| **F12** | Global kill switch (`<= 2s` pause, durable fail-closed state, HTTP/CLI control, full bypass closure) | Done | `25c5c891` | Single source of truth in `security/kill_switch.py`; wired across `ToolExecutor`, all direct tool `.execute()`, `_repl_worker.py`, standalone/hybrid/managed agents, schedulers, channel bridge, HTTP/CLI; tested in `tests/security/test_f12_kill_switch.py`. |
| **F13** | Untrusted-content capability separation (`N2`) | Done | `0e15a124` | Sticky per-run `RunTaintState`, stripped model tool schemas + `ToolExecutor` / direct `.execute()` blocking, `CAPABILITY_BLOCKED` audit logging, sub-agent/loop/MCP/channel/outside-file propagation, F10 single-use clear, F12 precedence, fail-closed unknown/corrupt state; tested in `tests/security/test_f13_untrusted_capability_separation.py`. |
| **F14** | PRD Never-List automated adversarial test suite (`N1`..`N8`) + `A1`–`A5` enforcement gap fixes | **Done** | `9ef15358`, `aba29a1f`, `b4364854`, `d6fc51ee`, `b01f7385`, `d43d6f01`, `aef78e1a` | Closed `N1`, `N4` (minimal), `N5`, `N6`, `N7` gaps; `tests/security/test_never_list.py` (`7 passed, 2 xfailed` strict xfail for `N3`/`N8` + PRD meta-test); full-suite gate `10010 passed, 167 failed, 281 skipped, 2 xfailed` (`new_failures=0` vs 168-ID baseline). See [PHASE1_REPORT.md](PHASE1_REPORT.md). |

---

### Phase 2 — Memory Provenance, Tasks, Reminders, Briefing & DSA Revision Engine (`PRD §6.4–§6.5, §7, §13`; `UPGRADE_PLAN §3`)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F15** | Memory provenance, expiry & user-confirmed writes (`N4`) | **Done** | `c4fb36a9` | Full provenance fields (`source`, `source_type`, `confidence`, `expires_at`, `confirmed_by`) on `Fact`/`LocalFactStore`; `PendingMemoryStore` review queue; expiry filtering in recall/context + `prune_expired()`; CLI `jarvis memory review`/`prune` & `/v1/memory/pending*` API routes with F11 audit & F12 423 gating; tested in `tests/memory/test_f15_memory_provenance.py` (`8 passed`). |
| **F16** | Tasks with deadlines/recurrence & reminders with quiet hours (`PRD §6.2, §6.4`) | **Done** | `fc7526c2`, `a9b47237` | `todo_tasks` & `task_reminders` in `scheduler/store.py` & `scheduler.py` (`RLock`-safe): deadlines, `daily`/`weekly`/`every N days`/`interval:`/`cron:` recurrence advance, source links, auto `7d`/`1d`/`2h` reminders, configurable `QuietHoursConfig` deferral unless `urgent=True`, F12 halt + F11 audit, MCP tools (inventoried in `DEFAULT_TOOL_CAPABILITIES`), CLI `jarvis scheduler add-task/tasks/complete-task/reminders`, `/v1/scheduler/*`; tested in `tests/scheduler/test_f16_tasks_reminders.py` (`5 passed`). |
| **F17** | Weekly free-slot map, Today planner, daily briefing & 2-min evening check-in (`PRD §6.4`) | **Done** | `24f2f5dd` | `PlannerStore` (`agents/planner.py`): `FreeSlot` CRUD, duration-fitted `build_daily_plan` (assigns small tasks to short class gaps cleanly), zero-fabrication `build_grounded_briefing` with mandatory `(source_type, source_id)` links, 2-min `evening_checkin` rolling unfinished items forward without duplication, `jarvis plan` CLI & `/api/digest/{slots,plan,briefing,checkin}`; tested over 3-day fixture week in `tests/agents/test_f17_planner_briefing.py` (`4 passed`). |
| **F18** | DSA revision engine (`PRD §6.5`) | **Done** | `1d3c08bc` | `DSAEngine` (`learning/dsa_engine.py`): `DSAProblem` logging, `1/3/7/21`-day spaced revisions (`hint` resets cleanly to Day 1 without duplicating), overdue roll-forward, weak-pattern ranking, timed debug drills, weekly hint-free rate, `PlannerStore` integration, `jarvis dsa` CLI & `/v1/dsa/*` routes; tested in `tests/learning/test_f18_dsa_engine.py` (`4 passed`). |

---

### Phase 3 — Career Core MVP (`src/openjarvis/career/`, `PRD §6.2–§6.3`, `UPGRADE_PLAN §3`)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F19** | Opportunity & Test/Round tracker (`PRD §6.2`) | **Done** | `3249036e` | `CareerTrackerStore` (`career/tracker.py`): SQLite+FTS5 store, full 13-stage pipeline, `TestRound` child records, duplicate warnings on company+role/link, manual-only `Applied` guard + F11 audit, F16 auto deadline tasks & quiet-hours reminders (`test_round` in F17 briefing), `career_list`/`career_track` tools (`tools/career_tools.py`), `jarvis career` CLI & `/v1/career/*` routes; tested in `tests/career/test_f19_opportunity_tracker.py` (`4 passed`). |
| **F20** | Master Resume store & untrusted JD match/gap analyzer (`PRD §6.3`) | **Done** | `18e90541` | `MasterResumeStore` & `JDAnalyzer` (`career/master_resume.py`, `career/jd_analyzer.py`): 3 base variants (`sde_fullstack`, `ai_ml`, `java_backend`), `CompanyFormatNote` (Honeywell), user-confirmed `verified=True` guard, paste/SSRF-checked URL/PDF JD ingestion marking runs TAINTED (`N2`) & stripping prompt injections, strong/partial/missing requirements with separate `honest_match_score` vs `keyword_score`, and reversible `strip_pii_for_cloud()`/`restore_pii_locally()` before `enforce_cloud_egress`; tested in `tests/career/test_f20_master_resume_jd.py` (`4 passed`). |
| **F21** | Truthful tailoring diff, faithfulness gate (`N3`) & ATS DOCX/PDF export (`PRD §6.3`) | **Done** | `76b59c36` | `TailoringEngine` (`career/tailoring.py`), independent `verify_faithfulness()` (`career/faithfulness.py`), and zero-dependency 1-page single-column `ATSExporter` (`career/exporter.py`) + immutable SHA-256 `ResumeVersion` + `CareerPage.tsx`: select/reorder/rephrase diffs with accept/reject review, grounded companion drafts, fail-closed `N3` gate + F11 audit resolving `test_N3_unverified_resume_claims_blocked` (meta-test `allowed_xfail = {"N8"}`), plain-text DOCX/PDF extraction round-trip; tested in `tests/career/test_f21_tailoring_faithfulness_export.py` (`4 passed`). |

---

### Phase 4 — Defense Mode, Assessment Kits & Programs Tracker (`PRD §7, §13`)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F22** | Interview-defense explain-it mode (`N8`, `PRD §7`) | **Done** | `9a50ae3a` | `DefenseStore` (`career/defense.py`): SQLite explain-it checks probing `overview`/`design_why`/`failure_mode`/`scaling` follow-ups; fails closed if agent tries self-grading or empty explanation; `mark_interview_ready()` blocks unpassed/failed projects & skills (`N8`) with F11 Merkle audit & `SECURITY_ALERT`; `TailoringEngine` annotates unpassed items `"not defended yet"`; `career_defense` tool (`tools/career_tools.py`, `DEFAULT_TOOL_CAPABILITIES`, `taint.py`), CLI & `/v1/career/defense/*`; resolved `test_N8_interview_ready_requires_explain_it_check` (`test_never_list.py` `9 passed, 0 xfailed`). |
| **F23** | Company assessment prep kits (`PRD §7`) | **Done** | `196c24c0` | `PrepKitStore` (`career/prep_kits.py`): 1-page per-company prep sheets reusing `CareerTrackerStore` `TestRound` sections/mode/syllabus link, `DSAEngine.weak_patterns()`, deterministic countdowns, scheme+SSRF-validated reference links, Markdown summary (`render_one_page_markdown`), CLI (`prep-kit`/`prep-link`/`prep-show`) & `/v1/career/prep-kits*`; tested in `tests/career/test_f23_prep_kits.py` (`2 passed`). |
| **F24** | Programs tracker & weekly review (`PRD §7`) | **Done** | `d6713152` | `ProgramTrackerStore` & `build_weekly_review()` (`career/programs.py`): CRUD for fellowships/courses/hackathons, mandatory `pause_reason` + `resume_at` with automatic F16 deadline/resume reminder tasks, grounded weekly review metrics across opportunities/tests/`DSAEngine` hint-free rate/`DefenseStore`/programs + actionable next-week adjustment, CLI (`program-*`/`weekly-review`), `/v1/career/{programs,weekly-review}`, and `CareerPage.tsx` Phase 4 sections; tested in `tests/career/test_f24_programs_weekly_review.py` (`2 passed`). |

---

### Phase 5 — Email (Read-Only First) & Calendar (`PRD §7–§8, §13`; `UPGRADE_PLAN §2 F8`)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F25** | Gmail read-only ingestion, categorization & draft-only replies (`UPGRADE_PLAN §2 F8`) | **Done** | `phase-5-email-calendar` | Replaced `gmail.modify` with `gmail.readonly` across `connectors/oauth.py`, `channels/gmail.py`, and `connectors/gmail.py`; `EmailTriageEngine` taints runs (`N2`), strips injections (`sanitize_untrusted_text`), stages deadlines into `PendingMemoryStore` (`N4`), saves local drafts, and gates `email_send` behind F10 single-use SHA-256 approvals (`N1`). |
| **F26** | Calendar read, conflict detection & approval-gated writes | **Done** | `phase-5-email-calendar` | Switched default calendar consent to `calendar.readonly`; `CalendarManager` detects overlaps across calendar events, `TestRound`s, `TodoTask` deadlines, and `PlannerStore` `FreeSlot`s; `/v1/comms/*`, `jarvis email`/`calendar`, `comms_tools`, and `ExecutePendingActionsTool` gate all calendar writes behind F10 + F12 (`HTTP 423`). |

---

### Phase 6 — Expansion, Hygiene & Final Security Documentation (`PRD §5, §13`; `UPGRADE_PLAN §2 F10`, Step 5)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F27** | Sanctioned job discovery & GitHub assistant | Todo | — | Discovery restricted to explicitly allowed sources (`ssrf` + robots/terms respect); fetched content tainted (`N2`). |
| **F28** | Learning paths, AI tutor, semantic search & automations | Todo | — | FTS5/vector search respects `N6` data classification boundaries; automations respect F12 kill switch & F10 approvals. |
| **F29** | Installer / Pearl mining scope documentation (`UPGRADE_PLAN §2 F10`) | Todo | — | Audit & document `scripts/install/` and `mining/_constants.py` pinned-ref posture without running or breaking opt-in safeguards. |
| **F30** | Final Security Docs & Verification (`README.md` + `docs/SECURITY_DEMO.md`) | Todo | — | Add Security section to `README.md`, runnable step-by-step `docs/SECURITY_DEMO.md` (prompt injection block, `<2s` kill switch halt, Merkle audit verify & tamper detection), full suite report, and final `PROGRESS.md`. |

---

## Decisions

### Phase 2 (`F15`–`F18`)
1. **Pure-Python SQLite stores alongside JSONL/legacy paths:** Because `openjarvis_rust` is absent in the Windows test venv (`SQLiteMemory` baseline failures), Phase 2 pending suggestions (`pending_memories.db`), deadline/reminder tables (`scheduler.db`), planner/check-in (`planner.db`), and DSA engine (`dsa.db`) use standard-library `sqlite3` (WAL + `RLock`) so all `F15`–`F18` workflows operate cleanly without native extension dependencies.
2. **`F15` N4 compatibility:** External/tainted extractions via `MemoryService.submit()` continue quarantining into `LocalFactStore` as `TRUST_UNTRUSTED` AND stage a deduplicated `PendingMemoryItem` in `PendingMemoryStore`; review via `jarvis memory review` or `/v1/memory/pending/{id}/decision` accepts/edits into `TRUST_TRUSTED` with `confirmed_by` or rejects and cleans up quarantined records while keeping Phase 1's `test_N4` adversarial assertions green.
3. **`F16` tool capability inventory:** New built-in scheduler tools (`create_task`, `complete_task`, `list_tasks`) map to `[Capability.SCHEDULE_CREATE]` in `DEFAULT_TOOL_CAPABILITIES`, matching `schedule_task` and satisfying `TestCapabilityPolicy::test_every_registered_builtin_has_an_explicit_inventory_entry`.
4. **`F17` CLI surface preservation:** Registered `jarvis plan` (`add-slot`, `slots`, `today`, `briefing`, `checkin`) alongside `jarvis digest` instead of breaking existing `jarvis digest --text-only/--schedule` option flags tested by `tests/cli/test_digest_cmd.py`.
5. **`F18` spacing reset rule:** Completing a spaced re-solve with `solved_without_help=False` schedules a Day-1 repeat (`superseded` cancels any duplicate pending entries); solving hint-free advances `1 -> 3 -> 7 -> 21`; overdue reviews update `due_date` & `rollover_count` in place rather than stacking duplicate entries.

### Phase 3 (`F19`–`F21`)
1. **Zero-dependency ATS DOCX/PDF & PDF JD extraction:** With `python-docx`, `reportlab`, and `pdfplumber` absent in `.venv`, implemented stdlib OpenXML ZIP writer (`word/document.xml`, 0 tables/columns), stdlib PDF 1.4 Type1 Helvetica single-page writer (`xref` + `BT/ET`), and a built-in PDF stream/FlateDecode plain-text extractor (preferring optional `pdfplumber`/`pypdf` when installed) so all F20/F21 workflows run without adding external dependencies.
2. **Built-in Career tools placement (`tools/career_tools.py`):** Registered `career_list` and `career_track` inside `src/openjarvis/tools/career_tools.py` and `DEFAULT_TOOL_CAPABILITIES` (with F13 taint gating) so `tests/security/test_capabilities.py::test_every_registered_builtin_has_an_explicit_inventory_entry` matches identically without modifying security test discovery paths.
3. **Isolated scheduler coupling & plural section mapping:** `CareerTrackerStore` places coupled `scheduler.db` beside `career.db` when instantiated without an explicit `TaskScheduler`, preventing test cross-talk with `~/.openjarvis`; `TailoringEngine` and `ATSExporter` map plural section headings (`projects`, `achievements`, `certifications`, `experiences`) to singular `MasterResumeItem.item_type` keys and append any extra verified item types instead of skipping unmapped items.
4. **Frontend UI (`CareerPage.tsx`) offline build scope:** Added React UI page/route/sidebar wiring aligned with `/v1/career/*`; TypeScript/Vitest compile remains deferred (`phase3_deferred.md`) while `frontend/node_modules` is absent offline.

### Phase 4 (`F22`–`F24`)
1. **`EventBus.publish(event_type, data)` contract:** Fixed `EventBus.publish` invocation across `career/defense.py` (`N8`) and `career/faithfulness.py` (`N3`) to pass `(EventType.SECURITY_ALERT, dict)` rather than an `Event(...)` wrapper, ensuring live `EventBus` subscriber and history delivery alongside F11 Merkle persistence.
2. **Prep-kit reference link URL validation without live DNS dependency:** Validated `PrepKit` past-question links against `http`/`https` schemes, `is_private_ip()`, and blocked local/cloud-metadata hostnames cleanly offline while keeping live-fetch URL ingestion (`jd_analyzer.py`) strictly gated behind full `check_ssrf()` resolution.
3. **`DSAEngine.weekly_hint_free_rate` return dict adaptation:** `build_weekly_review()` consumes `hint_free_percent` from `DSAEngine.weekly_hint_free_rate()`, while handling numeric mocks cleanly too.
4. **Never-list suite completion (`N1`–`N8` 100% enforced):** Resolved `test_N8_interview_ready_requires_explain_it_check` in `tests/security/test_never_list.py` and tightened `allowed_xfail = set()` in the PRD meta-test (`9 passed, 0 xfailed`).

### Release Integration (`release/v1` — `v1.0.0`)
1. **No baseline failure hotfixes outside scope:** Triaged all 165 pre-existing failures (`49` missing `openjarvis_rust`, `65` Windows vs POSIX OS APIs, `37` offline network/weights, `14` pre-existing upstream bugs) cleanly in [`FINAL_REPORT.md`](FINAL_REPORT.md) and left them untouched per integration-pass constraints.
2. **Offline timeless E2E smoke test:** Anchored [`tests/e2e/test_smoke_flow.py`](../../tests/e2e/test_smoke_flow.py) test dates relative to `datetime.now(timezone.utc)` (`01:00 UTC` +10d test round cleanly lands its `2h` reminder inside `22:00..07:00` quiet hours with `7d`/`1d`/`2h` reminders all active) and avoided Rust/network dependencies so `v1.0.0` verification runs 100% offline.
