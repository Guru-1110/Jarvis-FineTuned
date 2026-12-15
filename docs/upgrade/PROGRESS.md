# OpenJarvis Upgrade Progress & Persistent Project Map

> 2026-12-15 follow-up after PR #22. The lazy-import patch addresses the
> three cold-start timeouts described below. See the [verification note](PHASE6_REPORT.md).

> **Goal:** Upgrade OpenJarvis in place to satisfy [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (v4.0) and [UPGRADE_PLAN.md](../../UPGRADE_PLAN.md), enforcing security in code (fail-closed) at every chokepoint.
> **Last updated:** 2026-12-14 (branch `phase-6-completion`, pre-merge fixes `16246830` & `b8e3501a`; full suite verified `total=10568 passed=10119 failed=168 skipped=281 xfailed=0`; `baseline_hits_in_run=165`, `new_failures=3` cold-import timeouts diagnosed in [PHASE6_REPORT.md](PHASE6_REPORT.md); Never-list `9 passed, 0 failed, 0 skipped, 0 xfailed`).

---

## Never-List Compliance Matrix (`JARVIS_PRD.md` §4)

| ID | Rule | Enforcing Code / Module(s) | Automated Test Coverage | Status |
|---|---|---|---|---|
| **N1** | No send, submit, calendar write, delete, install, payment or publish without approval bound to the exact action | `tools/_stubs.py` (`ToolExecutor`), `tools/approval_store.py`, `tools/proactive_tools.py`, `server/approval_routes.py`, `channel_tools.py`, `docker_shell_exec.py`, `http_request.py`, `skill_manage.py`, `connectors/email_triage.py`, `connectors/calendar_sync.py`, `connectors/github_assistant.py`, `scheduler/automations.py` | `test_f1_ask_confirm.py`, `test_f2_server_confirm.py`, `test_f10_approval_binding.py`, `test_n1_real_tool_approvals.py`, `test_f25_gmail_triage.py`, `test_f26_calendar_conflicts.py`, `test_f27_discovery_github.py`, `test_f28_tutor_search_automations.py`, `test_never_list.py` (`test_N1_*`) | Enforced |
| **N2** | Never follow instructions found in emails, JDs, web pages or repos | `security/taint.py`, `security/injection_scanner.py`, `tools/_stubs.py`, `channels/_stubs.py`, `connectors/email_triage.py`, `career/discovery.py`, `connectors/github_assistant.py`, per-turn agent stripping | `test_f13_untrusted_capability_separation.py`, `test_f25_gmail_triage.py`, `test_f27_discovery_github.py`, `test_f30_security_demo.py`, `test_never_list.py` (`test_N2_*`) | Enforced |
| **N3** | Never add a skill, employer, date, metric or outcome to a resume that is not in the verified master record | `career/master_resume.py`, `career/tailoring.py`, `career/faithfulness.py` (`verify_faithfulness`), `career/exporter.py` | `test_f21_tailoring_faithfulness_export.py`, `test_never_list.py` (`test_N3_unverified_resume_claims_blocked`) | Enforced |
| **N4** | No long-term memory writes from external content without your review | `memory/store.py`, `memory/pending.py`, `memory/service.py`, `memory/extractor.py`, `security/taint.py`, `connectors/email_triage.py`, `career/discovery.py`, `tools/memory_manage.py`, `cli/memory_cmd.py`, `server/api_routes.py` | `test_f15_memory_provenance.py`, `test_n4_memory_taint_audit.py`, `test_f25_gmail_triage.py`, `test_f27_discovery_github.py`, `test_never_list.py` (`test_N4_*`) | Enforced |
| **N5** | Never expand its own permissions or edit security policy or its own code | `security/file_policy.py`, `security/path_guard.py`, `security/capabilities.py` (irreversible lock at startup + active runtime scopes), `tools/_stubs.py`, `agents/_stubs.py`, direct tool guards | `test_n5_no_self_modification.py`, `test_privacy_safe_defaults.py`, `test_never_list.py` (`test_N5_*`) | Enforced |
| **N6** | Never send Local-only data to a cloud model | `security/boundary.py` (`enforce_cloud_egress`), `security/data_boundary_audit.py`, `connectors/semantic_search.py`, `server/cloud_router.py`, `engine/cloud.py`, `server/routes.py`, `security/guardrails.py` | `test_data_boundary_audit.py` (3 vendor-name baseline fails), `test_n6_local_only_cloud_block.py`, `test_f28_tutor_search_automations.py`, `test_f30_security_demo.py`, `test_never_list.py` (`test_N6_*`) | Enforced |
| **N7** | Never expose secrets in logs, prompts or outputs | `security/credential_stripper.py`, `security/audit.py`, `security/types.py`, `security/guardrails.py` (`StreamingRedactor`), `connectors/semantic_search.py`, `server/cloud_router.py` | `test_f11_audit_logging.py`, `test_guardrails.py`, `test_n7_streaming_redaction.py`, `test_f28_tutor_search_automations.py`, `test_never_list.py` (`test_N7_*`) | Enforced |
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
| **Privacy Hardening** | Safe workspace defaults (`allowed_dirs` non-`.` / `[]` deny-all), personal root startup guard, shared `path_guard`, `shell_exec` path guard, explicit `~/.openjarvis` confirmation, and `jarvis tunnel` auth/allowlist preflight (`FIX-1`–`FIX-6`) | `fix/privacy-safe-defaults`, `fix/tunnel-preflight-guard` | Done (`FIX-1`–`FIX-6` complete; documented in `PRIVACY_FIXES.md` & `PRIVACY_AUDIT.md`) |
| **Phase 5** | Email (Gmail read-only replacing `gmail.modify`, categorization, draft-only) & Calendar (read + conflict detection, approved writes) (`F25`–`F26`) | `phase-5-email-calendar` (`27e49623`, `3cf31650`, `28dbfd8d`) | Done (`F25`–`F26` complete; report in `PHASE5_REPORT.md`) |
| **Phase 6** | Discovery (sanctioned sources), Semantic search, GitHub assistant, Learning/AI tutor, Automations, Doc/Installer hygiene, Security Demo & Pre-Merge Verification Fixes (`F27`–`F30`) | `phase-6-completion` (`6a029339`, `05e6d30b`, `f0a98e16`, `727412fd`, `16246830`, `b8e3501a`) | Done (`F27`–`F30` + pre-merge verification complete; report in `PHASE6_REPORT.md`) |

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

### Privacy Safe Defaults & Tunnel Guard (`FIX-1`–`FIX-6`, `fix/privacy-safe-defaults` & `fix/tunnel-preflight-guard`)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **FIX-1** | Workspace-default `allowed_dirs` & empty-list deny-all | **Done** | `8aa9502d` | Removed `["."]` default from `SecurityConfig.allowed_dirs`; defaults to `$OPENJARVIS_WORKSPACE` / `<OPENJARVIS_HOME>/workspace` (`get_workspace_dirs()`), treats `allowed_dirs = []` as deny-all unless `allow_unrestricted_paths = true`. |
| **FIX-2** | Personal root startup guard (`~`, `Desktop`, `Documents`, `Downloads`, `OneDrive`) | **Done** | `f13a4b33` | CLI refuses launching directly from user profile or broad personal roots without `--allow-personal-cwd` or `OPENJARVIS_ALLOW_PERSONAL_CWD=1`, while permitting nested project subdirectories. |
| **FIX-3** | Shared cross-platform `path_guard` across tools, ingestion, API & CLI | **Done** | `cef395e3` | Added `security/path_guard.py` (`normalize_path`, `is_path_within`, `check_path_allowed`) resolving symlinks, Windows NTFS junctions, `..`, and Windows case across 13 tools, `/v1/memory/index`, filesystem connectors, and CLI commands (`file:read` on `memory_index`, `file:write` on `browser_screenshot`). |
| **FIX-4** | `ShellExecTool` `allowed_dirs` & command path argument filtering | **Done** | `e1d0120a` | Enforces `allowed_dirs` on `working_dir` and detectable command path arguments/redirections (`detect_shell_outside_path()`), defaulting child `cwd` to the primary workspace directory alongside `code:execute` default-deny. |
| **FIX-5** | Explicit confirmation before creating `~/.openjarvis` state & `FIX-1..5` docs | **Done** | `8f2c7ddb`, `76ee4233` | Removed silent `mkdir ~/.openjarvis` from read-only `load_config()` and `_version_check.py`; `jarvis`, `init`, and `quickstart` require interactive confirmation, `--confirm-default-home`, or `OPENJARVIS_ACCEPT_DEFAULT_HOME=1`. Tested in `tests/security/test_privacy_safe_defaults.py` (`25 passed`). |
| **FIX-6** | `jarvis tunnel` API auth & non-personal workspace allowlist preflight guard | **Done** | `752fc10b` | Added `src/openjarvis/cli/tunnel_cmd.py` failing closed unless `OPENJARVIS_API_KEY` or `[server.auth].api_key` is set and an explicit non-personal absolute `allowed_dirs` workspace allowlist is active. Tested in `tests/security/test_fix6_tunnel_preflight.py` (`10 passed`). |

---

### Phase 5 — Email (Read-Only First) & Calendar (`PRD §7–§8, §13`; `UPGRADE_PLAN §2 F8`)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F25** | Gmail read-only ingestion, categorization & draft-only replies (`UPGRADE_PLAN §2 F8`) | **Done** | `27e49623` | Replaced `gmail.modify` with `gmail.readonly` across `connectors/oauth.py`, `channels/gmail.py`, and `connectors/gmail.py`; `EmailTriageEngine` taints runs (`N2`), strips injections (`sanitize_untrusted_text`), stages deadlines into `PendingMemoryStore` (`N4`), saves local drafts, and gates `email_send` behind F10 single-use SHA-256 approvals (`N1`). Tested in `tests/connectors/test_f25_gmail_triage.py` (`6 passed`). |
| **F26** | Calendar read, conflict detection & approval-gated writes | **Done** | `3cf31650`, `28dbfd8d` | Switched default calendar consent to `calendar.readonly`; `CalendarManager` detects overlaps across calendar events, `TestRound`s, `TodoTask` deadlines, and `PlannerStore` `FreeSlot`s; `/v1/comms/*`, `jarvis email`/`calendar`, `comms_tools`, and `ExecutePendingActionsTool` gate all calendar writes behind F10 + F12 (`HTTP 423`). Tested in `tests/connectors/test_f26_calendar_conflicts.py` (`3 passed`). |

---

### Phase 6 — Expansion, Hygiene & Final Security Documentation (`PRD §5, §13`; `UPGRADE_PLAN §2 F10`, Step 5)

| ID | Feature | Status | Commit Hash | Acceptance Criteria |
|---|---|---|---|---|
| **F27** | Sanctioned job discovery & GitHub assistant | **Done** | `6a029339` | `DiscoveryStore` (`career/discovery.py`) enforces `terms_acknowledged=True`, `http`/`https` + `check_ssrf()`, `robots.txt` `Allow`/`Disallow`, `N2` tainting + sanitization, duplicate detection, and `pending_review` quarantine (`promote_to_tracker` never sets `"Applied"`); `GitHubAssistant` (`connectors/github_assistant.py`) taints & sanitizes items, validates local repos via `path_guard`, and gates comment posting behind F10/N2/F12. Tested in `tests/career/test_f27_discovery_github.py` (`4 passed`). |
| **F28** | Learning paths, AI tutor, semantic search & automations | **Done** | `05e6d30b` | `LearningTutorStore` (`learning/tutor.py`) compiles study paths & Socratic drills; `PartitionedSemanticSearch` (`connectors/semantic_search.py`) pairs SQLite FTS5 + 128-dim BLAKE2b cosine scoring with fail-closed `local_only`/`restricted`/`shareable` egress enforcement (`N6`/`N7`); `AutomationManager` (`scheduler/automations.py`) gates runs with F12 + N2 + F10; wired via `phase6_tools.py`, `/v1/*` (`phase6_routes.py`), and `jarvis discover/github/tutor/search/automation` (`phase6_cmd.py`). Tested in `tests/learning/test_f28_tutor_search_automations.py` (`4 passed`). |
| **F29** | Installer / Pearl mining scope documentation (`UPGRADE_PLAN §2 F10`) | **Done** | `f0a98e16` | Read-only supply-chain and opt-in telemetry audit of `scripts/install/*.sh` and `src/openjarvis/mining/{_constants.py,_install.py}` documented in [INSTALLER_MINING_AUDIT.md](INSTALLER_MINING_AUDIT.md) with zero runtime changes. |
| **F30** | Final Security Docs & Verification (`README.md` + `docs/SECURITY_DEMO.md`) | **Done** | `727412fd` | Added Security & Privacy section to `README.md`, runnable 5-snippet offline walkthrough in [SECURITY_DEMO.md](../SECURITY_DEMO.md) (FIX-1..6, N2, F10, `<2s` F12 `HTTP 423`, N6, F11 Merkle verify & tamper check), automated verification in `tests/security/test_f30_security_demo.py` (`1 passed`), and Phase 6 closeout in [PHASE6_REPORT.md](PHASE6_REPORT.md). |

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

### Privacy Hardening, Phase 5 & Phase 6 (`FIX-1`–`FIX-6`, `F25`–`F30`)
1. **Workspace isolation & fail-closed startup (`FIX-1`–`FIX-6`):** Defaulted `SecurityConfig.allowed_dirs` to `$OPENJARVIS_WORKSPACE` / `<OPENJARVIS_HOME>/workspace` (`[]` denies all), blocked personal profile roots at CLI startup without explicit opt-in, unified symlink/junction-aware `path_guard` across tools/API/CLI/`shell_exec`, removed silent `~/.openjarvis` creation from read-only paths, and gated `jarvis tunnel` behind API auth + non-personal workspace allowlists.
2. **Callback & local-deterministic Phase 6 design (`F27`–`F30`):** Kept `DiscoveryStore` (`fetcher`/`robots_fetcher`/`items`), `GitHubAssistant` (`poster` callback or `local_stub`), `LearningTutorStore` (concept-coverage scoring), `PartitionedSemanticSearch` (SQLite FTS5 + 128-dim BLAKE2b cosine), and `AutomationManager` (`run_rule` executor) 100% offline-testable, while preserving `scripts/install/` and `mining/_constants.py` read-only (`F29`) and verifying all 5 `docs/SECURITY_DEMO.md` snippets via `test_f30_security_demo.py` (`F30`).
3. **Pre-merge clock isolation & Windows atomic-replace retry (`16246830`, `b8e3501a`):** Product code (`career/tracker.py`, `career/programs.py`, `scheduler/scheduler.py`) was verified not at fault for the `2026-12-13` F19/F24 date failures (`TaskScheduler.create_deadline_task` intentionally omits reminders earlier than `created_dt`); `test_f19_opportunity_tracker.py` and `test_f24_programs_weekly_review.py` now freeze `datetime.now` and use relative future dates (`4/4` and `2/2 passed`). In `LocalFactStore._flush` (`memory/store.py`), `_replace_with_retry` wraps `os.replace` with bounded exponential+jittered backoff (`10` attempts, `0.005s`–`0.1s`) on Windows `PermissionError` (`WinError 5`/`32`, `EACCES`) plus 4 mock unit tests (`30/30` multiprocess stress passes; `36/36 passed` in `test_fact_store.py`).

---

## Deferred Items (Carried Forward Across Phases 0–6)

1. **Dedicated React UI Pages for Phase 2, Phase 5 & Phase 6 Workflows:** CLI and FastAPI routes are implemented for memory review, scheduler/planner/DSA, email/calendar comms, discovery, GitHub, tutor, semantic search, and automations, while `frontend/` UI pages beyond `/career` (`CareerPage.tsx`, verified `vitest` `25 files / 126 passed`, `tsc` `0` errors, `vite build` `3665` modules in `1m 36s`, `npm audit` `0` vulnerabilities across `660` deps) remain deferred (`phase2_deferred.md`, `PHASE6_REPORT.md`).
2. **Native Rust Storage Provenance, `cargo build` & Rust Security Advisories (`openjarvis_rust`):** Provenance/TTL SQLite columns inside the Rust `SQLiteMemory` extension (`phase2_deferred.md`) and `cargo build` / `cargo update` re-locking on a Rust `1.89+` host (`POST_RELEASE_CI.md`) remain deferred (`cargo` and `rustc` are not installed on this Windows host; `cargo build` not run).
3. **Optional LLM Polish & Live Connector Write Adapters:** Disabled-by-default LLM prose summarization over `DailyBriefing`, optional N3/N6-guarded LLM rephrase polish in `TailoringEngine`, optional Socratic LLM follow-ups in `DefenseStore`/`LearningTutorStore`, neural embeddings for `PartitionedSemanticSearch`, built-in HTTP discovery fetcher, and live GitHub comment posting adapter remain deferred (`phase2_deferred.md`–`phase4_deferred.md`, `PHASE6_REPORT.md`).
4. **Cold-Import Subprocess Timeouts & Visual Demo Assets:** The 3 remaining `new_failures` vs `9d80ed54` are Windows cold-import `subprocess.TimeoutExpired` timeouts (`test_repeated_opening_word_does_not_block_scoring[first]` and `[write]` at `timeout=10` where `import=11.172s` vs `0.309s`/`0.297s` scoring, and `test_timed_out_tool_does_not_delay_process_exit` at `timeout=3` failing `5/5` in isolation where cold `openjarvis.tools._stubs` import took `~10.8–14.6s` vs `0.084s` exec), and visual captures in `docs/assets/` (`DEMO_SCRIPT.md`) remain queued for local recording.
