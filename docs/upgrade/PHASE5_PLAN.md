# Phase 5 Implementation Plan (`F25`–`F26`: Email Read-Only First & Calendar)

> **Branch:** `phase-5-email-calendar` (stacked on `fix/tunnel-preflight-guard`)  
> **Sources:** `UPGRADE_PLAN.md` (`§2 F8`, `§3`), `docs/JARVIS_PRD.md` (`§4 N1–N4`, `§7`, `§8`), `docs/upgrade/PROGRESS.md`

---

## Dependency Graph
```text
F8 (`gmail.modify` removal -> read-only OAuth) ──▶ F25 (Email Triage, Pending Deadlines & F10 Draft-Send)
                                                          │
F16/F17/F19 (`TaskScheduler`, `FreeSlot`, `TestRound`) ──┴──▶ F26 (Calendar Read, Conflict Detection & F10 Writes)
```
*(Reuses Phase 0–4 security primitives: `ApprovalStore` F10 hash binding, `AuditLogger` F11 Merkle chain, `KillSwitch` F12 halt/`HTTP 423`, `RunTaintState` F13/`N2`, `PendingMemoryStore` F15/`N4`, `injection_scanner`, `CareerTrackerStore` `TestRound`, `TaskScheduler`, `PlannerStore` `FreeSlot`, `GmailConnector`, `GmailChannel`, and `GCalendarConnector`.)*

---

## F25 — Read-Only Gmail Scope, Triage, Deadline Staging & Draft-Only Replies (`N1`, `N2`, `N4`)
1. **Remove broad `gmail.modify` & default write `calendar` OAuth scopes (`UPGRADE_PLAN §2 F8`, `PRD §8`):**
   - Replace `"https://www.googleapis.com/auth/gmail.modify"` with `"https://www.googleapis.com/auth/gmail.readonly"` in `src/openjarvis/connectors/oauth.py` (`GOOGLE_ALL_SCOPES`), `src/openjarvis/channels/gmail.py` (`READONLY_SCOPES`), and verify `src/openjarvis/connectors/gmail.py` requests read-only scopes.
   - Remove silent auto-mutation in `GmailChannel._poll_loop()` (no `messages.modify(removeLabelIds=["UNREAD"])` during inbox polling; track seen IDs locally in memory instead) and enforce fail-closed `KillSwitch` + `RunTaintState` (`N2`) checks on `GmailChannel.send()`.
   - Update `tests/connectors/test_gmail.py::test_auth_url_returns_string` from the legacy `"gmail.modify" in url` assertion to `"gmail.readonly" in url` and `"gmail.modify" not in url` (documented in `PHASE5_REPORT.md`).
2. **Email Triage, Injection Scanning & Pending Deadline Extraction (`src/openjarvis/connectors/email_triage.py`):**
   - `EmailTriageEngine` ingests synced `GmailConnector` documents or raw message payloads, marks active `RunTaintState` as tainted (`N2`), runs `scan_untrusted_text()` to detect/neutralize prompt injection payloads, and categorizes messages (`assessment_invite`, `interview_invite`, `application_update`, `deadline_alert`, `program_notice`, `recruiter_reply`, `newsletter`, `general`).
   - Automatically extracts candidate dates/deadlines/rounds and stages them ONLY as `PendingMemoryItem` records in `PendingMemoryStore` (`target_kind="deadline_task"` / `"test_round"`, `status="pending"`), never writing unconfirmed external content directly into memory/tasks (`N4`). Explicit `confirm_staged_deadline(..., actor="user", user_confirmed=True)` promotes accepted items into `TaskScheduler` / `CareerTrackerStore`.
3. **Draft-Only Replies & F10 Approval-Gated Send (`N1`):**
   - `create_draft()` stores local reply drafts (`email_drafts` in SQLite `email_triage.db`) without sending.
   - Sending requires queuing via `ApprovalStore.queue_action(action_type="email_send", payload={...}, tier="high", target=recipient)` (SHA-256 bound, single-use, 15-min TTL) and consuming in an untainted step via `execute_approved_send()`, gated behind `KillSwitch` (`N1`, `F10`, `F11`, `F12`), plus wiring `email_send` in `ExecutePendingActionsTool`.

## F26 — Calendar Read, Conflict Detection & Approval-Gated Writes (`N1`, `F10`, `F12`)
1. **Unified Calendar Read & Conflict Detector (`src/openjarvis/connectors/calendar_sync.py`):**
   - `CalendarManager` aggregates normalized events (`CalendarEventRecord`) from `GCalendarConnector` sync payloads / local store (`calendar_sync.db`) or offline event feeds without calling mutating APIs.
   - `detect_conflicts()` checks overlaps across: external calendar events, scheduled `CareerTrackerStore` `TestRound` interviews/assessments, pending `TaskScheduler` `TodoTask` deadlines, and recurring `PlannerStore` `FreeSlot` windows (`event_overlap`, `test_round_clash`, `outside_free_slot`).
2. **Approval-Gated Calendar Writes (`N1`, `F10`, `F11`, `F12`):**
   - Proposing `calendar_create`, `calendar_update`, `calendar_accept`, or `calendar_decline` stages a draft proposal and queues a `TIER_HIGH` `PendingAction` bound by SHA-256 hash to `{calendar_id, event_id, title, start_at, end_at, attendees}`.
   - Execution checks `KillSwitch`, consumes single-use `ApprovalStore` hash token (tamper/expiry/replay fail closed), audits via `AuditLogger` (`F11`), and wires `calendar_create` / `calendar_update` alongside `calendar_accept` / `calendar_decline` in `ExecutePendingActionsTool`.

## Surface Wiring & Verification
- **Tools (`src/openjarvis/tools/comms_tools.py` + `tools/__init__.py` + `security/capabilities.py` + `security/taint.py`):**
  - `email_triage_read` (`[memory:read, memory:write, network:fetch]`, marks run tainted)
  - `email_draft_reply` (`[memory:write]`, draft-only — never sends)
  - `calendar_check_conflicts` (`[memory:read]`)
- **FastAPI Router (`src/openjarvis/server/comms_routes.py`, mounted in `include_all_routes`):** `/v1/comms/email/{triage,drafts,send}` and `/v1/comms/calendar/{events,conflicts,writes,writes/{id}/execute}` with F12 `HTTP 423` + F10 validation.
- **CLI (`src/openjarvis/cli/comms_cmd.py` -> `jarvis email`, `jarvis calendar` registered in `cli/__init__.py`):** triage, draft, queue/send with `--approval-id`, events, conflicts, queue-write/execute-write.
- **Tests:** `tests/connectors/test_f25_gmail_triage.py`, `tests/connectors/test_f26_calendar_conflicts.py`, `tests/connectors/test_gmail.py`, `tests/channels/test_tier1_gmail.py`, `tests/security/test_capabilities.py`, `tests/security/test_never_list.py`, `tests/tools/test_tool_registration.py`.
