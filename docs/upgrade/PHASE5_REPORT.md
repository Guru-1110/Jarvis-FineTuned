# Phase 5 Closeout Report (`F25`–`F26`: Read-Only Email & Calendar)

> **Branch:** `phase-5-email-calendar` (stacked on `fix/tunnel-preflight-guard`)  
> **PRD Reference:** [docs/JARVIS_PRD.md](../JARVIS_PRD.md) (`§4 N1–N4`, `§7`, `§8`), [`UPGRADE_PLAN.md`](../../UPGRADE_PLAN.md) (`§2 F8`)

---

## 1. Executive Summary

Phase 5 completed **`F25`** (removing broad `gmail.modify` & write `calendar` OAuth defaults, read-only Gmail triage with prompt-injection stripping `N2` and `PendingMemoryStore` deadline staging `N4`, plus draft-only replies behind single-use SHA-256 `ApprovalStore` `N1` tokens) and **`F26`** (calendar event sync, conflict detection across events/`TestRound`s/`TodoTask`s/`FreeSlot`s, and F10/F12-gated calendar writes).

---

## 2. Implemented Scope

| ID | Key Changes & Files | Security Guarantees Verified |
|---|---|---|
| **F25 (`F8`)** | Replaced `gmail.modify` with `gmail.readonly` in [`src/openjarvis/connectors/oauth.py`](../../src/openjarvis/connectors/oauth.py) (`GOOGLE_ALL_SCOPES`), [`src/openjarvis/channels/gmail.py`](../../src/openjarvis/channels/gmail.py) (`READONLY_SCOPES`, removed automatic `UNREAD` label mutation), and [`src/openjarvis/connectors/gmail.py`](../../src/openjarvis/connectors/gmail.py). Added `sanitize_untrusted_text()` in [`src/openjarvis/security/injection_scanner.py`](../../src/openjarvis/security/injection_scanner.py) and [`src/openjarvis/connectors/email_triage.py`](../../src/openjarvis/connectors/email_triage.py) (`EmailTriageEngine`). Updated legacy `test_gmail.py::test_auth_url_returns_string` (`gmail.modify` -> `gmail.readonly`). | Triage taints `RunTaintState` (`N2`), strips injections, stages deadlines only in `PendingMemoryStore` (`N4`), requires `user_confirmed=True` to promote tasks, and enforces F10 SHA-256 single-use approvals + F12 KillSwitch for `email_send` (`N1`). |
| **F26** | Changed default calendar OAuth scope in `GOOGLE_ALL_SCOPES` to `calendar.readonly`; added `KillSwitch`/`RunTaintState` mutation guards in [`src/openjarvis/connectors/gcalendar.py`](../../src/openjarvis/connectors/gcalendar.py); added [`src/openjarvis/connectors/calendar_sync.py`](../../src/openjarvis/connectors/calendar_sync.py) (`CalendarManager`), [`src/openjarvis/tools/comms_tools.py`](../../src/openjarvis/tools/comms_tools.py), [`src/openjarvis/server/comms_routes.py`](../../src/openjarvis/server/comms_routes.py) (`/v1/comms/*`), [`src/openjarvis/cli/comms_cmd.py`](../../src/openjarvis/cli/comms_cmd.py) (`jarvis email`, `jarvis calendar`), and `ExecutePendingActionsTool` executors in [`src/openjarvis/tools/proactive_tools.py`](../../src/openjarvis/tools/proactive_tools.py). | Detects overlaps across calendar events, `TestRound` interviews, `TodoTask` deadlines, and `PlannerStore` `FreeSlot`s; gates `calendar_create`/`calendar_update`/`calendar_accept`/`calendar_decline` behind F10 single-use hash approvals + F12 KillSwitch (`HTTP 423`). |

---

## 3. Verification Results

- **Ruff Lint & Format:** `All checks passed!`, `1499 files already formatted`
- **Targeted Windows Phase 5 + Security Suite (`task-1864`):** `167 passed, 45 skipped` (`test_f25_gmail_triage.py`, `test_f26_calendar_conflicts.py`, `test_gmail.py`, `test_gcalendar.py`, `test_tier1_gmail.py`, `test_connectors_router_oauth.py`, `test_capabilities.py`, `test_never_list.py`, `test_tool_registration.py`, `test_proactive_tools.py`, `test_f13_untrusted_capability_separation.py`)
- **Extended Windows Approval/KillSwitch/E2E Regression (`task-1868`):** `74 passed` (`test_gmail_rate_limits.py`, `test_tool_resolver.py`, `test_f10_approval_binding.py`, `test_f12_kill_switch.py`, `test_smoke_flow.py`, `test_f25_gmail_triage.py`, `test_f26_calendar_conflicts.py`, `test_never_list.py`)
- **Ubuntu WSL Verification (`task-1871`):** `47 passed` (`test_f25_gmail_triage.py`, `test_f26_calendar_conflicts.py`, `test_gmail.py`, `test_gcalendar.py`, `test_never_list.py`)
