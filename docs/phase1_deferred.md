# Phase 1 Deferred Work (`N4` / Phase 2 `F15`)

> **Date:** 2026-12-04 (branch `phase-1`, A5 commit)
> **PRD Reference:** `docs/JARVIS_PRD.md` (`N4`), `docs/upgrade/PROGRESS.md` (`F15`)

---

## What Phase 1 (A5 Minimal) Enforces Today

To ensure PRD Never-list **N4** (*"No long-term memory writes from external content without your review"*) is fail-closed before Phase 1 closeout without pulling Phase 2's full schema/UX scope into Phase 1, A5 enforces:

1. **Tainted Run & External-Source Review Gate on Memory-Write Tools** (`src/openjarvis/security/taint.py`, `src/openjarvis/tools/_stubs.py`):
   - Mutating memory tools (`memory_manage` non-`read`, `user_profile_manage` non-`read`, `memory_store`, `memory_index`, `kg_add_entity`, `kg_add_relation`) require explicit user review / bound F10 approval whenever the active run is tainted (`RunTaintState`) or when `source` names an external origin (`email`, `channel`, `web`, etc.).
   - Unapproved tainted writes are blocked fail-closed and emit an F11 Merkle audit record (`AuditEventType.TOOL_CALL_DENIED`, `error_code="UntrustedMemoryWriteBlocked"`).
   - Direct `.execute()` invocations inside an active tainted `run_taint_scope` also block fail-closed unless entered through an approved `ToolExecutor` execution scope.

2. **Automatic Memory Extraction Quarantine & Audit** (`src/openjarvis/memory/service.py`):
   - `MemoryService.submit(..., source=..., tainted=...)` classifies exchanges from external origins (`channel:*`, `email:*`, `web:*`, etc.) or tainted runs as untrusted.
   - Extracted facts from external/tainted exchanges are never promoted to `TRUST_AUTO`; they are stored exclusively under `TRUST_UNTRUSTED` (excluded from model-facing recall) and audited in F11 (`error_code="UntrustedMemoryQuarantined"`).

---

## Explicitly Deferred to Phase 2 (`F15`)

Per `docs/upgrade/PROGRESS.md` **F15** (*Memory provenance, expiry & user-confirmed writes*), the following work remains in Phase 2 (`phase-2` branch):

1. **Full Memory Provenance Metadata Schema** (`memory/store.py`, `memory/service.py`, `memory/extractor.py`):
   - Persist first-class fields on every stored record: `source`, `source_type`, `confidence`, `expires_at`, and `confirmed_by`.
2. **Pending-Suggestion Queue & User Review UX**:
   - Store unconfirmed external/tainted memory proposals in a dedicated pending-suggestions queue rather than immediately mutating `MEMORY.md` / primary knowledge tables, plus CLI (`jarvis memory review`) and server endpoints (`/v1/memory/pending`) to accept, edit, or reject proposals into `TRUST_TRUSTED` long-term memory.
3. **Time-Based Memory Expiry & Pruning**:
   - Automatic TTL enforcement (`expires_at`) during recall and background cleanup sweeps.
