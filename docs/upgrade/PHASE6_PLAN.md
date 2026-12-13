# Phase 6 Implementation Plan (`F27`–`F30`: Discovery, Tutor, Search, Automations, Hygiene & Final Docs)

> **Branch:** `phase-6-completion` (stacked on `phase-5-email-calendar`)  
> **Sources:** `UPGRADE_PLAN.md` (`§2 F10`, `§3`, `§4`), `docs/JARVIS_PRD.md` (`§4 N1–N8`, `§5`, `§6.5`, `§13`), `docs/upgrade/PROGRESS.md`

---

## Dependency Graph
```text
FIX-3 (`path_guard`) + SSRF + N2 (`RunTaintState`) + F19 (`CareerTrackerStore`) ──▶ F27 (Discovery & GitHub Assistant)
F18 (`DSAEngine`) + N6 (`enforce_cloud_egress`/`strip_pii_for_cloud`) + F10/F12   ──▶ F28 (Tutor, Semantic Search & Automations)
`scripts/install/` + `src/openjarvis/mining/_constants.py` (read-only audit)   ──▶ F29 (`docs/upgrade/INSTALLER_MINING_AUDIT.md`)
All Phase 0–6 Security Gates + FIX-1–6 + Full Suite Verification               ──▶ F30 (`docs/SECURITY_DEMO.md`, `README.md`, Reports)
```

---

## F27 — Sanctioned Job Discovery & GitHub Assistant (`N1`, `N2`, `N4`)
1. **Sanctioned Discovery (`src/openjarvis/career/discovery.py`):**
   - `DiscoveryStore` (SQLite `discovery.db`) with explicit source allowlist (`register_source` requiring `terms_acknowledged=True`, `enabled=True`), `http`/`https` scheme validation, `check_ssrf()` private/metadata IP block, and `robots.txt` `Disallow` parser (`is_url_allowed_by_robots()`).
   - `ingest_source_items()` marks active `RunTaintState` tainted (`N2`), sanitizes untrusted payloads via `sanitize_untrusted_text()`, checks duplicates against `CareerTrackerStore.find_duplicates()`, and quarantines discoveries as `pending_review` (`promote_to_tracker(..., actor="user", user_confirmed=True)` creates `"Discovered"` records; never sets `"Applied"`).
2. **GitHub Assistant (`src/openjarvis/connectors/github_assistant.py`):**
   - `GitHubAssistant` summarizes untrusted notifications/issues/PRs while tainting the active run (`N2`) and sanitizing bodies (`sanitize_untrusted_text()`).
   - `create_comment_draft()` + `queue_comment_approval()` + `execute_approved_comment()` enforces draft-only staging behind F10 single-use SHA-256 `ApprovalStore` tokens, `RunTaintState` checks, F11 audit logging, and F12 `KillSwitch` (`N1`).
   - `inspect_workspace_repo()` validates repository paths via `security.path_guard.resolve_allowed_path()` (`FIX-3`).

## F28 — Learning Paths, AI Tutor, Partitioned Semantic Search & Automations (`N1`, `N6`, `N7`, `F10`, `F11`, `F12`)
1. **Learning Paths & Socratic AI Tutor (`src/openjarvis/learning/tutor.py`):**
   - `LearningTutorStore` (SQLite `tutor.db`) builds prioritized study plans from `DSAEngine.weak_patterns()` and upcoming `CareerTrackerStore` `TestRound`s, plus offline Socratic coding/concept drill sessions (`start_drill_session`, `request_hint`, `submit_drill_answer`).
2. **N6-Partitioned Semantic Search (`src/openjarvis/connectors/semantic_search.py`):**
   - `PartitionedSemanticSearch` (SQLite FTS5 + deterministic pure-Python dense/hashed-ngram cosine scoring) tags every document with `local_only`, `restricted`, or `shareable` (`cloud_safe`).
   - Enforces N6 boundaries on `cloud_egress=True` / `prepare_for_cloud()`: `local_only` fails closed (`SecurityBlockError` + F11 audit + `SECURITY_ALERT` + `enforce_cloud_egress()`), `restricted` strips PII/secrets (`strip_pii_for_cloud()` + N7 redaction) when explicitly permitted or fails closed otherwise, and `shareable`/`cloud_safe` passes cleanly.
3. **Approval & Kill-Switch-Gated Automations (`src/openjarvis/scheduler/automations.py`):**
   - `AutomationManager` (SQLite `automations.db`) runs local read-only automations while blocking external/mutating actions unless a valid single-use SHA-256 F10 `approval_id` is supplied and consumed (`N1`), and halts immediately when `KillSwitch.is_engaged()` is True (`F12`), recording Merkle events (`F11`).

## Surface Wiring & Verification
- **Tools (`src/openjarvis/tools/phase6_tools.py` + `tools/__init__.py` + `security/capabilities.py` + `security/taint.py`):** `job_discover`, `semantic_search_local`.
- **FastAPI Router (`src/openjarvis/server/phase6_routes.py`, mounted in `include_all_routes`):** `/v1/discovery/*`, `/v1/github/*`, `/v1/learning/*`, `/v1/search/semantic`, `/v1/automations/*` with F12 `HTTP 423`.
- **CLI (`src/openjarvis/cli/phase6_cmd.py` -> `jarvis discover`, `jarvis github`, `jarvis tutor`, `jarvis search`, `jarvis automation` registered in `cli/__init__.py`).**

## F29 & F30 — Hygiene Audit, Security Demo & Closeout
- **F29 (`docs/upgrade/INSTALLER_MINING_AUDIT.md`):** Read-only audit of `scripts/install/` and `src/openjarvis/mining/_constants.py` (no runtime edits).
- **F30 (`docs/SECURITY_DEMO.md`, `README.md`, `docs/upgrade/PHASE6_REPORT.md`, `docs/upgrade/PROGRESS.md`, `docs/upgrade/FINAL_REPORT.md`, `CHANGELOG.md`):** Runnable offline security walkthrough + verified full-suite report.
