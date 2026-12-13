<div align="center">
  <img alt="OpenJarvis" src="assets/OpenJarvis_Horizontal_Logo.png" width="360">

  <h1>Jarvis-FineTuned — Local-First Personal & Career AI</h1>

  <p><b>A security-hardened fork of <a href="https://github.com/open-jarvis/OpenJarvis">OpenJarvis</a> adding fail-closed agent guardrails (N1–N8), deterministic scheduling &amp; DSA spaced repetition, an unhallucinated ATS resume &amp; placement engine, read-only email/calendar triage, and partitioned semantic search.</b></p>

  <p>
    <a href="https://github.com/Guru-1110/Jarvis-FineTuned/actions/workflows/ci.yml"><img src="https://github.com/Guru-1110/Jarvis-FineTuned/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0 License"></a>
    <img src="https://img.shields.io/badge/python-3.11%E2%80%933.13-blue" alt="Python 3.11-3.13">
    <img src="https://img.shields.io/badge/release-jarvis--v1.0.0-informational" alt="Release jarvis-v1.0.0">
  </p>
</div>

> **Fork Notice & Upstream Attribution:** This repository (`Guru-1110/Jarvis-FineTuned`) is my personal fork and upgrade of Stanford Scaling Intelligence Lab's [open-jarvis/OpenJarvis](https://github.com/open-jarvis/OpenJarvis), licensed under the [Apache License 2.0](LICENSE). All Phase 0–6 security hardening, privacy defaults, career workflows, read-only email/calendar, discovery/tutor/search/automations, tests, and fork CI changes (`F1`–`F30`) were built on top of the inherited local inference, agent runtime, and CLI foundation.

---

## What I Built (Phases 0–6, `F1`–`F30`)

- **Fail-Closed Security Core (`F1`–`F14`, `N1`–`N8`):** Replaced auto-approved tool callbacks with default-deny `CapabilityPolicy`, AST-validated subprocess REPL isolation, SHA-256 parameter-bound single-use approvals (`900s` TTL), tamper-evident Merkle audit logging, a `<= 2.0s` kill switch (`HTTP 423`), and sticky untrusted-run capability stripping.
- **Quarantined Memory & Quiet-Hours Scheduler (`F15`–`F16`, `N4`):** Added provenance metadata (`source`, `confidence`, `expires_at`, `confirmed_by`) with TTL pruning and `TRUST_UNTRUSTED` staging queues requiring human review, plus recurring deadline tasks generating `7d`/`1d`/`2h` reminders deferred during quiet hours.
- **Free-Slot Planner & Spaced DSA Engine (`F17`–`F18`):** Built duration-fitted daily scheduling over recurring weekly free slots, zero-fabrication grounded daily briefings, and `1/3/7/21`-day spaced DSA repetition with automatic hint-failure resets and weak-pattern ranking.
- **Verified Career Core & ATS Export (`F19`–`F21`, `N3`, `N6`):** Implemented a SQLite+FTS5 13-stage placement tracker (manual-only `Applied` gate), 3-variant master resume store, injection-sanitizing JD gap analyzer with reversible cloud PII stripping, and independent `verify_faithfulness()` blocking ungrounded claims before single-page `.docx`/`.pdf` export.
- **Interview Defense, Prep Kits & Weekly Review (`F22`–`F24`, `N8`):** Enforced Socratic explain-it checks gating `"interview-ready"` flags (`DefenseRequiredError`), auto-assembled one-page company prep sheets from `TestRound` syllabi + weak DSA patterns, tracked pausable programs, and exposed grounded weekly reviews via CLI, FastAPI (`/v1/career/*`), and React UI (`/career`).
- **Privacy Safe Defaults (`FIX-1`–`FIX-6`):** Removed `"."` from default `allowed_dirs` (defaults to `$OPENJARVIS_WORKSPACE` / `$OPENJARVIS_HOME/workspace`; empty `[]` denies all), blocked personal root startup without override, unified `path_guard` across tools & `shell_exec`, and gated `jarvis tunnel start` behind API auth + explicit allowlist.
- **Read-Only Email Triage & Calendar Conflicts (`F25`–`F26`, `F8`, `N1`, `N2`, `N4`):** Replaced `gmail.modify` & write `calendar` OAuth scopes with `gmail.readonly` and `calendar.readonly`, added injection-stripping email categorization with `PendingMemoryStore` deadline staging, draft-only replies behind `F10` approvals, cross-schedule conflict detection (`/v1/comms/*`), and `jarvis email` / `jarvis calendar`.
- **Sanctioned Discovery, GitHub Assistant, Tutor, N6 Search & Automations (`F27`–`F30`):** Added SSRF + `robots.txt` + terms-gated job discovery feeds (`N2` tainted quarantine), read-first GitHub triage & F10-gated comment drafts, Socratic study-path tutoring, hybrid FTS5+cosine semantic search enforcing `local_only`/`restricted`/`shareable` egress rules (`N6`/`N7`), kill-switch/F10-gated automations (`/v1/*` & `jarvis discover/github/tutor/search/automation`), read-only installer/Pearl audit ([`INSTALLER_MINING_AUDIT.md`](docs/upgrade/INSTALLER_MINING_AUDIT.md)), and the runnable security demo ([`SECURITY_DEMO.md`](docs/SECURITY_DEMO.md)).

---

## Architecture

```mermaid
flowchart TD
    UI["CLI & React Web UI (/career)"] --> API["FastAPI Server (/v1/* & Auth/Host Guard)"]
    API --> KS["Global Kill Switch (<=2s halt, HTTP 423)"]
    API --> Exec["Agent & ToolExecutor (Capabilities + RunTaintState)"]
    Exec --> App["ApprovalStore (SHA-256 Param Bound, 900s TTL)"]
    Exec --> Bnd["BoundaryGuard & CredentialStripper (N6/N7 Egress)"]
    Exec --> Audit["Merkle AuditLogger (audit.db, Fail-Closed)"]

    API --> Career["Career Engine (Tracker, MasterResume, JD, Tailor, Defense, PrepKit)"]
    API --> Sched["TaskScheduler & QuietHours (scheduler.db)"]
    API --> Plan["PlannerStore & DSAEngine (planner.db, dsa.db)"]
    API --> Mem["LocalFactStore & PendingMemoryStore (N4 Quarantine)"]

    Career --> Faith["verify_faithfulness (N3) -> ATS DOCX/PDF + SHA-256"]
    Career --> Sched
    Plan --> Sched
```

Key architectural invariants:
- External inputs (JDs, web pages, emails) mark `RunTaintState` tainted (`N2`) and strip send/write/shell/exec capabilities from model tool schemas and runtime executors.
- Cloud-bound career prompts strip phones, addresses, and credentials (`strip_pii_for_cloud()` + `enforce_cloud_egress()`) while keeping `local_only` payloads on-device (`N6`).
- Every sensitive block, approval, export check, and kill-switch toggle writes a SHA-256 chained Merkle audit record (`audit.db`).

---

## Quickstart

Prerequisites: **Python 3.11–3.13**, **[uv](https://docs.astral.sh/uv/)**, **Git**, optional **Ollama** for local inference, and **Node.js 22.22+** (only for the web UI).

### Windows (PowerShell)

```powershell
git clone https://github.com/Guru-1110/Jarvis-FineTuned.git
cd Jarvis-FineTuned
uv venv
uv sync --extra dev --extra server
```

### Linux / macOS

```bash
git clone https://github.com/Guru-1110/Jarvis-FineTuned.git
cd Jarvis-FineTuned
uv venv
uv sync --extra dev --extra server
```

### Initialize Configuration (`~/.openjarvis/config.toml`)

```powershell
# Windows (PowerShell) — use Linux/macOS bash with the same uv commands
uv run jarvis init --preset morning-digest-minimal --force
uv run jarvis --version
```

Essential fork settings in `~/.openjarvis/config.toml` (`%USERPROFILE%\.openjarvis\config.toml` on Windows):

```toml
[engine]
default = "ollama"

[server]
host = "127.0.0.1"
port = 8000

[security]
enabled = true
mode = "redact"                  # "redact" | "warn" | "block"
enforce_tool_confirmation = true # SHA-256 param-bound single-use approvals
merkle_audit = true              # Fail-closed Merkle audit chain
ssrf_protection = true
# allowed_dirs defaults to $OPENJARVIS_WORKSPACE (or $OPENJARVIS_HOME/workspace);
# never "." — set explicit workspace folders, and [] denies all path access:
# allowed_dirs = ["/path/to/dedicated/workspace"]
allow_unrestricted_paths = false

[security.capabilities]
enabled = true
default_deny = true

[scheduler]
enabled = true
quiet_hours_enabled = true
quiet_hours_start = "22:00"
quiet_hours_end = "07:00"
quiet_hours_timezone = "Asia/Kolkata"
reminder_offsets = ["7d", "1d", "2h"]
```

### First Commands & Verified Output

All commands below were executed against an isolated local store (`$env:OPENJARVIS_HOME`):

```powershell
uv run jarvis career add "Acme Corp" "Backend Engineer Intern" --deadline "2026-12-20T18:00:00+00:00"
uv run jarvis dsa log "LRU Cache" --pattern sliding_window --brute "Scan list" --final "Hash map + DLL" --minutes 30 --hint
uv run jarvis plan add-slot mon 18:00 19:30 --type evening_study --label "DSA Review"
uv run jarvis halt --reason "quick demo check"
uv run jarvis killswitch release --actor user --confirm
```

Observed output:

```text
Preset 'morning-digest-minimal' installed to ...\config.toml
Added opp_65dbafbe745a: Acme Corp — Backend Engineer Intern [Discovered]
Logged dsa_1351bede47: LRU Cache
Added slot slot_7a407d0f67: DSA Review (90 min, evening_study)
KILL SWITCH ACTIVE (actor=cli:<user>, at=2026-12-06T18:06:40.642691+00:00)
  reason: quick demo check
KILL SWITCH RELEASED (released_by=user, at=2026-12-06T18:06:45.752189+00:00)
```

Start the API server and React UI (`http://localhost:5173/career`):

```powershell
# Terminal 1: FastAPI backend (/v1/* and /v1/career/*)
uv run jarvis serve --host 127.0.0.1 --port 8000

# Terminal 2: React frontend
cd frontend
npm install
npm run dev
```

<details>
<summary>CLI Cheat Sheet (career, plan, dsa, scheduler, memory, killswitch)</summary>

```powershell
# Career tracker, resume tailoring & defense
uv run jarvis career list
uv run jarvis career status <opp_id> "Applied" --confirm-applied
uv run jarvis career add-round <opp_id> "Online Assessment" --at "2026-12-25T10:00:00+00:00" --section "DSA"
uv run jarvis career master-add project "Distributed Queue" --org "NIT Lab" --skills "Python,SQL" --variant sde_fullstack --bullet "Processed 5000 jobs/hr with SQL leases."
uv run jarvis career jd-analyze --text "<pasted JD>" --variant sde_fullstack
uv run jarvis career tailor <jd_id> --variant sde_fullstack --opp-id <opp_id>
uv run jarvis career export <draft_id> --out-dir .\exports --format docx --format pdf
uv run jarvis career defense-start project <item_id>
uv run jarvis career prep-kit "Acme Corp" --opp-id <opp_id>
uv run jarvis career weekly-review

# Planner, DSA & scheduler
uv run jarvis plan today
uv run jarvis plan briefing
uv run jarvis dsa due
uv run jarvis dsa resolve <revision_id> --hint-free --minutes 18
uv run jarvis scheduler add-task "Submit form" --deadline "2026-12-20T18:00:00+00:00" --minutes 30 --priority 3
uv run jarvis scheduler reminders --evaluate

# Memory quarantine & emergency halt
uv run jarvis memory review
uv run jarvis halt --reason "Stop tools immediately"
uv run jarvis killswitch status
```

</details>

---

## Security & Privacy Architecture

See the dedicated walkthrough and security docs:
- **Runnable Security Demo:** [`docs/SECURITY_DEMO.md`](docs/SECURITY_DEMO.md) — offline verification of `FIX-1`–`FIX-6` workspace isolation, `N2` tainting + prompt-injection stripping, `F10` single-use SHA-256 approvals, `< 2s` `F12` kill switch (`HTTP 423`), `N6` `local_only` egress block, and `F11` Merkle audit chain tamper detection.
- **Dedicated Data Setup & Privacy Guarantees:** [`docs/upgrade/PRIVACY_SETUP.md`](docs/upgrade/PRIVACY_SETUP.md) & [`docs/upgrade/PRIVACY_FIXES.md`](docs/upgrade/PRIVACY_FIXES.md) — configuring isolated `OPENJARVIS_HOME` / `OPENJARVIS_WORKSPACE` folders so personal directories are never indexed or accessed by default.
- **Installer & Mining Audit (`F29`):** [`docs/upgrade/INSTALLER_MINING_AUDIT.md`](docs/upgrade/INSTALLER_MINING_AUDIT.md) — read-only supply-chain and opt-in telemetry verification of `scripts/install/` and `openjarvis/mining/`.

---

## Demo

For the interactive security verification demo, follow [`docs/SECURITY_DEMO.md`](docs/SECURITY_DEMO.md).

*Optional visual captures in [`docs/assets/`](docs/assets/) are queued for local screen recording (commands documented in [`docs/upgrade/DEMO_SCRIPT.md`](docs/upgrade/DEMO_SCRIPT.md)):*

| Capture | Path | Shows |
|---|---|---|
| End-to-End Flow GIF | `![End-to-End Demo](docs/assets/demo.gif)` | CLI + API + kill switch & audit flow |
| Career Workspace | `![Career Dashboard](docs/assets/career-dashboard.png)` | Opportunities, ATS export versions, weekly review (`/career`) |
| Explain-It Defense Gate | `![Defense Mode](docs/assets/defense-gate.png)` | N8 blocked `not defended yet` -> user pass -> `defended` |
| Kill Switch & Merkle Log | `![Kill Switch Halt](docs/assets/kill-switch-audit.png)` | `<2s` halt (`423`) + verified `audit.db` hash chain |

**Recording TODO checklist (see full commands & FFmpeg workflow in [`docs/upgrade/DEMO_SCRIPT.md`](docs/upgrade/DEMO_SCRIPT.md)):**
- [ ] Record `docs/assets/demo.gif`: run `jarvis career weekly-review`, trigger `jarvis halt`, probe blocked route (`423`), then `jarvis killswitch release --actor user --confirm`.
- [ ] Capture `docs/assets/career-dashboard.png`: start `jarvis serve` + `frontend` (`http://localhost:5173/career`) with sample opportunities, prep kit, and weekly review cards populated.
- [ ] Capture `docs/assets/defense-gate.png`: terminal output showing `defense-ready` blocked with `DefenseRequiredError` (`N8`), then unlocked after `defense-submit` + `defense-grade --pass`.
- [ ] Capture `docs/assets/kill-switch-audit.png`: terminal output running `uv run pytest tests/e2e/test_smoke_flow.py tests/security/test_never_list.py -v`.

---

## Testing & Quality

Verified on Windows (Python `3.12.10`) against upstream baseline snapshot `9d80ed54` (`168` pre-existing platform/Rust/network failures recorded in [`tests/baseline_failures.txt`](tests/baseline_failures.txt)):

| Suite / Check | Command | Latest Result |
|---|---|---|
| **Never-List Hard Gate (`N1`–`N8`)** | `uv run pytest tests/security/test_never_list.py -q` | **`9 passed, 0 failed, 0 xfailed`** |
| **Offline E2E Smoke (`a`–`g`)** | `uv run pytest tests/e2e/test_smoke_flow.py -q` | **`1 passed, 0 failed`** |
| **Full Suite vs Baseline** | `uv run pytest -q --tb=line --junitxml=...` + [`scripts/ci/check_junit_baseline.py`](scripts/ci/check_junit_baseline.py) | **`10,060 passed, 165 failed (all in baseline), 281 skipped, 0 xfailed` — `new_failures = 0` (`69.20%` coverage)** |
| **Frontend Suite (`frontend/`)** | `npm audit`, `npm run test -- --run`, `npx tsc --noEmit` | **`0` vulns, `25 test files / 126 passed`, `0` TS errors** |
| **Lint & Static Security** | `uv run ruff check src/ tests/` & `bandit -r src/openjarvis -lll -iii` | **Clean (`1489` files formatted, `0` High/High findings)** |

Run the security gate and baseline-compared suite locally:

```powershell
# 1. Hard gate: all 8 PRD Never-list invariants + PRD meta-test
uv run pytest tests/security/test_never_list.py -q --junitxml=never-list.xml
uv run python scripts/ci/check_junit_baseline.py --junit never-list.xml --strict --expected-passed 9

# 2. Offline E2E smoke test (Career, MasterResume, N2/N3/N6/N8, Kill Switch, Merkle Audit)
uv run pytest tests/e2e/test_smoke_flow.py -q

# 3. Full suite compared against recorded pre-existing baseline (fails only if new_failures > 0)
uv run pytest -q --tb=line --junitxml=full.junitxml
uv run python scripts/ci/check_junit_baseline.py --junit full.junitxml --baseline tests/baseline_failures.txt
```

---

## Upstream vs My Changes

| Area | Inherited from `open-jarvis/OpenJarvis` | Added / Hardened in `Jarvis-FineTuned` (`F1`–`F24`) |
|---|---|---|
| **Execution & Tool Safety** | Agent loops (`orchestrator`, `react`, `openhands`), tool registry | Default-deny `CapabilityPolicy` (`F5`), AST/subprocess REPL (`F7`–`F9b`), SHA-256 `ApprovalStore` (`F10`), fail-closed Merkle `AuditLogger` (`F11`), `<=2s` `KillSwitch` (`F12`), sticky `RunTaintState` (`F13` / `N1`–`N7`) |
| **Memory & Scheduling** | Basic storage backends & cron loop | Provenance/TTL `LocalFactStore` + `TRUST_UNTRUSTED` review queue (`F15`/`N4`), `todo_tasks` & `QuietHoursConfig` reminders (`F16`) |
| **Planning & Learning** | Morning digest CLI skeleton | Free-slot `PlannerStore` + grounded briefing + 2-min check-in (`F17`), spaced `1/3/7/21`-day `DSAEngine` (`F18`) |
| **Career & Placement Suite** | *(none)* | 9 career feature modules (`src/openjarvis/career/`, `F19`–`F24`): 13-stage tracker, MasterResume, tainted JD gap analyzer + PII strip, `verify_faithfulness()` (`N3`), stdlib ATS `.docx`/`.pdf` export, `DefenseStore` (`N8`), `PrepKitStore`, `ProgramTrackerStore`, weekly review & `/career` UI |
| **CI & Dependency Hygiene** | Upstream PyPI/Pages/Tauri release workflows + `uv.lock` | Guarded 9 upstream-only workflows + Rust advisory matrix on fork, fixed `filelock>=4.3.3` (30 advisories) & npm lockfile (4 advisories), added CI baseline-diff gate (`tests/baseline_failures.txt` + `Never-list` gate) |

---

## Roadmap

All planned Python phases (`F1`–`F30` across Phases 0–6) and privacy hardening fixes (`FIX-1`–`FIX-6`) are implemented:

1. **Completed (`F25`–`F26`):** Read-only Gmail triage, `PendingMemoryStore` deadline staging, draft-only replies (`F10`), and cross-schedule calendar conflict detection.
2. **Completed (`F27`–`F30`):** Sanctioned discovery (`check_ssrf()` + `robots.txt` + `N2`), read-first GitHub assistant, Socratic tutor & study paths, `N6`-partitioned semantic search, F10/F12 automations, installer/Pearl audit (`INSTALLER_MINING_AUDIT.md`), and offline security demo (`SECURITY_DEMO.md`).
3. **Optional Host Follow-Up (Rust `1.89+`):** Run `cargo update` on `rust/` and `frontend/src-tauri/` on a Rust `1.89+` host to re-enable `security-sast.yml -> rust-advisories` ([`POST_RELEASE_CI.md`](docs/upgrade/POST_RELEASE_CI.md)).

---

## Contact

- **Author:** Guru Prasath V
- **GitHub:** [github.com/Guru-1110](https://github.com/Guru-1110)
- **LinkedIn:** [linkedin.com/in/guru-prasath-v84](https://www.linkedin.com/in/guru-prasath-v84)

*Built on top of [OpenJarvis](https://github.com/open-jarvis/OpenJarvis) under the [Apache License 2.0](LICENSE).*
