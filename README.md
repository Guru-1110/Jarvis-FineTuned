<div align="center">
  <img alt="OpenJarvis" src="assets/OpenJarvis_Horizontal_Logo.png" width="360">

  <h1>Jarvis-FineTuned — Local-First Personal & Career AI</h1>

  <p><b>A security-hardened fork of <a href="https://github.com/open-jarvis/OpenJarvis">OpenJarvis</a> adding fail-closed agent guardrails (N1–N8), deterministic scheduling &amp; DSA spaced repetition, and an unhallucinated ATS resume &amp; placement engine.</b></p>

  <p>
    <a href="https://github.com/Guru-1110/Jarvis-FineTuned/actions/workflows/ci.yml"><img src="https://github.com/Guru-1110/Jarvis-FineTuned/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0 License"></a>
    <img src="https://img.shields.io/badge/python-3.11%E2%80%933.13-blue" alt="Python 3.11-3.13">
    <img src="https://img.shields.io/badge/release-jarvis--v1.0.0-informational" alt="Release jarvis-v1.0.0">
  </p>
</div>

> **Fork Notice & Upstream Attribution:** This repository (`Guru-1110/Jarvis-FineTuned`) is my personal fork and upgrade of Stanford Scaling Intelligence Lab's [open-jarvis/OpenJarvis](https://github.com/open-jarvis/OpenJarvis), licensed under the [Apache License 2.0](LICENSE). All Phase 0–4 security hardening, career workflows, tests, and fork CI changes (`F1`–`F24`, tagged at `jarvis-v1.0.0`) were built on top of the inherited local inference, agent runtime, and CLI foundation.

---

## What I Built (Phases 0–4, `F1`–`F24`)

- **Fail-Closed Security Core (`F1`–`F14`, `N1`–`N8`):** Replaced auto-approved tool callbacks with default-deny `CapabilityPolicy`, AST-validated subprocess REPL isolation, SHA-256 parameter-bound single-use approvals (`900s` TTL), tamper-evident Merkle audit logging, a `<= 2.0s` kill switch (`HTTP 423`), and sticky untrusted-run capability stripping.
- **Quarantined Memory & Quiet-Hours Scheduler (`F15`–`F16`, `N4`):** Added provenance metadata (`source`, `confidence`, `expires_at`, `confirmed_by`) with TTL pruning and `TRUST_UNTRUSTED` staging queues requiring human review, plus recurring deadline tasks generating `7d`/`1d`/`2h` reminders deferred during quiet hours.
- **Free-Slot Planner & Spaced DSA Engine (`F17`–`F18`):** Built duration-fitted daily scheduling over recurring weekly free slots, zero-fabrication grounded daily briefings, and `1/3/7/21`-day spaced DSA repetition with automatic hint-failure resets and weak-pattern ranking.
- **Verified Career Core & ATS Export (`F19`–`F21`, `N3`, `N6`):** Implemented a SQLite+FTS5 13-stage placement tracker (manual-only `Applied` gate), 3-variant master resume store, injection-sanitizing JD gap analyzer with reversible cloud PII stripping, and independent `verify_faithfulness()` blocking ungrounded claims before single-page `.docx`/`.pdf` export.
- **Interview Defense, Prep Kits & Weekly Review (`F22`–`F24`, `N8`):** Enforced Socratic explain-it checks gating `"interview-ready"` flags (`DefenseRequiredError`), auto-assembled one-page company prep sheets from `TestRound` syllabi + weak DSA patterns, tracked pausable programs, and exposed grounded weekly reviews via CLI, FastAPI (`/v1/career/*`), and React UI (`/career`).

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

## Demo

![Jarvis-FineTuned End-to-End Demo](docs/assets/demo.gif)
*End-to-end 55s walkthrough: Career Core + ATS `.docx`/`.pdf` export (`F19`–`F21`, `N3`), Explain-It Defense gate (`N8`), spaced DSA & weekly review (`F18`, `F24`), Kill Switch + Never-list verification (`N1`–`N8`), and the live `/career` UI.*

### Key Feature Captures

![Career Dashboard, ATS Export & Weekly Review](docs/assets/screenshot-1.png)
*Live React `/career` workspace showing honest JD match/gap scores, immutable `.docx`/`.pdf` SHA-256 exports, `N8` defense readiness, `Acme Corp` prep kit, active programs, and weekly review.*

![Explain-It Interview Defense Gate (N8)](docs/assets/screenshot-2.png)
*Real `jarvis career defense-*` CLI proving `N8` blocks unverified claims (`DefenseRequiredError`) until user-graded `defense-grade --pass` unlocks `interview_ready: true`.*

![Kill Switch Halt & Never-List Security Gate (N1-N8)](docs/assets/screenshot-3.png)
*Instant `jarvis halt` blocking career mutations, explicit operator release, and `10 passed` on the offline E2E smoke + PRD Never-list (`N1`–`N8`) gate.*

### Run the demo yourself

Regenerate all demo assets automatically against an isolated temporary `OPENJARVIS_HOME` using [`scripts/demo/`](scripts/demo/) (documented in [`docs/assets/README.md`](docs/assets/README.md)):

```powershell
# Requires pillow + playwright (headless Chromium/Chrome/Edge), ffmpeg on PATH, and frontend/node_modules
uv pip install --python .venv\Scripts\python.exe pillow playwright
.\scripts\demo\record_demo.ps1
```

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

1. **Read-Only Gmail Triage (`F25`):** Replace broad `gmail.modify` OAuth scope with read-only ingestion that taints runs (`N2`), stages detected test dates into `PendingMemoryStore` (`N4`), and permits draft-only replies behind `F10` approval.
2. **Calendar Conflict Detection (`F26`):** Parse local/synced calendars to flag test-round vs class-slot clashes and gate calendar writes behind single-use approvals (`N1`).
3. **Rust Advisory Re-Lock & Doc/Installer Hygiene (`F29`–`F30`):** Run `cargo update` on `rust/` and `frontend/src-tauri/` on a Rust `1.89+` host to re-enable `security-sast.yml -> rust-advisories` ([`POST_RELEASE_CI.md`](docs/upgrade/POST_RELEASE_CI.md)), audit installer/Pearl pinned refs (`F29`), and add a runnable `docs/SECURITY_DEMO.md` walkthrough (`F30`).
4. **Sanctioned Discovery & Semantic Search (`F27`–`F28`):** Add allowlisted job-feed ingestion (`check_ssrf()` + `N2`) and `N6`-partitioned local semantic search.

---

## Contact

- **Author:** Guru Prasath V
- **GitHub:** [github.com/Guru-1110](https://github.com/Guru-1110)
- **LinkedIn:** [linkedin.com/in/guru-prasath-v84](https://www.linkedin.com/in/guru-prasath-v84)

*Built on top of [OpenJarvis](https://github.com/open-jarvis/OpenJarvis) under the [Apache License 2.0](LICENSE).*
