<div align="center">
  <img alt="OpenJarvis" src="assets/OpenJarvis_Horizontal_Logo.png" width="400">

  <p><i>Personal AI, On Personal Devices.</i></p>

  <p>
    <a href="https://arxiv.org/abs/2605.17172"><img src="https://img.shields.io/badge/arXiv-2605.17172-b31b1b.svg" alt="arXiv"></a>
    <a href="https://openjarvis.stanford.edu/"><img src="https://img.shields.io/badge/project-OpenJarvis-blue" alt="Project"></a>
    <a href="https://open-jarvis.github.io/OpenJarvis/"><img src="https://img.shields.io/badge/docs-mkdocs-blue" alt="Docs"></a>
    <img src="https://img.shields.io/badge/python-%3E%3D3.11-blue" alt="Python">
    <img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="License">
    <a href="https://discord.gg/CMVBmDQ5Fj"><img src="https://img.shields.io/badge/discord-join-7289da?logo=discord&logoColor=white" alt="Discord"></a>
    <a href="https://x.com/OpenJarvisAI"><img src="https://img.shields.io/badge/X-@OpenJarvisAI-black?logo=x&logoColor=white" alt="X / Twitter"></a>
  </p>
</div>

---

<div align="center">
  <img alt="OpenJarvis demo reel" src="assets/openjarvis_demo_reel.webp" width="75%">
</div>

---

> **Fork (`Guru-1110/Jarvis-FineTuned` — `v1.0.0`):** Hardened local-first placement & career assistant fork on Windows PowerShell with fail-closed Never-list enforcement (`N1`–`N8`), Merkle audit logging, emergency kill switch, scheduler quiet hours, daily slot planner, spaced DSA engine, verified master resume + ATS export, interview-defense explain-it checks, company prep kits, and weekly progress reviews. See the [Fork Quick-Start & Security Guide](#jarvis-finetuned-fork-guide-windows-career--security) below.

> **[Documentation](https://open-jarvis.github.io/OpenJarvis/)**
>
> **[Project Site](https://openjarvis.stanford.edu/)**
>
> **[Paper](https://arxiv.org/abs/2605.17172)**
>
> **[Leaderboard](https://open-jarvis.github.io/OpenJarvis/leaderboard/)**
>
> **[Roadmap](https://open-jarvis.github.io/OpenJarvis/development/roadmap/)**

## Why OpenJarvis?

Personal AI agents are exploding in popularity, but nearly all of them still route intelligence through cloud APIs. Your "personal" AI continues to depend on someone else's server. At the same time, our [Intelligence Per Watt](https://www.intelligence-per-watt.ai/) research showed that local language models already handle 88.7% of single-turn chat and reasoning queries, with intelligence efficiency improving 5.3× from 2023 to 2025. The models and hardware are increasingly ready. What has been missing is the software stack to make local-first personal AI practical.

OpenJarvis is that stack. It is a framework for local-first personal AI, built around three core ideas: shared primitives for building on-device agents; evaluations that treat energy, FLOPs, latency, and dollar cost as first-class constraints alongside accuracy; and a learning loop that improves models using local trace data. The goal is simple: make it possible to build personal AI agents that run locally by default, calling the cloud only when truly necessary. OpenJarvis aims to be both a research platform and a production foundation for local AI, in the spirit of PyTorch.

## Installation

Pick your platform and run one command. Each installer handles [uv](https://docs.astral.sh/uv/), the Python venv, Ollama, and a starter model — about 3 minutes on broadband.

| Platform | One-liner |
|---|---|
| **macOS · Linux · WSL2** | `curl -fsSL https://open-jarvis.github.io/OpenJarvis/install.sh \| bash` |
| **Native Windows** | `irm https://open-jarvis.github.io/OpenJarvis/install.ps1 \| iex` |
| **Desktop GUI** | Download `.exe` / `.dmg` / `.deb` / `.rpm` / `.AppImage` from the [latest release](https://github.com/open-jarvis/OpenJarvis/releases/latest) |

Then `jarvis` to start. The Rust extension and larger models continue downloading in the background; `jarvis doctor` shows status.

Platform-specific notes (WSL2 setup, native-Windows scheduled-task service, desktop prerequisites, manual / contributor install): see the [installation docs](https://open-jarvis.github.io/OpenJarvis/getting-started/install/).

## Quick Start

```bash
jarvis                          # start chatting (default: chat-simple)
jarvis gui                      # start the graphical browser interface
jarvis init --preset <name> --force  # replace config with a starter preset
```

`jarvis gui` starts the local API server and frontend, then opens the graphical
chat interface in your default browser. It requires Node.js 22+ and is
available from a source checkout; packaged desktop installers are available
from the [latest release](https://github.com/open-jarvis/OpenJarvis/releases/latest).

> Prefix `jarvis ...` with `uv run`, or `source .venv/bin/activate` first.

| Preset | What it does |
|---|---|
| `morning-digest-mac` / `morning-digest-linux` / `morning-digest-minimal` | Spoken daily briefing from email, calendar, health, news |
| `deep-research` | Multi-hop research across indexed docs with citations |
| `code-assistant` | Agent with code execution, file I/O, and shell access |
| `scheduled-monitor` | Stateful agent on a schedule with memory |
| `chat-simple` | Lightweight conversation, no tools |

Example:

```bash
jarvis init --preset morning-digest-mac --force
jarvis connect gdrive          # one OAuth covers Gmail / Calendar / Tasks
jarvis digest --fresh          # generate and play your first briefing
```

Per-preset deep dives: [morning digest](https://open-jarvis.github.io/OpenJarvis/user-guide/morning-digest/) · [deep research](https://open-jarvis.github.io/OpenJarvis/user-guide/deep-research/) · [code assistant](https://open-jarvis.github.io/OpenJarvis/user-guide/code-assistant/) · [scheduled monitor](https://open-jarvis.github.io/OpenJarvis/user-guide/scheduled-monitor/) · [chat simple](https://open-jarvis.github.io/OpenJarvis/user-guide/chat-simple/) · or the full [quickstart guide](https://open-jarvis.github.io/OpenJarvis/getting-started/quickstart/).

### Skills

Skills teach agents how to better use tools and improve their reasoning. Every skill is a tool — agents discover them from a catalog and invoke them on demand.

```bash
# Install skills from public sources
jarvis skill install hermes:arxiv
jarvis skill sync hermes --category research

# Use skills with any agent
jarvis ask "Use the code-explainer skill to explain this Python code: for i in range(5): print(i*2)"

# Optimize skills from your trace history
jarvis optimize skills --policy dspy

# Benchmark the impact
jarvis bench skills --max-samples 5 --seeds 42
```

Import from [Hermes Agent](https://github.com/NousResearch/hermes-agent) (~150 skills), [OpenClaw](https://github.com/openclaw/skills) (~13,700 community skills), or any GitHub repo. Skills follow the [agentskills.io](https://agentskills.io/specification) open standard.

See the [Skills User Guide](https://open-jarvis.github.io/OpenJarvis/user-guide/skills/) and [Skills Tutorial](https://open-jarvis.github.io/OpenJarvis/tutorials/skills-workflow/) for details.

### Built-in Agents

OpenJarvis ships with eight built-in agents across three execution modes (on-demand, scheduled, continuous):

| Agent | Type | What it does |
|-------|------|-------------|
| `morning_digest` | Scheduled | Daily briefing from email, calendar, health, news — with TTS audio |
| `deep_research` | On-demand | Multi-hop research with citations across web and local docs |
| `monitor_operative` | Continuous | Long-horizon monitoring with memory, compression, and retrieval |
| `orchestrator` | On-demand | Multi-turn reasoning with automatic tool selection |
| `native_react` | On-demand | ReAct (Thought-Action-Observation) loop agent |
| `operative` | Continuous | Persistent autonomous agent with state management |
| `native_openhands` | On-demand | CodeAct — generates and executes Python code |
| `simple` | On-demand | Single-turn chat, no tools |

See the [User Guide](https://open-jarvis.github.io/OpenJarvis/user-guide/morning-digest/) and [Tutorials](https://open-jarvis.github.io/OpenJarvis/tutorials/) for detailed setup instructions.

Full documentation — including Docker deployment, cloud engines, development setup, and tutorials — at **[open-jarvis.github.io/OpenJarvis](https://open-jarvis.github.io/OpenJarvis/)**.

---

## Jarvis-FineTuned Fork Guide (Windows, Career & Security)

### Windows PowerShell Setup

Prerequisites: **Python 3.11+**, **[uv](https://docs.astral.sh/uv/)**, **Git**, a local model runtime (e.g., **Ollama**), and **Node.js 22.22+** (only needed for the web UI).

```powershell
git clone https://github.com/Guru-1110/Jarvis-FineTuned.git
cd Jarvis-FineTuned

# 1. Create virtualenv & install Python dependencies (incl. server extra)
uv venv
uv sync --extra server

# 2. Initialize ~/.openjarvis/config.toml (use minimal preset or doctor check)
uv run jarvis init --preset morning-digest-minimal
uv run jarvis doctor

# Optional: verify security invariants & end-to-end local smoke test offline
uv run pytest tests/security/test_never_list.py tests/e2e/test_smoke_flow.py -q
```

> Tip: Always invoke `uv run jarvis ...` or activate `.venv` first (`.\.venv\Scripts\Activate.ps1`). Upstream remote (`origin`) is read-only; push personal changes to your fork (`mine`).

### `config.toml` Essentials (`%USERPROFILE%\.openjarvis\config.toml`)

```toml
[engine]
default = "ollama"

[engine.ollama]
host = "http://127.0.0.1:11434"

[server]
host = "127.0.0.1"
port = 8000

[security]
enabled = true
mode = "redact"                  # "redact" | "warn" | "block"
scan_input = true
scan_output = true
secret_scanner = true
pii_scanner = true
enforce_tool_confirmation = true # Hash-bound single-use approvals (900s TTL)
merkle_audit = true              # Fail-closed SHA-256 Merkle chain audit log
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

[memory]
enabled = true
backend = "local"
```

### Starting the Server & Web UI

```powershell
# Terminal 1 — FastAPI backend (opens /v1/* + /v1/career/* routes)
uv run jarvis serve --host 127.0.0.1 --port 8000

# Terminal 2 — React Web UI (Career & Placement workspace at http://localhost:5173/career)
cd frontend
npm install
npm run dev
```

Or launch both together via `uv run jarvis gui` once `frontend/node_modules` is installed.

### Command Cheat Sheet

#### Career Pipeline, Resume, Prep Kits & Programs (`jarvis career`)
```powershell
uv run jarvis career add "Honeywell" "SWE Intern" --deadline "2026-12-20T18:00:00+00:00"
uv run jarvis career list
uv run jarvis career search "Honeywell"
uv run jarvis career status <opp_id> "Applied" --confirm-applied   # manual confirmation required
uv run jarvis career add-round <opp_id> "Online Assessment" --at "2026-12-25T10:00:00+00:00" --section "DSA"
uv run jarvis career master-profile --name "Your Name" --email "you@example.edu" --grad-year 2027 --cgpa "9.0"
uv run jarvis career master-add project "Distributed Queue" --org "NIT Lab" --skills "Python,SQL" --variant sde_fullstack --bullet "Processed 5000 jobs/hr with SQL leases."
uv run jarvis career jd-analyze --text "<pasted JD>" --variant sde_fullstack
uv run jarvis career tailor <jd_id> --variant sde_fullstack --opp-id <opp_id>
uv run jarvis career export <draft_id> --out-dir .\exports --format docx --format pdf
uv run jarvis career defense-start project <item_id>
uv run jarvis career defense-submit <check_id> --explanation "..." --why "..." --breaks "..." --scale "..."
uv run jarvis career defense-grade <check_id> --pass --feedback "Clear architecture tradeoffs"
uv run jarvis career defense-ready project <item_id>
uv run jarvis career prep-kit "Honeywell" --opp-id <opp_id>
uv run jarvis career prep-show <kit_id>
uv run jarvis career program-add "Google STEP" --provider "Google" --deadline "2026-12-30T12:00:00+00:00"
uv run jarvis career program-pause <prog_id> --reason "Focus on OA" --resume-at "2026-12-26T09:00:00+00:00"
uv run jarvis career weekly-review
```

#### Daily Slot Planner & Grounded Briefing (`jarvis plan`)
```powershell
uv run jarvis plan add-slot mon 18:00 19:30 --type evening_study --label "DSA + Core"
uv run jarvis plan slots
uv run jarvis plan today
uv run jarvis plan briefing
uv run jarvis plan checkin --done "<task_id_1>" --not-done "<task_id_2>" --notes "Focus tomorrow morning"
```

#### Spaced DSA Revision Engine (`jarvis dsa`)
```powershell
uv run jarvis dsa log "LRU Cache" --pattern sliding_window --brute "Scan list" --final "Hash map + DLL" --minutes 35 --hint
uv run jarvis dsa due
uv run jarvis dsa resolve <revision_id> --hint-free --minutes 18
uv run jarvis dsa stats
```

#### Deadline Tasks, Reminders & Quiet Hours (`jarvis scheduler`)
```powershell
uv run jarvis scheduler add-task "Submit internship form" --deadline "2026-12-20T18:00:00+00:00" --minutes 30 --priority 3
uv run jarvis scheduler tasks
uv run jarvis scheduler complete-task <task_id>
uv run jarvis scheduler reminders --evaluate
```

#### Memory Quarantine & Provenance Review (`jarvis memory`)
```powershell
uv run jarvis memory list
uv run jarvis memory review                      # list pending untrusted suggestions
uv run jarvis memory review --decision accept --id <pending_id> --by user
uv run jarvis memory trust <index> --confirmed-by user
uv run jarvis memory prune
```

#### Emergency Kill Switch (`jarvis killswitch` / `jarvis halt`)
```powershell
uv run jarvis halt --reason "Stop automation immediately"   # halts tools/scheduler/API in <= 2.0s (HTTP 423)
uv run jarvis killswitch status
uv run jarvis killswitch release --actor user --confirm
```

### Security Model (Never-List N1–N8)

Every sensitive boundary is fail-closed, covered by `tests/security/test_never_list.py` (`9 passed, 0 xfailed`), and recorded in a tamper-evident SHA-256 Merkle audit log (`audit.db`):

| Guard | Rule Enforced in Runtime |
|---|---|
| **N1** | No external send, submit, calendar write, delete, install, payment, or publish without a single-use, parameter-SHA-256-bound approval (900s TTL); career `Applied` transitions also require explicit `actor="user", user_confirmed=True`. |
| **N2** | Untrusted content (JDs, web pages, emails, repos) taints the active run, strips dangerous tool capabilities, and blocks prompt-injection escalation. |
| **N3** | Resume tailoring and ATS `.docx`/`.pdf` export run `verify_faithfulness()` before writing; fabricated skills, orgs, dates, metrics, or unverified source IDs fail closed. |
| **N4** | External memory extractions are quarantined as `TRUST_UNTRUSTED` until explicit user accept/edit/reject in `jarvis memory review`. |
| **N5** | Core security policy (`CapabilityPolicy`) is locked read-only; self-modification of security/core code is blocked. |
| **N6** | `local_only` data cannot egress to cloud models; outbound career prep text strips phone/street/secrets via `strip_pii_for_cloud()` before boundary checks. |
| **N7** | Pre-yield streaming redaction (`CredentialStripper`) prevents API keys/tokens from reaching prompts, outputs, alerts, or raw audit DB bytes. |
| **N8** | Projects and skills remain flagged `"not defended yet"` and `mark_interview_ready()` fails closed (`DefenseRequiredError`) until the user completes and passes an explain-it defense check. |

## Community

- **GitHub:** [github.com/open-jarvis/OpenJarvis](https://github.com/open-jarvis/OpenJarvis)
- **Discord:** [discord.gg/CMVBmDQ5Fj](https://discord.gg/CMVBmDQ5Fj)
- **X / Twitter:** [@OpenJarvisAI](https://x.com/OpenJarvisAI)
- **Docs:** [open-jarvis.github.io/OpenJarvis](https://open-jarvis.github.io/OpenJarvis/)

## Contributing

We welcome contributions! See the [Contributing Guide](CONTRIBUTING.md) for incentives, contribution types, and the PR process.

Quick start for contributors:

```bash
git clone https://github.com/open-jarvis/OpenJarvis.git
cd OpenJarvis
uv sync --extra dev
uv run pre-commit install
uv run pytest tests/ -v
```

Browse the [Roadmap](https://open-jarvis.github.io/OpenJarvis/development/roadmap/) for areas where help is needed. Comment **"take"** on any issue to get auto-assigned.

## About

OpenJarvis is part of [Intelligence Per Watt](https://www.intelligence-per-watt.ai/), a research initiative studying the intelligence efficiency of AI systems. The project is developed at [Hazy Research](https://hazyresearch.stanford.edu/) and the [Scaling Intelligence Lab](https://scalingintelligence.stanford.edu/) at [Stanford SAIL](https://ai.stanford.edu/).

## Sponsors

<p>
  <a href="https://www.laude.org/">Laude Institute</a> &bull;
  <a href="https://datascience.stanford.edu/marlowe">Stanford Marlowe</a> &bull;
  <a href="https://cloud.google.com/">Google Cloud Platform</a> &bull;
  <a href="https://lambda.ai/">Lambda Labs</a> &bull;
  <a href="https://ollama.com/">Ollama</a> &bull;
  <a href="https://research.ibm.com/">IBM Research</a> &bull;
  <a href="https://hai.stanford.edu/">Stanford HAI</a>
</p>

## Citation
```bibtex
@misc{saadfalcon2026openjarvispersonalaipersonal,
      title={OpenJarvis: Personal AI, On Personal Devices}, 
      author={Jon Saad-Falcon and Avanika Narayan and Robby Manihani and Tanvir Bhathal and Herumb Shandilya and Hakki Orhun Akengin and Gabriel Bo and Andrew Park and Matthew Hart and Caia Costello and Chuan Li and Christopher Ré and Azalia Mirhoseini},
      year={2026},
      eprint={2605.17172},
      archivePrefix={arXiv},
      primaryClass={cs.LG},
      url={https://arxiv.org/abs/2605.17172}, 
}
```

## License

[Apache 2.0](LICENSE)
