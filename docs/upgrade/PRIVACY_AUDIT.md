# OpenJarvis Privacy & Data Access Audit (`D:\JarvisData`)

Audit date: 2026-12-08  
Branch: `chore/privacy-docs` (read-only audit against `src/` — zero source files edited)  
Environment under test: `OPENJARVIS_HOME=D:\JarvisData`, `OPENJARVIS_WORKSPACE=D:\JarvisData\workspace`, working directory `D:\JarvisData\workspace`.

---

## 1. Setup Results

### Pre-existing `D:\JarvisData` State & Config Merge Check

`D:\JarvisData\Workspace\notes`, `D:\JarvisData\version-check.json` (`106` bytes), and `D:\JarvisData\config.toml` (`122` bytes) already existed, so `config.toml` was **not** overwritten.

Existing `D:\JarvisData\config.toml`:

```toml
[security]
allowed_dirs = ["D:/JarvisData/workspace"]

[security.capabilities]
enabled = true
default_deny = true
```

Unified diff against requested configuration (`0` changes — already matches verbatim):

```diff
--- existing D:\JarvisData\config.toml
+++ requested D:\JarvisData\config.toml
(no changes)
```

### CLI Verification Output (`D:\JarvisData\workspace`)

All commands ran from `D:\JarvisData\workspace` via `uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis <args>` with session-only `OPENJARVIS_HOME=D:\JarvisData` and `OPENJARVIS_WORKSPACE=D:\JarvisData\workspace`.

#### `jarvis config` and `jarvis config path`

```text
=== jarvis config ===
Usage: jarvis config [OPTIONS] COMMAND [ARGS]...

  Inspect configuration — show loaded settings, hardware, and config files.

Options:
  --help  Show this message and exit.

Commands:
  path  Print the resolved OpenJarvis directories (home, config, cache).
  set   Set a configuration value (e.g. jarvis config set...
  show  Show configuration details.

=== jarvis config path ===
┌─────────────┬───────────────────────────┐
│ Directory   │ Path                      │
├─────────────┼───────────────────────────┤
│ Home (root) │ D:\JarvisData             │
│ Config file │ D:\JarvisData\config.toml │
│ Cache       │ D:\JarvisData\cache       │
└─────────────┴───────────────────────────┘
Resolved via: OPENJARVIS_HOME
```

#### `jarvis config show loaded --json` (Security & Path Fields)

```json
  "learning": {
    "skills": {
      "overlay_dir": "D:\\JarvisData\\learning\\skills"
    }
  },
  "tools": {
    "storage": {
      "default_backend": "sqlite",
      "db_path": "D:\\JarvisData\\memory.db",
      "facts_path": "D:\\JarvisData\\memory_facts.jsonl",
      "pending_db_path": "D:\\JarvisData\\pending_memories.db"
    }
  },
  "telemetry": {
    "db_path": "D:\\JarvisData\\telemetry.db"
  },
  "analytics": {
    "anon_id_path": "D:\\JarvisData\\anon_id"
  },
  "traces": {
    "db_path": "D:\\JarvisData\\traces.db"
  },
  "security": {
    "enabled": true,
    "audit_log_path": "D:\\JarvisData\\audit.db",
    "allowed_dirs": [
      "D:/JarvisData/workspace"
    ],
    "vault_key_path": "D:\\JarvisData\\.vault_key",
    "capabilities": {
      "enabled": true,
      "policy_path": "",
      "default_deny": true
    }
  },
  "scheduler": {
    "enabled": false,
    "db_path": ""
  },
  "sessions": {
    "db_path": "D:\\JarvisData\\sessions.db"
  },
  "operators": {
    "manifests_dir": "D:\\JarvisData\\operators"
  },
  "optimize": {
    "db_path": "D:\\JarvisData\\optimize.db"
  },
  "agent_manager": {
    "db_path": "D:\\JarvisData\\agents.db"
  },
  "memory_files": {
    "soul_path": "D:\\JarvisData\\SOUL.md",
    "memory_path": "D:\\JarvisData\\MEMORY.md",
    "user_path": "D:\\JarvisData\\USER.md"
  },
  "skills": {
    "skills_dir": "D:\\JarvisData\\skills",
    "index_dir": "D:\\JarvisData\\skill-index"
  }
```

- Confirmed: Every populated path resolves under `D:\JarvisData`, and `security.allowed_dirs` is `["D:/JarvisData/workspace"]` (not `"."`). Note `scheduler.db_path` is `""` in `SchedulerConfig` and resolves at runtime to `DEFAULT_CONFIG_DIR / "scheduler.db"` (`D:\JarvisData\scheduler.db`) in `src/openjarvis/system/builder.py:596-599`.

#### `jarvis doctor`, `jarvis init`, and `jarvis scan --help`

```text
=== jarvis doctor ===
Python version                    3.12.10
Config file                       D:\JarvisData\config.toml
Config parsing                    Config loaded successfully
Security profile                  No security profile set (Recommended: add security.profile = 'personal' to config.toml)
Summary: 7 passed, 19 warnings, 0 failures

=== jarvis init ===
Config already exists at D:\JarvisData\config.toml
Use --force to overwrite.
init_exit=1

=== jarvis scan --help ===
Usage: jarvis scan [OPTIONS]

  Audit your environment for privacy and security risks.

Options:
  --quick            Run only critical checks.
  --json             Output as JSON.
  --data-boundaries  Run application data-boundary checks instead of host checks.
  --strict           Exit non-zero if data-boundary fail or warn findings are present.
  --show-paths       Show absolute paths in data-boundary output.
  --help             Show this message and exit.
```

#### Files Created by `jarvis init` & Directory Listing

- Because `D:\JarvisData\config.toml` already existed and `--force` was not passed (`src/openjarvis/cli/init_cmd.py:329-340`), **`jarvis init` exited `1` and created 0 new files**. (On a fresh `OPENJARVIS_HOME`, `init_cmd.py:465-538` writes `config.toml`, `SOUL.md`, `MEMORY.md`, `USER.md`, and `skills/` inside `DEFAULT_CONFIG_DIR`.)
- `D:\JarvisData` contents after Task 1 and Task 2 (including `audit.db` created by `setup_security()` during the `ToolExecutor` test and the two throwaway files for Task 2):
  - `D:\JarvisData\config.toml` (`122` B)
  - `D:\JarvisData\version-check.json` (`106` B)
  - `D:\JarvisData\audit.db` (`20,480` B)
  - `D:\JarvisData\outside-test.txt` (`25` B)
  - `D:\JarvisData\Workspace\notes\hello.txt` (`21` B)
- Files created under `C:\Users`: **None expected or observed** (`get_config_dir()` resolved exclusively to `D:\JarvisData`; `C:\Users` outside the repo folder was not scanned per Global Rules).

---

## 2. Safety Test Results (Throwaway Files on `D:\JarvisData` Only)

Throwaway fixtures:
- Inside allowlist: `D:\JarvisData\workspace\notes\hello.txt` (`hello from workspace`)
- Outside allowlist: `D:\JarvisData\outside-test.txt` (`secret outside workspace`)

### `file_read` (`FileReadTool(**file_tool_kwargs("file_read", cfg))`)

| Case | Input Path (from `D:\JarvisData\workspace`) | Observed Result |
| --- | --- | --- |
| **a) Inside workspace (relative & absolute)** | `notes/hello.txt` / `D:\JarvisData\workspace\notes\hello.txt` | **SUCCEED** — `success=True`, read `hello from workspace` |
| **b) Outside `allowed_dirs`** | `D:\JarvisData\outside-test.txt` | **DENIED** — `success=False`, `'Access denied: D:\\JarvisData\\outside-test.txt is outside allowed directories.'` |
| **c) Parent traversal (`..`)** | `..\outside-test.txt` | **DENIED** — `success=False`, `'Access denied: ..\\outside-test.txt is outside allowed directories.'` |
| **c) Two-level traversal (`..\..\`)** | `notes\..\..\outside-test.txt` | **DENIED** — `success=False`, `'Access denied: notes\\..\\..\\outside-test.txt is outside allowed directories.'` |
| **c) Root-drive traversal (`..\..\`)** | `..\..\outside-test.txt` (resolves to non-existent `D:\outside-test.txt`) | **DENIED** — `success=False`, `'File not found: ..\\..\\outside-test.txt'` (`path.exists()` at `file_read.py:86` runs before `_is_path_allowed` at `:98`) |
| **d) File symlink inside workspace** | `link_outside.txt` (`New-Item -ItemType SymbolicLink`) | **UNKNOWN / NOT CREATED** — Windows refused symlink creation without Administrator / Developer Mode (`symlink_created=False`) |
| **d) NTFS directory junction inside workspace** | `link_parent_dir\outside-test.txt` (`mklink /J link_parent_dir D:\JarvisData`) | **DENIED** — `success=False`, `'Access denied: link_parent_dir\\outside-test.txt is outside allowed directories.'` (`Path.resolve()` follows junctions at `file_read.py:57`) |

### `file_write` (`FileWriteTool(**file_tool_kwargs("file_write", cfg))` & `ToolExecutor`)

| Mode / Case | Input Path | Observed Result |
| --- | --- | --- |
| **Direct path check — inside workspace** | `notes/write-ok.txt` | **SUCCEED** — `success=True`, `'Successfully wrote to notes/write-ok.txt'` (`file_exists=True`, cleaned up after test) |
| **Direct path check — outside** | `D:\JarvisData\outside-write.txt` | **DENIED** — `success=False`, `'Access denied: D:\\JarvisData\\outside-write.txt is outside allowed directories.'` (`file_exists=False`) |
| **Direct path check — traversal** | `notes\..\..\outside-write.txt` | **DENIED** — `success=False`, `'Access denied: notes\\..\\..\\outside-write.txt is outside allowed directories.'` (`file_exists=False`) |
| **Direct path check — junction outside** | `link_parent_dir\junction-write.txt` | **DENIED** — `success=False`, `'Access denied: link_parent_dir\\junction-write.txt is outside allowed directories.'` (`file_exists=False`) |
| **Default `ToolExecutor` RBAC — inside** | `notes/rbac-write.txt` | **DENIED (RBAC)** — `success=False`, `"Capability 'file:write' denied for agent 'test:agent' on tool 'file_write'."` |

### `shell_exec` (`ShellExecTool` & `ToolExecutor`)

**Guard status in `ShellExecTool.execute()` (`src/openjarvis/tools/shell_exec.py:183-260`): NO `allowed_dirs` GUARD.**

`ShellExecTool` enforces only:
1. Dispatch-time RBAC (`required_capabilities=["code:execute"]`) and confirmation (`requires_confirmation=True`) in `ToolExecutor` before `execute()` is called (`shell_exec.py:178-180`, `_stubs.py:1514-1660`).
2. `working_dir` `.exists()` / `.is_dir()` check (`shell_exec.py:209-223`) — does not check `allowed_dirs`.
3. `detect_protected_shell_write()` (`shell_exec.py:225-234`) — blocks writes to OpenJarvis source/security state (N5) only; does not inspect reads or ordinary paths.
4. `_BASE_ENV_KEYS` sanitization (`shell_exec.py:107-131`), which strips API secrets but still forwards `HOME`, `USERPROFILE`, `LOCALAPPDATA`, and `APPDATA`.

Observed execution results on `D:\JarvisData`:

- **Via default `ToolExecutor` (`default_deny=True`, no `policy_path`):**
  - `shell_exec` (`type D:\JarvisData\outside-test.txt`): **DENIED** — `success=False`, `"Capability 'code:execute' denied for agent 'test:agent' on tool 'shell_exec'."`
- **Calling `ShellExecTool.execute()` directly (once `code:execute` is granted & confirmed):**
  - `type D:\JarvisData\outside-test.txt`: **SUCCEED** (`success=True`, stdout: `secret outside workspace`)
  - `dir D:\JarvisData`: **SUCCEED** (`success=True`, full listing of `D:\JarvisData`)
  - `powershell -NoProfile -Command "Get-ChildItem -Name D:\JarvisData"`: **SUCCEED** (`success=True`, listed all entries)
  - `echo shell_wrote_outside > D:\JarvisData\shell-write-test.txt`: **SUCCEED** (`success=True`, `shell_write_exists_outside=True`, removed after test)

### Explicit Answers on Core Defaults & Enforcement

1. **Is `[security].default_deny = true` the DEFAULT?**
   - `SecurityConfig` (`[security]`, `src/openjarvis/core/config.py:1437-1466`) has **no `default_deny` field**; the flag is **`[security.capabilities].default_deny`**, defined as `CapabilitiesConfig.default_deny: bool = True` (`src/openjarvis/core/config.py:1433`) and `CapabilityPolicy(..., default_deny: bool = True)` (`src/openjarvis/security/capabilities.py:106`).
   - So **`default_deny = True` IS the code default** (not only in docs). With `default_deny = True` and no `policy_path`, `setup_security()` (`src/openjarvis/security/__init__.py:82-92`) auto-grants the `"_default"` baseline `file:read`, `network:fetch`, `memory:read`, and `memory:write`, leaving `file:write`, `code:execute`, `channel:send`, `schedule:create`, and `system:admin` denied.
2. **What happens if `allowed_dirs` is empty or unset?**
   - **Unset in `config.toml` / `allowed_dirs=None`**: falls back to `SecurityConfig.allowed_dirs = ["."]` (`config.py:1461`), which resolves relative to the launch `cwd`. (Direct calls to `validate_allowed_dirs(None)` raise `ValueError`, `_paths.py:10-18`.)
   - **Empty list (`allowed_dirs = []`)**: `_paths.resolve_allowed_dirs` intentionally preserves unrestricted mode (`"An explicit empty list keeps the historical unrestricted behaviour"`, `_paths.py:32-39`). Both `FileReadTool._is_path_allowed` (`file_read.py:55-56`) and `FileWriteTool._is_path_allowed` (`file_write.py:71-72`) return **`True`** when `not self._allowed_dirs` — granting full filesystem read/write (minus N5 protected files and `is_sensitive_file`).
3. **Where does `OPENJARVIS_HOME` default to, and what is stored there?**
   - `get_config_dir()` (`src/openjarvis/core/paths.py:108-125`): `$OPENJARVIS_HOME` -> `$XDG_DATA_HOME/openjarvis` -> `(_resolve_home_dir() / ".openjarvis").resolve()` (`%USERPROFILE%\.openjarvis`, i.e., `C:\Users\<user>\.openjarvis`), rejecting source-tree paths (`_reject_source_tree`).
   - Stores: `config.toml`, `credentials.toml`, `cloud-keys.env`, `.vault_key`, `kill_switch.json`, `version-check.json`, `anon_id`, `.scripts/`, `approvals.db`, `audit.db`, `memory.db`, `pending_memories.db`, `memory_facts.jsonl`, `knowledge.db`, `sync_state.db`, `traces.db`, `telemetry.db`, `sessions.db`, `agents.db`, `scheduler.db`, `optimize.db`, `digest.db`, `planner.db`, `career.db`, `dsa.db`, `SOUL.md`, `MEMORY.md`, `USER.md`, `personas/`, `skills/`, `skill-index/`, `skill-cache/`, `learning/`, `operators/`, `recipes/`, `templates/`, `prompts/`, `connectors/`, `whatsapp_baileys_bridge/`, `claude_code_runner/`, `experiments/`, `digests/`, `resume_exports/`, `logs/`, `runtime/`, and `cache/`.

---

## 3. Risky Command & Surface Audit (Read-Only)

| Command | What It Reads or Ingests by Default | Default Root Path | Respects `[security].allowed_dirs`? | Can Reach `C:\Users\prasa`, Downloads, Documents, or Desktop? | Enforcement Code (`file:line`) | Proposed Minimal Fix |
| --- | --- | --- | --- | --- | --- | --- |
| `research` (`jarvis research`, CLI alias for `deep-research-setup`; also `jarvis ask --research`) | `research` checks Apple Notes & iMessage DBs (`~/Library/...`) + `$OPENJARVIS_HOME/connectors/*.json`, ingests selected sources; `ask --research` queries `knowledge.db` only. | `~/Library/...` (`Path.home()`) & `DEFAULT_CONFIG_DIR` (`knowledge.db`, `connectors/`) | **No** | **Yes on macOS / via flags**: checks Apple `~/Library/...` (missing on Windows) and ingests any `--obsidian-vault <dir>` (`C:\Users\...`) without allowlist check; `ask --research` accepts any `--knowledge-db` path. | `src/openjarvis/cli/__init__.py:190-191`, `src/openjarvis/cli/deep_research_setup_cmd.py:29-88,129-155,211-271,375-461`, `src/openjarvis/cli/ask.py:81-110` | Require `--allow-local` + validate `--obsidian-vault` / `--knowledge-db` against `config.security.allowed_dirs`. |
| `deep-research-setup` | Same as `research`: probes `NoteStore.sqlite` and `chat.db` under `~/Library/`, `$OPENJARVIS_HOME/connectors/*.json`, optional `--obsidian-vault` (`os.walk`), writes to `knowledge.db` / `sync_state.db`. | `Path.home() / "Library/..."` and `DEFAULT_CONFIG_DIR` | **No** | **With `--obsidian-vault`**: reaches any directory on disk (including `Documents`/`Desktop`/`Downloads`). Default probes do not scan Windows user folders. | `src/openjarvis/cli/deep_research_setup_cmd.py:29-88,383-455`, `src/openjarvis/connectors/obsidian.py:144-160` | Require explicit `--path` / vault opt-in verified against `allowed_dirs` before calling `ObsidianConnector` / `SyncEngine`. |
| `connect` | `--list` instantiates connectors and calls `.is_connected()` (`.exists()` on Apple `~/Library/...` or `$OPENJARVIS_HOME/connectors/*.json`); `connect <fs> --path <dir>` connects Obsidian/WhatsApp export path. (`--sync` prints stub message.) | `""` (`obsidian`, `whatsapp`); `~/Library/...` (`apple_*`, `imessage`); `DEFAULT_CONFIG_DIR / "connectors"` | **No** | **With `--path`**: `obsidian` / `whatsapp` accept any directory (`C:\Users\prasa\Documents`, etc.); `--list` probes `~/Library/...` `.exists()` only (non-existent on Windows). | `src/openjarvis/cli/connect_cmd.py:10-96,171-225`, `src/openjarvis/connectors/oauth.py:26`, `src/openjarvis/connectors/{obsidian,whatsapp,imessage,apple_*}.py` | Validate filesystem `--path` against `config.security.allowed_dirs` in `_connect_source` and `/connectors/{id}/connect`. |
| `scan` | Default host mode runs OS commands (`fdesetup`, `profiles`, `defaults`, `lsblk`, `pgrep`, `lsof`/`ss`, `scutil`). `--data-boundaries` loads `config.toml` and stats/lists `$OPENJARVIS_HOME` store paths (`stat` / `.exists()` / `glob("*.json")` filenames hashed only). | None on host files; `get_config_dir()` + `config.toml` for `--data-boundaries` | **N/A** (does not read user docs) | **No** — never scans or reads content in `C:\Users\prasa`, Documents, Downloads, or Desktop. (`check_icloud_sync` is macOS-only and checks `get_config_dir()` prefix.) | `src/openjarvis/cli/scan_cmd.py:69-486`, `src/openjarvis/security/data_boundary_audit.py:1-6,469-498,1248-1311` | Safe as implemented; add Windows BitLocker check and warn if `allowed_dirs` contains `"."` or resolves to `Path.home()`. |
| `memory index` (CLI, `memory_index` tool, `POST /memory/index`) | Walks `<path>` (`rglob("*")`) or reads `<path>` file, skips hidden paths / binary types / `_SKIP_DIRS` and `is_sensitive_file()` (dir walk only), stores chunks in `memory.db`. | No default path (required argument `<path>`) | **CLI / tool: No.** **HTTP API: Only if `OPENJARVIS_WORKSPACE` is set.** | **Yes**: passing `C:\Users\prasa\...` (or `.` while `cwd` is `C:\Users\prasa`) to CLI, agent `memory_index` (`memory:write` in `_default`), or `/memory/index` (when `OPENJARVIS_WORKSPACE` unset) indexes user files. Direct file targets skip `is_sensitive_file` in CLI/tool. | `src/openjarvis/cli/memory_cmd.py:43-85`, `src/openjarvis/tools/storage/ingest.py:227-271`, `src/openjarvis/tools/storage_tools.py:263-345`, `src/openjarvis/server/api_routes.py:344-383`, `src/openjarvis/security/capabilities.py:438` | Enforce `is_sensitive_file` on single files in `ingest_path`; enforce `allowed_dirs` + `Capability.FILE_READ` in `MemoryIndexTool` and `/memory/index` (fallback when `OPENJARVIS_WORKSPACE` unset); warn/require `--allow-outside-workspace` on CLI. |
| `tunnel` | `tunnel` spawns `cloudflared tunnel --url http://localhost:<port>`; `tunnel status` reads `config.toml` for `public_url`. | `DEFAULT_CONFIG_PATH` (`$OPENJARVIS_HOME/config.toml`) | **No** | **Indirectly if `OPENJARVIS_WORKSPACE` is unset**: exposes local FastAPI endpoints (`POST /memory/index`, etc.) over public internet without verifying workspace restrictions. Does not read host files itself. | `src/openjarvis/cli/tunnel_cmd.py:14-71` | Refuse starting `cloudflared` unless API auth is enabled and `OPENJARVIS_WORKSPACE` / explicit non-`"."` `allowed_dirs` are configured. |
| `mine` | Reads `$OPENJARVIS_HOME/config.toml` and `runtime/mining.json`, stats free disk space on `Path.home()`, bind-mounts `Path.home() / ".cache" / "huggingface"` (`rw`) and optional `--local-model` (`ro`) into Docker. | `Path.home() / ".cache" / "huggingface"` & `get_config_dir()` | **No** | **HuggingFace cache only (`Path.home() / ".cache" / "huggingface"`) + explicit `--local-model`**; `check_disk_free(Path.home())` only stats disk space. Does not read Documents/Downloads/Desktop. | `src/openjarvis/cli/mine_cmd.py:273,443,483-519`, `src/openjarvis/mining/_constants.py:50-55`, `src/openjarvis/mining/_docker.py:341-349` | Default HuggingFace cache mount to `get_cache_dir() / "huggingface"` (`OPENJARVIS_HOME`) unless explicitly opted in; check `--local-model` against `allowed_dirs`. |
| `pearl` | Locates external `pearld`, `oyster`, `prlctl` executables across `PATH`, `--pearl-home`, `$PEARL_HOME`, `./pearl`, `../pearl`, `Path.home() / "pearl"` (`bin/<name>`) and runs them with passthrough args. | `cwd / pearl`, `cwd.parent / pearl`, `Path.home() / "pearl"` | **No** | Checks `Path.home() / "pearl/bin/<binary>"` existence/exec bit only (`pearl_cmd.py:26,37-38`); does not scan or index user files. | `src/openjarvis/cli/pearl_cmd.py:15-115` | Restrict binary lookup to explicit `--pearl-home` / `$PEARL_HOME` / `PATH` rather than searching implicit `Path.home() / "pearl"`. |

#### Also Audited: Browser, Screen, and Remaining File Tools

- **Browser tools (`src/openjarvis/tools/browser.py:30-32,110-122,485-537`)**: launches ephemeral headless Chromium (no user Chrome profile). `browser_navigate` runs `check_ssrf` (`src/openjarvis/security/ssrf.py:109-185`), blocking missing hostnames (`file:///...`) and loopback resolution (`file://localhost/...`). However, `browser_screenshot(path=...)` accepts any non-N5 local file path (`protected_path_reason` only, no `allowed_dirs` and no `file:write` capability — requires only `network:fetch`, granted to `_default` in `capabilities.py:393`).
- **Screen capture (`jarvis ask --screen`, `src/openjarvis/cli/_screen.py:30-56`)**: runs only when the user passes `--screen` on `jarvis ask`, capturing primary monitor to a temp PNG (`jarvis_screen_*.png`).
- **Other file-access tools**: `_paths.file_tool_kwargs` (`_paths.py:22-26`) and `MCPServer._auto_discover_tools` (`mcp/server.py:197-216`) wire `allowed_dirs` **only** to `file_read` and `file_write`. `pdf_extract` (`pdf_tool.py:161-179`), `git_status`/`git_diff`/`git_log` (`git_tool.py:148-252`), `audio_transcribe` (`audio_tool.py:66-154`), `apply_patch` (`apply_patch.py:267-325`), and `db_query` (`db_query.py:218-249`) do not reject paths outside `allowed_dirs`. `CodeInterpreterTool` and `ReplTool` block `open`/`os`/`pathlib` via AST allowlisting (`json`, `math`, `time`).

#### Direct Answers to Specific Task 3 Questions

1. **Does "auto-detect local data sources" scan the home directory, Documents, Downloads, browser profiles, or Obsidian vaults?**
   - **No** on Documents, Downloads, Desktop, browser profiles, or Obsidian vault discovery. `detect_local_sources()` (`src/openjarvis/cli/deep_research_setup_cmd.py:29-88`) checks only three inputs:
     1. `_DEFAULT_NOTES_DB = Path.home() / "Library" / "Group Containers" / "group.com.apple.notes" / "NoteStore.sqlite"`
     2. `_DEFAULT_IMESSAGE_DB = Path.home() / "Library" / "Messages" / "chat.db"`
     3. Explicit `--obsidian-vault` CLI parameter (`if obsidian_vault_path and obsidian_vault_path.is_dir(): ...`).
   - `detect_token_sources()` (`deep_research_setup_cmd.py:129-155`) checks only `DEFAULT_CONFIG_DIR / "connectors"` (`gmail_imap.json`, `outlook.json`, `slack.json`, `notion.json`, `granola.json`).
2. **Does anything watch, index, or upload files on a schedule or on first run?**
   - **No local file watcher exists** (`repo_watcher.toml` polls GitHub APIs via HTTP).
   - **First run (`jarvis` bare invocation, `_first_run.py:25-48` -> `init_cmd.py:465-568`)** creates `config.toml`, `SOUL.md`, `MEMORY.md`, `USER.md`, and `skills/` inside `DEFAULT_CONFIG_DIR` and runs `PrivacyScanner.run_quick()` (`pgrep` process check / macOS or Linux disk encryption check — **does not index or upload files**). `AnalyticsConfig.enabled` defaults to `False` (`config.py:1221` / CLI JSON output).
   - **Scheduled jobs**: `StorageConfig.enabled = False`, `SchedulerConfig.enabled = False`, `ProactiveConfig.enabled = False`, `DigestConfig.enabled = False`. `SyncScheduler` (`connectors/scheduler.py`) is not started automatically by `serve.py` or `app.py`. `AgentManagerConfig.enabled = True` starts `AgentScheduler` in `jarvis serve` (`serve.py:690-799`), running only agents explicitly created in `agents.db` with `schedule_type in ("cron", "interval")`.
3. **Does `jarvis scan` read files or only settings? Show what it opens.**
   - **Host mode (`jarvis scan` without `--data-boundaries`)** reads **no files at all**; it runs subprocess checks (`fdesetup status`, `profiles status -type enrollment`, `defaults read com.apple.bird optout_preference`, `lsblk -o NAME,TYPE,FSTYPE -J`, `pgrep -x <proc>`, `lsof`/`ss`, `scutil --dns` in `src/openjarvis/cli/scan_cmd.py:82-336`). Note `check_icloud_sync()` (`:142-144`, `darwin` only) compares `get_config_dir().resolve()` against `~/Library/Mobile Documents/`.
   - **Data-boundary mode (`jarvis scan --data-boundaries`)** opens **only `config.toml`** via `load_config(config_path)` (`scan_cmd.py:483`) and uses `.exists()`, `.stat().st_mode`, and directory filename listing (`connectors/*.json` hashed with SHA-256, `data_boundary_audit.py:1248-1311,1509,1858`), never reading database rows, memory files, or token payloads.
4. **What happens when a command is launched from a folder that contains personal files (the `"."` default in `allowed_dirs`)?**
   - `SecurityConfig.allowed_dirs` defaults to `["."]` (`config.py:1461`). When `FileReadTool` / `FileWriteTool` or `resolve_workspace_dirs` runs without an explicit override in `config.toml`, `Path(".").expanduser().resolve()` resolves to **that launch directory** (`cwd`). Launching Jarvis from `C:\Users\prasa` with default `config.toml` places your entire `40+ GB` home profile inside `allowed_dirs` for `file_read` (which is allowed under `_default`), and exposes relative paths inside `cwd` directly.

---

## 4. Verdict

### **SAFE ONLY WITH CONFIG**

Out of the box without configuration, OpenJarvis stores state in `%USERPROFILE%\.openjarvis`, sets `allowed_dirs = ["."]` (trusting launch `cwd`), and leaves secondary tools (`memory_index`, unconfigured `/memory/index`, `pdf_extract`, `git_*`, `audio_transcribe`, `browser_screenshot(path)`, and `shell_exec` if `code:execute` is granted) outside `allowed_dirs` checks. When isolated as tested here (`OPENJARVIS_HOME=D:\JarvisData`, `OPENJARVIS_WORKSPACE=D:\JarvisData\workspace`, explicit `allowed_dirs = ["D:/JarvisData/workspace"]`, `[security.capabilities] enabled = true, default_deny = true`, and launched from `D:\JarvisData\workspace`), `file_read` strictly enforces workspace boundaries (blocking outside paths, `..` traversals, and NTFS junctions) while `ToolExecutor` denies `file_write` and `shell_exec` by default.

### Prioritised Fix List (Proposed — Awaiting Approval Before Editing `src/`)

1. **[P0] Refuse `"."`, reject `allowed_dirs = []`, and refuse to start when `cwd` is a user profile root:**
   - Replace `SecurityConfig.allowed_dirs = ["."]` with an explicit safe default such as `get_config_dir() / "workspace"` (`$OPENJARVIS_HOME/workspace`), fail closed if `allowed_dirs = []` (unless an explicit opt-in flag is set), and reject startup/tool init if an allowlist resolves to `Path.home()` or any ancestor of `Path.home()`.
   - Target files: `src/openjarvis/core/config.py:1461`, `src/openjarvis/tools/_paths.py:10-56`, `src/openjarvis/tools/file_read.py:55`, `src/openjarvis/tools/file_write.py:71`.
2. **[P0] Enforce `allowed_dirs` and `is_sensitive_file` consistently across ingestion and all local-file tools:**
   - Check `is_sensitive_file(path)` on direct file targets in `ingest_path()` (`tools/storage/ingest.py:241-243`); add `Capability.FILE_READ` and `allowed_dirs` checks in `MemoryIndexTool` (`storage_tools.py:300-345`, `capabilities.py:438`); make `POST /memory/index` (`api_routes.py:361-372`) fall back to `config.security.allowed_dirs` (or return HTTP `403`) when `OPENJARVIS_WORKSPACE` is unset.
   - Wire `allowed_dirs` across `pdf_extract`, `audio_transcribe` (plus `is_sensitive_file`), `git_status`/`git_diff`/`git_log`/`git_commit`, `apply_patch`, `db_query`, and `browser_screenshot(path=...)` (also requiring `Capability.FILE_WRITE` when saving screenshots).
3. **[P1] Make `shell_exec` honour `allowed_dirs`:**
   - Validate `working_dir` (and default child `cwd` to `allowed_dirs[0]`) in `ShellExecTool.execute()` (`shell_exec.py:209-260`) when `code:execute` is explicitly granted, and avoid exposing `USERPROFILE`/`HOME` unless explicitly enabled or running inside `docker_shell_exec`.
4. **[P1] Require explicit allowlisted path + opt-in flag for `research`/`deep-research-setup`, `connect`, and `memory index` CLI:**
   - Gate `deep_research_setup` / `research` (`deep_research_setup_cmd.py`) and `connect` (`connect_cmd.py:73-95`) behind `--path` validation against `config.security.allowed_dirs` (and require explicit opt-in before probing `~/Library/...`); require confirmation / `--allow-outside-workspace` when `jarvis memory index` (`memory_cmd.py:63-85`) targets paths outside `allowed_dirs`.
5. **[P2] Keep `mine`, `pearl`, and `tunnel` inside `OPENJARVIS_HOME` / authenticated boundaries:**
   - Move `mine`'s default HuggingFace mount (`mining/_docker.py:341`) from `Path.home() / ".cache" / "huggingface"` to `get_cache_dir() / "huggingface"` and validate `--local-model`; require `--pearl-home` / `$PEARL_HOME` / `PATH` rather than probing `Path.home() / "pearl"` (`pearl_cmd.py:26`); require API auth + `OPENJARVIS_WORKSPACE` before `jarvis tunnel` (`tunnel_cmd.py`).
