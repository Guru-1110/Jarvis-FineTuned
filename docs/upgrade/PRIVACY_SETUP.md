# Privacy Setup & Isolated Data Folder Guide

Run OpenJarvis with all configuration, databases, caches, and agent workspaces isolated in a dedicated directory outside your home profile (for example `D:\JarvisData`) so personal files under `C:\Users\<user>` (or `/home/<user>`) are never touched or indexed.

---

## 1. Create a Dedicated Data & Workspace Layout

Create a dedicated root for OpenJarvis state (`OPENJARVIS_HOME`) and a separate sandboxed workspace subfolder for file tools:

```powershell
New-Item -ItemType Directory -Force -Path "D:\JarvisData\workspace\notes" | Out-Null
```

Keep `OPENJARVIS_HOME` **outside** both your personal profile (`C:\Users\<user>`) and the `OpenJarvis` source repository itself. OpenJarvis refuses to run if `OPENJARVIS_HOME` resolves inside its own source tree.

---

## 2. Set `OPENJARVIS_HOME` and `OPENJARVIS_WORKSPACE`

By default, when `OPENJARVIS_HOME` (and `XDG_DATA_HOME`) are unset, OpenJarvis stores its config, SQLite databases (`memory.db`, `knowledge.db`, `traces.db`, `telemetry.db`, `audit.db`, `sessions.db`, `agents.db`, `pending_memories.db`, `sync_state.db`, `scheduler.db`), `.vault_key`, credentials, Markdown memory files (`SOUL.md`, `MEMORY.md`, `USER.md`), and `cache/` under `~/.openjarvis` (`%USERPROFILE%\.openjarvis` on Windows).

### Windows PowerShell (Current Session Only)

```powershell
$env:OPENJARVIS_HOME = "D:\JarvisData"
$env:OPENJARVIS_WORKSPACE = "D:\JarvisData\workspace"
```

### Windows PowerShell (Persist with `setx`)

```powershell
setx OPENJARVIS_HOME "D:\JarvisData"
setx OPENJARVIS_WORKSPACE "D:\JarvisData\workspace"
```

Open a new PowerShell window after `setx` so new processes inherit the environment variables.

### Running Commands When `jarvis` Is Not on `PATH`

Always run OpenJarvis from inside `D:\JarvisData\workspace` using `uv run --project`:

```powershell
Set-Location "D:\JarvisData\workspace"
uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis config path
```

### WSL / Linux / macOS

```bash
export OPENJARVIS_HOME="/mnt/d/JarvisData"
export OPENJARVIS_WORKSPACE="/mnt/d/JarvisData/workspace"
```

> **Why set `OPENJARVIS_WORKSPACE` too?** Setting `OPENJARVIS_WORKSPACE` (`;` separated on Windows, `:` on POSIX) explicitly pins the default workspace for all file tools, `shell_exec`, CLI commands, and `POST /v1/memory/index` even without a `config.toml`. When `OPENJARVIS_WORKSPACE` is unset, Jarvis now falls back cleanly to `[security].allowed_dirs` from `config.toml` (or `<OPENJARVIS_HOME>/workspace` when unconfigured).

---

## 3. Configure `[security]` Allowlists in `config.toml`

`[security].allowed_dirs` now defaults to `$OPENJARVIS_WORKSPACE` (or `<OPENJARVIS_HOME>/workspace` when `OPENJARVIS_WORKSPACE` is unset) — never `"."`. An empty `allowed_dirs = []` denies all paths; unrestricted access requires `allow_unrestricted_paths = true`. Both local file tools and `shell_exec` enforce `allowed_dirs` (`shell_exec` checks `working_dir` and detectable path arguments on a **best-effort** basis because shell commands can still reference paths indirectly via scripts, variables, or obfuscation; the primary control is leaving capability `code:execute` denied via `default_deny = true`).

Because `jarvis config set` only accepts scalar values (`bool`, `int`, `float`, `str`) and cannot write TOML arrays, edit `D:\JarvisData\config.toml` directly:

```powershell
# Always work from inside your isolated workspace directory
Set-Location "D:\JarvisData\workspace"
```

Add or update these sections in `D:\JarvisData\config.toml`:

```toml
[agent]
# Limit enabled tools to only what this workspace needs.
# All path-aware tools enforce [security].allowed_dirs; note that shell_exec
# path filtering is best-effort and code:execute remains denied by default.
tools = "file_read,think,calculator"
context_from_memory = false

[tools.storage]
default_backend = "sqlite"
db_path = "D:\\JarvisData\\memory.db"
facts_path = "D:\\JarvisData\\memory_facts.jsonl"
pending_db_path = "D:\\JarvisData\\pending_memories.db"
# Disable background conversation fact extraction unless needed
enabled = false

[tools.mcp]
# Keep external MCP servers empty unless explicitly configured
servers = ""

[security]
enabled = true
profile = "personal"
scan_input = true
scan_output = true
mode = "redact"
enforce_tool_confirmation = true
# Restrict file_read / file_write strictly to chosen folders:
allowed_dirs = ["D:/JarvisData/workspace"]
# To opt in a second folder explicitly later:
# allowed_dirs = ["D:/JarvisData/workspace", "D:/Projects/AllowedNotes"]

[security.capabilities]
enabled = true
default_deny = true
# Leave policy_path unset so the baseline `_default` grants only
# `file:read`, `network:fetch`, `memory:read`, and `memory:write`
# (keeping `file:write`, `code:execute`, `schedule:create`, `channel:send`,
# and `system:admin` denied by default).
policy_path = ""

[proactive]
enabled = false
```

---

## 4. Keep Connectors & Indexing Strictly Opt-In

OpenJarvis does **not** run automatic background scans of your home directory or start `SyncScheduler` by default. Personal files are only indexed when you explicitly ingest a path or configure a connector:

- **Explicit document indexing:** Only pass allowlisted folders (e.g., `jarvis memory index D:\JarvisData\workspace\notes`) — never `C:\Users\<user>`.
- **Filesystem connectors:** Only point `jarvis connect obsidian --path <dir>` or `jarvis connect whatsapp --path <dir>` at curated export folders under `D:\JarvisData\...` (never your whole profile).
- **MCP filesystem server (`jarvis add filesystem`):** Do not add it unless scoped strictly to `D:\JarvisData\workspace`.

---

## 5. Verify Isolation & Confirm Nothing Else Is Indexed

Run all checks from `D:\JarvisData\workspace` with `OPENJARVIS_HOME=D:\JarvisData` and `OPENJARVIS_WORKSPACE=D:\JarvisData\workspace`:

```powershell
Set-Location "D:\JarvisData\workspace"
$env:OPENJARVIS_HOME = "D:\JarvisData"
$env:OPENJARVIS_WORKSPACE = "D:\JarvisData\workspace"
```

1. **Confirm active root, config, cache directories, and loaded policy:**
   ```powershell
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis config path
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis config show loaded --json
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis doctor
   ```
   Verify `Resolved via: OPENJARVIS_HOME`, confirm every path (`Home (root)`, `Config file`, `Cache`, `db_path` fields, `soul_path`/`memory_path`/`user_path`) starts with `D:\JarvisData`, and confirm `security.allowed_dirs` is `["D:/JarvisData/workspace"]` (not `"."`).

2. **Run the built-in data-boundary audit:**
   ```powershell
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis scan --data-boundaries --strict --show-paths
   ```
   Confirm that no unexpected cloud leakage or mis-scoped local stores are flagged and all reported local store paths point under `D:\JarvisData`.

3. **Check memory & indexed document counts:**
   ```powershell
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis memory stats
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis memory list
   ```
   Verify `Database path` points to `D:\JarvisData\memory.db` and inspect `Documents` / stored facts.

4. **Check connector status:**
   ```powershell
   uv run --project C:\Users\prasa\Downloads\OpenJarvis jarvis connect --list
   ```
   Verify connectors you did not explicitly configure show `disconnected`. (This check inspects configured paths/token existence only; it does not read user file contents.)

5. **Inspect indexed `source` paths directly in SQLite (when DBs exist):**
   ```powershell
   @'
   import os, pathlib, sqlite3
   root = pathlib.Path(os.environ["OPENJARVIS_HOME"])
   for db, tbl in [("memory.db", "documents"), ("knowledge.db", "knowledge_chunks")]:
       p = root / db
       if p.exists():
           c = sqlite3.connect(p)
           if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone():
               print(db, [r[0] for r in c.execute(f"SELECT DISTINCT source FROM {tbl}")])
           c.close()
   '@ | uv run --project C:\Users\prasa\Downloads\OpenJarvis python -
   ```
   Confirm every returned `source` belongs solely to your allowlisted folders and nothing references your home profile directory.

6. **Confirm your Windows profile was untouched:**
   Check that `%USERPROFILE%\.openjarvis` has not been created (or contains no newly modified `.db` or `config.toml` files).
