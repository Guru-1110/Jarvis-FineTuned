# OpenJarvis Privacy Safe-Defaults Fixes (`FIX-1` – `FIX-5`)

Branch: `fix/privacy-safe-defaults` (from `phase-0-security` / `main`)  
Scope note: **FIX-6** (`jarvis tunnel` / `mine` / `pearl`) is intentionally out of scope for this PR; only the `jarvis tunnel` preflight guard is planned for a separate small follow-up PR.

---

## Summary of Implemented Fixes

| Fix | Change Summary | Explicit Override / Opt-In |
| --- | --- | --- |
| **FIX-1** | Removed `["."]` default from `SecurityConfig.allowed_dirs`; defaults to `$OPENJARVIS_WORKSPACE` or `<OPENJARVIS_HOME>/workspace` (`get_workspace_dirs()`). Empty `allowed_dirs = []` now **denies all paths** instead of unlocking the full disk. | `[security].allow_unrestricted_paths = true` |
| **FIX-2** | CLI startup (`openjarvis.cli.cli`) refuses to launch when `cwd` matches a user profile root (`Path.home()`, `HOME`, `USERPROFILE`) or broad personal folder (`Desktop`, `Documents`, `Downloads`, `OneDrive` roots), while allowing project subdirectories such as `Downloads/OpenJarvis`. Error names the safe workspace path. | `--allow-personal-cwd` or `OPENJARVIS_ALLOW_PERSONAL_CWD=1` |
| **FIX-3** | Added shared cross-platform boundary checks in `src/openjarvis/security/path_guard.py` (`normalize_path`, `is_path_within`, `check_path_allowed`, `PATH_GUARDED_TOOLS`) resolving symlinks, Windows NTFS junctions, `..` traversal, and Windows case (`os.path.normcase`), and wired them across `file_read`, `file_write`, `memory_index`, `ingest_path` (including direct `is_sensitive_file` check + escaping-symlink skip), `pdf_extract`, `git_status`, `git_diff`, `git_log`, `git_commit`, `audio_transcribe` (plus `is_sensitive_file`), `apply_patch`, `db_query` (`db_path` + `ATTACH`/`VACUUM INTO`), `browser_screenshot` (`path` + `Capability.FILE_WRITE`), `POST /v1/memory/index`, `POST /v1/connectors/{id}/connect` (filesystem connectors), CLI `connect --path`, `research` / `deep-research-setup`, and `memory index`. Added `Capability.FILE_READ` to `memory_index` and `Capability.FILE_WRITE` to `browser_screenshot`; wired `allowed_dirs` across `file_tool_kwargs`, `MCPServer`, `SystemBuilder`, `tool_resolver`, `QueryOrchestrator`, `cli/ask.py`, and `sdk.py`. | `[security].allow_unrestricted_paths = true` or CLI `--allow-outside-workspace` (`memory index`, `connect`, `deep-research-setup` / `research`) |
| **FIX-4** | Updated `ShellExecTool` (`working_dir` and detectable command path arguments/redirections via `detect_shell_outside_path()`) to honour `[security].allowed_dirs`, defaulting child `cwd` to the primary workspace directory when omitted. Documented in `ShellExecTool.spec.description` and `docs/upgrade/PRIVACY_SETUP.md` that shell command filtering is **best-effort** and the primary security control remains `[security.capabilities] default_deny = true` (`code:execute` denied). | `[security].allowed_dirs` / `allow_unrestricted_paths` (note `code:execute` must be explicitly granted to run `shell_exec`) |
| **FIX-5** | Removed silent `mkdir ~/.openjarvis` from read-only `load_config()` and background version cache (`_version_check.py`). On unconfigured first run (`OPENJARVIS_HOME` and `XDG_DATA_HOME` unset and no existing state), `jarvis`, `jarvis init`, and `jarvis quickstart` print the target state directory and `OPENJARVIS_HOME` override instructions and refuse to create `~/.openjarvis` without explicit confirmation. Never auto-indexes any directory on first run. | Interactive `y` confirmation, `--confirm-default-home`, or `OPENJARVIS_ACCEPT_DEFAULT_HOME=1` |

---

## Configuration Reference

```toml
[security]
enabled = true
# Defaults to $OPENJARVIS_WORKSPACE, else <OPENJARVIS_HOME>/workspace.
# Setting allowed_dirs = [] denies all path access unless allow_unrestricted_paths = true.
allowed_dirs = ["D:/JarvisData/workspace"]
allow_unrestricted_paths = false

[security.capabilities]
enabled = true
default_deny = true
```

---

## Test Coverage

- **New regression suite**: [`tests/security/test_privacy_safe_defaults.py`](../../tests/security/test_privacy_safe_defaults.py) (`TestFix1SafeWorkspaceDefaults`, `TestFix2ProfileRootStartupGuard`, `TestFix3SharedPathGuard`, `TestFix4ShellExecPathGuard`, `TestFix5ExplicitHomeCreation`), written failing-before / passing-after for each fix.
- **Approved default-test updates**:
  - [`tests/tools/test_allowed_dirs_config.py`](../../tests/tools/test_allowed_dirs_config.py): replaced `allowed_dirs == ["."]` and `[] == unrestricted` assertions with workspace-default, empty-list deny-all, and explicit `allow_unrestricted_paths = true` opt-in assertions.
  - [`tests/security/test_f5_secure_defaults.py`](../../tests/security/test_f5_secure_defaults.py): updated fresh-user filesystem boundary and default config tests to verify workspace defaults (`get_workspace_dirs()`), `[]` deny-all, and `allow_unrestricted_paths = true`.
- **Fixture isolation adjustments in existing tests (zero assertions modified)**: isolated `OPENJARVIS_WORKSPACE`, `OPENJARVIS_ALLOW_PERSONAL_CWD`, and `OPENJARVIS_ACCEPT_DEFAULT_HOME` in [`tests/conftest.py`](../../tests/conftest.py) so host environment variables never bleed into pytest runs, and added explicit `OPENJARVIS_WORKSPACE` / `allowed_dirs` test workspace setup to legacy `tmp_path`/repo-cwd mechanics tests in `tests/tools/` (`test_file_read.py`, `test_file_write.py`, `test_apply_patch.py`, `test_audio_tool.py`, `test_db_query.py`, `test_pdf_tool.py`, `test_git_tool.py`, `test_storage_tools.py`, `test_browser.py`, `test_shell_exec.py`), `tests/security/test_n5_no_self_modification.py` (`test_file_read_on_src_openjarvis_still_allowed` and `test_blocks_shell_based_self_modification_attempts`), `tests/cli/test_memory_cmd.py` (`test_memory_index_file`, `test_memory_index_replaces_existing_source`), `tests/sdk/test_sdk.py` (`test_index_file`), `tests/integration/test_integration.py` (`test_index_and_search`), `tests/server/test_connector_test_isolation.py` (`test_delayed_sync_finishes_before_database_paths_are_restored`), and `tests/server/test_connectors_router.py` (`test_connect_obsidian`, `test_trigger_sync`).
