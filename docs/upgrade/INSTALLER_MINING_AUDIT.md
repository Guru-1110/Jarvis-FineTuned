# F29 Security & Hygiene Audit: Installers & Pearl Mining

> **Audit Scope:** Read-only inspection of `scripts/install/` and `src/openjarvis/mining/` (`_constants.py`, `_install.py`) per `UPGRADE_PLAN.md §2 F10` and `PROGRESS.md F29`.  
> **Runtime Policy:** Documentation-only audit; zero runtime behavior changes were made to `scripts/install/` or `src/openjarvis/mining/`.

---

## 1. Installer Audit (`scripts/install/`)

### Files Audited
- [`scripts/install/install.sh`](../../scripts/install/install.sh)
- [`scripts/install/bg-orchestrator.sh`](../../scripts/install/bg-orchestrator.sh)
- [`scripts/install/install-rust.sh`](../../scripts/install/install-rust.sh)
- [`scripts/install/build-extension.sh`](../../scripts/install/build-extension.sh)
- [`scripts/install/pull-model.sh`](../../scripts/install/pull-model.sh)
- [`scripts/install/jarvis-wrapper.sh`](../../scripts/install/jarvis-wrapper.sh)
- [`scripts/install/jarvis-uninstall.sh`](../../scripts/install/jarvis-uninstall.sh)

### Verified Safeguards (Working as Designed)
1. **Analytics Consent Is Opt-In / Off in Non-Interactive Runs (`install.sh:25, 32-37, 263-348`):**
   - `ANALYTICS_ENABLED` initializes to `0`, and `--analytics` and `--no-analytics` reject being combined.
   - `choose_analytics()` checks whether `/dev/tty` is openable on interactive stderr (`[[ ! -t 2 ]] || ! { exec 3<> /dev/tty; }`) and defaults to **off** in headless/CI/unattended runs without accepting piped stdin defaults.
   - `persist_analytics_choice()` records `analytics.enabled` and `analytics.choice_recorded` into the config TOML cleanly on both fresh installs and reruns.
2. **Safe Uninstall Guards (`jarvis-uninstall.sh:44-98`):**
   - `jarvis-uninstall.sh` resolves physical paths (`pwd -P`), refuses `/`, `$HOME`, ancestors of `$HOME`, and broad system/temp directories (`/tmp`, `/var/tmp`, `/usr`, `/etc`, etc.), and requires a non-symlink `.state/install-state.json` ownership marker containing a completed stage before deleting anything.
3. **Detached Background Orchestration (`bg-orchestrator.sh`, `pull-model.sh`, `build-extension.sh`):**
   - Background model pulls hash model IDs with SHA-256 under `.state/models/v1/` and use atomic `.tmp` -> rename transitions.
   - `build-extension.sh` verifies `import openjarvis_rust` inside the actual `$OPENJARVIS_HOME/.venv` runtime environment.

### Supply-Chain & Configuration Recommendations (Documented Only)
| Area | Location | Current State | Recommendation |
|---|---|---|---|
| Floating repository clone | `install.sh:233, 547-551` | Clones `OPENJARVIS_REPO_URL` (`master`/default branch) with `--filter=blob:none` without checking out a pinned release tag or commit SHA. | Add optional `OPENJARVIS_REF` defaulting to a pinned release tag and verify GPG/sigstore signatures when available. |
| Editable package install | `install.sh:632-635` | Runs `uv pip install -e .` rather than `--frozen` against `uv.lock`. | Use `uv sync --locked` / lock-pinned requirements where possible for reproducible installs. |
| Piped remote bootstraps | `install.sh:534, 642`, `install-rust.sh:14` | Executes upstream install scripts (`astral.sh/uv`, `ollama.com`, `sh.rustup.rs`) over TLS without local SHA-256 verification. | Document checksum/pinned-version bootstrap instructions for air-gapped or high-assurance environments. |
| Default config cloud flag | `install.sh:698-702` | Passes `--prefer-cloud-when-available` to `_bootstrap --write-config`. | Keep `N6` `enforce_cloud_egress()` fail-closed (always enforced regardless of config) and document strict local-only usage (`--no-prefer-cloud` / explicit workspace setup in [`PRIVACY_SETUP.md`](PRIVACY_SETUP.md)). |

---

## 2. Pearl Mining Constants & Installer Audit (`src/openjarvis/mining/`)

### Current State Verified
- **`PEARL_REPO` (`src/openjarvis/mining/_constants.py:14`):** Points to `https://github.com/pearl-research-labs/pearl.git`.
- **`PEARL_PINNED_REF` (`src/openjarvis/mining/_constants.py:17`):** Currently set to `"master"` with inline comment noting to replace with an H100-verified commit/tag at release time.
- **`PEARL_IMAGE_TAG` (`src/openjarvis/mining/_constants.py:18`):** Interpolates `PEARL_PINNED_REF` directly (`openjarvis/pearl-miner:master`).
- **Opt-In / Non-Intrusive Detection (`src/openjarvis/mining/_install.py:23-62`):** `pearl_packages_available()` strictly inspects `sys.modules` and `importlib.util.find_spec` read-only and never downloads packages automatically; missing packages surface `install_hint()`.

### Recommendations (Documented Only)
1. **Pin Immutable Commit/Tag:** Replace `PEARL_PINNED_REF = "master"` in `src/openjarvis/mining/_constants.py:17` with an immutable 40-character Git commit SHA (or signed immutable tag) and update `PEARL_IMAGE_TAG` to reference an immutable digest (`@sha256:...`) once GPU CI validates the target build.
2. **Verify Downloaded Artifacts:** When adding a `build_from_pin` helper, verify Git commit hash and tarball/wheel SHA-256 digests before executing any build script.
3. **Preserve Strict Opt-In:** Keep mining disabled unless explicitly invoked (`jarvis mine` / `jarvis pearl`) and keep GPU/PyPI optional extras separate from default OpenJarvis installation.
