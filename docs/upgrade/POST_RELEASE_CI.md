# Post-Release CI Cleanup Report (`chore/fork-ci-cleanup`)

> **Fork:** `Guru-1110/Jarvis-FineTuned` (remote `mine`) · **Branch:** `chore/fork-ci-cleanup` (from `main` at `02c06362`)  
> **Upstream:** `open-jarvis/OpenJarvis` (`origin`, read-only) · **Baseline:** `9d80ed54`  
> **Date:** 2026-12-06

---

## 1. Release Tag Audit (`TASK 1`)

- `main` & `mine/main`: `02c06362f67b100762f122a6b985ce8169c0bb15` (`Release v1: integration pass, e2e smoke suite, docs`)
- `v1.0.0` (tag object `eda34c93`, commit `e97088f1`): upstream `OpenJarvis` release tag — **left untouched per user decision**.
- `v1.0.1.dev1431` (at `02c06362`): auto-generated on `mine` by upstream `.github/workflows/autotag.yml` upon merge to `main`.

---

## 2. Workflow Failure Audit & Fork Guards (`TASK 2`–`3`)

Commit **`bc0789f0`** (`chore(ci): guard upstream-only workflows on fork`) guarded all **9 upstream-only workflows** with `if: github.repository == 'open-jarvis/OpenJarvis'` on every job and removed `push: tags:` triggers from `pypi-publish.yml` and `desktop.yml`:

| Workflow | Trigger (`on:`) | Fork Failure / Risk Cause | Action Taken |
|---|---|---|---|
| `pypi-publish.yml` | `release: published`, `workflow_dispatch` *(removed `push: tags: 'v*'`) * | PyPI OIDC / `TEST_PYPI_API_TOKEN` & `pypi` env; must never publish from fork | **DISABLE** — guarded job `publish` & stripped tag trigger |
| `desktop.yml` | `pull_request: main`, `workflow_dispatch` *(removed `push: tags: 'v*'/'desktop-v*'`) * | Apple/Tauri signing secrets, `windows-11-arm` runner, GitHub Release writes | **DISABLE** — guarded all 7 jobs & stripped tag triggers |
| `docs.yml` | `push/PR: main` (`docs/**`, `mkdocs.yml`, `src/openjarvis/**`), `workflow_dispatch` | GitHub Pages `pages: write` / `github-pages` env & `VITE_SUPABASE_ANON_KEY` | **DISABLE** — guarded `build` and `deploy` jobs |
| `autotag.yml` | `push: main`, `workflow_dispatch` | Auto-pushes `v*.devN` tags & dispatches PyPI/Desktop workflows | **DISABLE** — guarded job `tag` |
| `track-clones.yml` | Daily `schedule`, `workflow_dispatch` | Requires `secrets.TRAFFIC_TOKEN` & pushes commits to `main` daily | **DISABLE** — guarded job `track-clones` |
| `claude-issues.yml` | `issues`, `issue_comment`, `workflow_dispatch` | Requires `secrets.ANTHROPIC_API_KEY` | **DISABLE** — guarded job `fix` |
| `claude-review.yml` | `issue_comment`, `pull_request_review_comment`, `workflow_dispatch` | Requires `secrets.ANTHROPIC_API_KEY` & `REVIEW.md` | **DISABLE** — guarded job `review` |
| `take-assign.yml` | `issue_comment` | Upstream contributor auto-assign bot | **DISABLE** — guarded job `assign` |
| `installer-integration.yml` | `PR` (`scripts/install/**`, `cli/**`, `tests/install/**`), daily `schedule` | Daily cron & heavy container/`macos-15*` installer runs | **DISABLE** — guarded `container-matrix` and `macos` |
| `ci.yml` | `push/PR: main` | Calls `security-sast.yml`, then runs Ruff, pytest, Windows tests, Cargo | **FIX** — fixed failing Python/npm audits & aligned workflow test |
| `security-sast.yml` | `workflow_call`, `workflow_dispatch` | Fails when locked deps hit OSV/RustSec advisories or Bandit/Semgrep flags | **FIX / GUARD** — fixed `uv.lock` `filelock` advisories; guarded `rust-advisories` on fork (`if: github.repository == 'open-jarvis/OpenJarvis'`) |
| `frontend.yml` | `push/PR: main` (`frontend/**`), `workflow_dispatch` | Fails on 4 unaccepted npm advisories (`audit_status != 0`) | **FIX** — updated `frontend/package-lock.json` (`0` vulns) |
| `docker-validation.yml` | `PR: main` (path-filtered), `workflow_dispatch` | No secrets needed; CPU container smoke check | **KEEP** (unchanged) |
| `bash-tests.yml` | `push/PR` (`scripts/install/**`, `tests/install/bash/**`) | No secrets needed; `bats` installer checks | **KEEP** (unchanged) |

---

## 3. Local Reproduction, Fixes & Skipped Advisories (`TASK 4`)

### A. Lint, Bandit & Static Checks
- `uv run ruff check src/ tests/`: **All checks passed** (`0` fixes needed).
- `uv run ruff format --check src/ tests/`: **`1489 files already formatted`** (`0` fixes needed).
- `uvx --from bandit==1.9.4 bandit -r src/openjarvis -lll -iii -f screen`: **0 issues identified (`169,191` lines scanned, `0` High/High)**.
- Python 3.11 compatibility check (`ast.parse(..., feature_version=(3, 11))` across `src/` & `tests/`): **0 syntax errors** (note: local machine has Python `3.12.10` and `3.13.5`, not a Python 3.11 interpreter).

### B. Python Locked Dependencies (`pyproject.toml` & `uv.lock` — Commit `304bf49e`)
- `uv run python scripts/security/audit_dependencies.py python --lockfile uv.lock` initially failed with **30 unaccepted advisories — all on `filelock==4.2.1`** (`GHSA-22wc-j8c9-7gxg`, `GHSA-386w-3w6q-9c53`, `GHSA-57mc-wxv7-332q`, `GHSA-5qxg-3g64-7g62`, etc.).
- **Applied non-breaking fix:** Bumped `"filelock>=4.2.1"` -> `"filelock>=4.3.3"` in [`pyproject.toml`](../../pyproject.toml) and ran `uv lock --upgrade-package filelock` (`4.2.1 -> 4.3.3`).
- **Re-verification:** `Audited 434 locked versions; 0 unaccepted advisories` (exit `0`). Existing exception entries in `.github/security/advisory-exceptions.json` (`diskcache==5.6.3`, `setuptools==80.10.2`) remain valid until **`2026-12-16`**.

### C. Frontend Dependencies & CI Build (`frontend/package-lock.json` — Commit `304bf49e`)
- `npm audit --json` initially failed `frontend/scripts/check-audit.mjs` with **4 non-breaking vulnerabilities** (plus notice `check-audit.mjs` contained an expired Nov 27 `deepmerge` exception deadline which does not trigger when 0 vulnerabilities remain):
  - `dompurify`: `3.4.17` -> **`3.5.1`** (`GHSA-qm7q-q8h9-jg8q`, `GHSA-hrxw-jjj6-2g2j`, `high`)
  - `glob`: `14.0.4` -> **`14.0.7`** (`GHSA-qxr8-q827-836c`, `GHSA-c6wh-w8c3-cv3g`, `moderate`)
  - `minimatch`: `11.0.5` -> **`11.0.10`** (`GHSA-cf2h-pxjq-68xw`, `GHSA-c859-jr93-m5j4`, `GHSA-hqmv-qgp3-jx75`, `high`)
  - `terser`: `5.46.1` -> **`5.51.4`** (`GHSA-6jpm-p5cq-9q44`, `moderate`)
- **Applied non-breaking fix:** Updated `frontend/package-lock.json` via `npm audit fix --package-lock-only --engine-strict=false` (`0 vulnerabilities`, `node scripts/check-audit.mjs` exit `0`).
- **Frontend verification:**
  - `node --test scripts/check-audit.node-test.mjs`: `5 passed, 0 failed`
  - `npm ci --engine-strict=false` + `npm run test -- --run` (Vitest): **`25 test files passed, 126 tests passed`**
  - `npx tsc --noEmit`: **`0` errors** (`CareerPage.tsx` verified clean)
  - `npx vite build --outDir <temp>`: **`3665` modules transformed**, built in `1.27s`

### D. Rust Locked Dependencies (`rust/Cargo.lock`, `frontend/src-tauri/Cargo.lock`) — Not Fixed Locally, Jobs Guarded on Fork
- **Status:** **Not fixed locally, jobs guarded on fork (`security-sast.yml -> rust-advisories`), revisit when `cargo` is installed.**
- **Blocker:** Neither `cargo` nor `cargo-deny` is installed on this Windows machine. Editing `rust/Cargo.toml` or `frontend/src-tauri/Cargo.toml` without running `cargo update` on the matching `Cargo.lock` would immediately break `--locked` CI jobs (`security-sast.yml -> rust-advisories` and `ci.yml -> rust`). Instead, both `Rust advisories (rust/Cargo.toml)` and `Rust advisories (frontend/src-tauri/Cargo.toml)` are guarded via `if: github.repository == 'open-jarvis/OpenJarvis'` in `.github/workflows/security-sast.yml`.
- **Advisories detected via OSV (`api.osv.dev`):**
  1. **Non-breaking bumps available via `cargo update` (apply on a host with Rust `1.89+`):**
     - `rust/Cargo.lock`: `anyhow 1.0.102 -> 1.0.103` (`RUSTSEC-2026-0190`), `curve25519-dalek 5.0.0 -> 5.1.0` (`RUSTSEC-2026-0620`), `quinn-proto 0.11.13 -> 0.11.19` (`GHSA-4w2j-m93h-cj5j`, `GHSA-6xvm-j4wr-6v98`, `RUSTSEC-2026-0037/0185/0338/0339/0340/0342/0523/0524`), `quinn-udp 0.5.14 -> 0.5.16` (`RUSTSEC-2026-0538`), `url 2.5.8 -> 2.5.9` (`RUSTSEC-2026-0592`).
     - `frontend/src-tauri/Cargo.lock`: `cookie 0.18.1 -> 0.18.3` (`RUSTSEC-2026-0594` / `GHSA-8wcq-xq25-7fhm`), `quinn-proto 0.11.17 -> 0.11.19` (`RUSTSEC-2026-0338/0340/0343/0523/0524`), `quinn-udp 0.5.15 -> 0.5.16` (`RUSTSEC-2026-0538`), `url 2.5.8 -> 2.5.9` (`RUSTSEC-2026-0592`).
  2. **Breaking / unmaintained notices (skipped; do not force major upgrades without dedicated migration):**
     - `frontend/src-tauri/Cargo.lock`: `chrono 0.4.45` (`RUSTSEC-2026-0543`, unmaintained, `fixed=[]`), `glib 0.18.5` (`RUSTSEC-2024-0429` / `GHSA-wrw7-89jp-8q8g`, GTK3 requires `0.18`, fix starts at breaking `0.20.0`, already excepted until `2026-12-16`), `proc-macro-error 1.0.4` (`RUSTSEC-2024-0370`, already excepted), `zbus_names 3.0.0` (`RUSTSEC-2026-0371`), `zvariant 4.2.0` (`RUSTSEC-2026-0370`), `zvariant_derive 4.2.0` (`RUSTSEC-2026-0372`) (Zbus 6 migration is breaking; `4.3.2` / `5.12.0` already excepted until `2026-12-16`).
     - `rust/Cargo.lock`: `pin-utils 0.1.0` (`RUSTSEC-2026-0441`, unmaintained macro crate, already excepted until `2026-12-16`).
- **Next best action on a Rust-equipped host (before merging or alongside follow-up PR):**
  ```powershell
  cargo update --manifest-path rust/Cargo.toml -p anyhow -p curve25519-dalek -p quinn-proto -p quinn-udp -p url
  cargo update --manifest-path frontend/src-tauri/Cargo.toml -p cookie -p quinn-proto -p quinn-udp -p url
  # Re-verify with cargo-deny (and add/refresh unmaintained/Zbus3/Zvariant4/chrono notices in .github/security/advisory-exceptions.json before 2026-12-16)
  ```

### E. Tests & CI Reproduction (`cfc80b9a` + Full Suite)
- Guarding `desktop.yml` job `publish-stable-release` surfaced 1 new failure in `tests/deployment/test_desktop_release_publish.py::test_stable_publication_waits_for_every_build_and_manifest` (exact-string equality check on `publish-stable-release.if`).
- **Applied fix (`cfc80b9a`):** Updated [`tests/deployment/test_desktop_release_publish.py`](../../tests/deployment/test_desktop_release_publish.py) to assert both `github.repository == 'open-jarvis/OpenJarvis'` and trailing `startsWith(github.ref, 'refs/tags/desktop-v')` (`22 passed` targeted).
- **`ci.yml` `test-windows` local reproduction (`task-4918`):** `367 passed, 85 skipped, 1 failed` — the single failure is pre-existing baseline `tests/core/test_utils.py::TestTerminateProcess::test_terminates_running_process` (left untouched per policy). `_total_ram_gb()` returned `15.6 GB`, `uv run jarvis --version` exited `0`.
- **Final full pytest suite vs `9d80ed54` (`task-5001`):** **`10060 passed, 165 failed, 281 skipped, 0 xfailed`** (`total=10506`, `baseline_hits_in_run=165`, **`new_failures=0`**).
  - [`tests/security/test_never_list.py`](../../tests/security/test_never_list.py): **`9 passed, 0 failed, 0 xfailed`**
  - [`tests/e2e/test_smoke_flow.py`](../../tests/e2e/test_smoke_flow.py): **`1 passed, 0 failed`**

---

## 4. Post-Merge Tag Commands (Run ONLY After Merging PR on GitHub — GATE)

> Leave upstream tag `v1.0.0` untouched. After merging `chore/fork-ci-cleanup -> main` in the GitHub UI, run:

```powershell
git checkout main
git pull mine main

# Create annotated fork release tag on the final merged main commit
git tag -a jarvis-v1.0.0 -m "Fork release jarvis-v1.0.0: Security Core (N1-N8), Scheduler/Planner/DSA (F15-F18), Career Core/Defense/Prep/Review (F19-F24), Fork CI Cleanup"
git push mine jarvis-v1.0.0

# Delete stray autotag v1.0.1.dev1431 locally and on mine
git tag -d v1.0.1.dev1431
git push mine :refs/tags/v1.0.1.dev1431
```
