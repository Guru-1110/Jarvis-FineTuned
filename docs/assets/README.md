# Demo Assets (`docs/assets/`)

Automated, reproducible captures generated from real running `jarvis` CLI commands, the `tests/e2e/test_smoke_flow.py` + `tests/security/test_never_list.py` security suite, and the live FastAPI + React `/career` web UI.

## Included Files

| File | Specs | Description (from [`DEMO_SCRIPT.md`](../upgrade/DEMO_SCRIPT.md)) |
|---|---|---|
| [`demo.gif`](demo.gif) | `960x540`, `55.4s`, `363.5 KB` (`< 10 MB`) | End-to-end 4-scene CLI walkthrough + live `/career` UI finale: Career Core + ATS `.docx`/`.pdf` export (`F19`–`F21`, `N3`), Explain-It Defense gate (`F22`, `N8`), spaced DSA & weekly review (`F18`, `F24`), and Kill Switch + Never-list gate (`F11`–`F12`, `N1`–`N8`). |
| [`screenshot-1.png`](screenshot-1.png) | `1280x720` PNG | **Career Tracker, Resume Tailoring & Interview Defense (`/career` UI):** live browser session showing honest JD match/gap scores, immutable `.docx`/`.pdf` SHA-256 export versions, `Distributed Queue` `defended (ready)` badge, `Acme Corp` prep kit, active program tracker, and grounded weekly review (`F19`–`F24`). |
| [`screenshot-2.png`](screenshot-2.png) | `1280x720` PNG | **Explain-It Interview Defense Gate (`F22`, `N8`):** real CLI session showing `jarvis career defense-ready` blocked with `N8 blocked` until `defense-start`, `defense-submit`, and user-graded `defense-grade --pass` unlock `interview_ready: true`. |
| [`screenshot-3.png`](screenshot-3.png) | `1280x720` PNG | **Fail-Closed Kill Switch & Never-List Gate (`F11`–`F12`, `N1`–`N8`):** real `jarvis halt` blocking `jarvis career add`, explicit `jarvis killswitch release --confirm`, and `pytest` passing `10/10` offline E2E + PRD Never-list checks. |

## Reproducing These Captures

Scripts live in [`scripts/demo/`](../../scripts/demo/):

- [`scripts/demo/record_demo.py`](../../scripts/demo/record_demo.py) — cross-platform generator script.
- [`scripts/demo/record_demo.ps1`](../../scripts/demo/record_demo.ps1) — PowerShell convenience wrapper.

Prerequisites:

1. Project dev + server dependencies synced (`uv sync --extra dev --extra server`) and `frontend/node_modules` installed (`cd frontend && npm install`).
2. `pillow` and `playwright` installed in the active environment (with headless Chromium, Chrome, or Edge available) and `ffmpeg` on `PATH`:
   ```powershell
   uv pip install --python .venv\Scripts\python.exe pillow playwright
   ```
3. Regenerate all 4 assets cleanly into `docs/assets/`:
   ```powershell
   .\scripts\demo\record_demo.ps1
   # or directly:
   uv run --no-sync python scripts/demo/record_demo.py
   ```

## Offline & Sanitization Notes

- **Isolated state & zero secrets/personal paths:** Every run executes inside a fresh temporary `OPENJARVIS_HOME` directory with `--actor demo-operator`, masks host temp/repo directory prefixes (`$OPENJARVIS_HOME`, `~/Jarvis-FineTuned`), and injects only an ephemeral per-run localhost bearer token in browser `localStorage` (never written to git).
- **Offline inference engine mode:** When no local Ollama or cloud model is running, `scripts/demo/record_demo.py` uses an explicit offline `InferenceEngine` stub (`_OfflineDemoEngine`) to boot the FastAPI server for the `/career` UI screenshot. All Career, Master Resume, JD Gap, Faithfulness (`N3`), Defense (`N8`), DSA, Audit, and Kill-Switch API routes and SQLite databases still run 100% live against real application code.
