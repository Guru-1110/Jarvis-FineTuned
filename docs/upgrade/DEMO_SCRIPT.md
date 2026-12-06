# Demo Recording Script — `Jarvis-FineTuned` (`jarvis-v1.0.0`)

Step-by-step guide to record **`docs/assets/demo.gif`** (45–60s) and the **3 screenshots** referenced in [`README.md`](../../README.md).

---

## 1. Windows Recording & GIF Conversion Tools

- **Already installed on this machine:** `ffmpeg` (`Gyan.FFmpeg` 8.1.1 on `PATH`) + built-in **Windows 11 Snipping Tool** (`Win + Shift + R` screen recorder -> saves `.mp4`).
- **Optional direct GIF recorder:** `winget install NickeManarin.ScreenToGif` (`ScreenToGif`, records desktop region directly to GIF/frames cleanly).
- **Convert `.mp4` capture (`demo.mp4`) to crisp 12fps `docs/assets/demo.gif`:**
  ```powershell
  mkdir docs\assets -Force
  ffmpeg -y -i demo.mp4 -vf "fps=12,scale=1280:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128[p];[s1][p]paletteuse=dither=bayer" docs/assets/demo.gif
  ```
- **Terminal prep (keeps demo completely isolated from `~/.openjarvis`):**
  ```powershell
  $env:OPENJARVIS_HOME = "$env:TEMP\oj_demo_capture"
  Remove-Item $env:OPENJARVIS_HOME -Recurse -Force -ErrorAction SilentlyContinue
  uv run --no-sync jarvis init --preset morning-digest-minimal --force
  ```

---

## 2. 45–60 Second Demo GIF Script (`docs/assets/demo.gif`)

Use a crisp dark PowerShell terminal (120×32, ~14pt Consolas/Cascadia Code) or split pane with browser at `http://localhost:5173/career`.

| Time | Scene & Exact Command / Action | What Screen Must Show | README Feature Proved |
|---|---|---|---|
| **0:00–0:15** | **1. Career Core + Faithful Export Prep (`F19`–`F21`, `N3`)**<br>Run:<br>`uv run jarvis career add "Acme Corp" "Backend Intern" --deadline "2026-12-20T18:00:00+00:00"`<br>`uv run jarvis career master-add project "Distributed Queue" --org "NIT Lab" --skills "Python,SQL" --variant sde_fullstack --bullet "Processed 5000 jobs/hr with SQL leases."`<br>`uv run jarvis career jd-analyze --text "Need Python, SQL, and Rust." --variant sde_fullstack`<br>`uv run jarvis career tailor <jd_id> --variant sde_fullstack --opp-id <opp_id>`<br>`uv run jarvis career export <draft_id> --out-dir .\exports --format docx --format pdf` | Opportunity starts `[Discovered]`, JD honest gap lists missing `Rust`, tailoring prints grounded diff entries, and exporter writes immutable `.docx`/`.pdf` with SHA-256 hash. | **Verified Career Core & ATS Export (`F19`–`F21`, `N3`, `N6`)** |
| **0:15–0:30** | **2. Explain-It Defense Gate (`F22`, `N8`)**<br>Run:<br>`uv run jarvis career defense-ready project <item_id>` *(shows blocked!)*<br>`uv run jarvis career defense-start project <item_id>`<br>`uv run jarvis career defense-submit <check_id> --explanation "SQLite WAL lease pool" --why "Zero external broker" --breaks "Lock contention" --scale "Shard queues"`<br>`uv run jarvis career defense-grade <check_id> --pass`<br>`uv run jarvis career defense-ready project <item_id>` | First `defense-ready` fails with `DefenseRequiredError` (`not defended yet`); only human `--pass` flips status to `defended` / `interview_ready=True`. | **Interview Defense Gate (`F22`, `N8`)** |
| **0:30–0:45** | **3. Spaced DSA & Grounded Weekly Review (`F18`, `F24`)**<br>Run:<br>`uv run jarvis dsa log "LRU Cache" --pattern sliding_window --brute "Scan list" --final "Hash map + DLL" --minutes 30 --hint`<br>`uv run jarvis dsa due`<br>`uv run jarvis career weekly-review` | Hint-failed problem schedules Day-1 review; weekly review summarizes real application count, DSA hint-free rate, defense count, and next-week adjustment. | **Spaced DSA Engine & Weekly Review (`F18`, `F24`)** |
| **0:45–0:60** | **4. Emergency Kill Switch & Security Gate (`F11`, `F12`, `N1`–`N8`)**<br>Run:<br>`uv run jarvis halt --reason "Stop automation"`<br>`uv run jarvis career add "BlockedCo" "SWE"` *(shows blocked!)*<br>`uv run jarvis killswitch release --actor user --confirm`<br>`uv run pytest tests/e2e/test_smoke_flow.py tests/security/test_never_list.py -q` | Instant kill-switch halt blocks writes, user releases switch cleanly, and final line prints green **`10 passed`**. | **Fail-Closed Security Core (`F1`–`F14`, `N1`–`N8`)** |

---

## 3. Three Standalone Screenshots (`docs/assets/`)

Capture with `Win + Shift + S` (Snipping Tool -> save PNG directly into `docs/assets/`):

| Screenshot File | Exact Setup / Command or UI Action | What Must Appear in Frame | README Feature Proved |
|---|---|---|---|
| `docs/assets/career-dashboard.png` | Start `uv run jarvis serve --host 127.0.0.1 --port 8000` + `cd frontend; npm run dev`, open **`http://localhost:5173/career`** after running Scenes 1–3 above. | **Career Tracker, Resume Tailoring & Interview Defense** page showing `Acme Corp`, honest match/gap scores, **Explain-It Defense Status**, prep kit card, and weekly review summary. | **Full-Stack Career UI & Grounded Weekly Review (`F19`–`F24`)** |
| `docs/assets/defense-gate.png` | In PowerShell, run Scene 2 (`defense-ready` blocked -> `defense-submit` -> `defense-grade --pass` -> `defense-ready` unlocked). | Clear red/blocked `N8` rejection message followed directly by the passing human-graded verdict and unlocked `defended` state. | **Explain-It Interview Defense Gate (`F22`, `N8`)** |
| `docs/assets/kill-switch-audit.png` | Run:<br>`uv run pytest tests/e2e/test_smoke_flow.py tests/security/test_never_list.py -v` | All 9 `test_N1`..`test_N8` + `test_meta_every_prd_never_list_item_has_test` lines `PASSED` plus `test_full_product_smoke_flow_offline PASSED` (`10 passed`). | **Automated Never-List (`N1`–`N8`) & Offline E2E Verification** |
