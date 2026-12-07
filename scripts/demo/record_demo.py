"""Reproducible demo generator for ``docs/assets/``.

Executes real ``openjarvis`` CLI commands, real ``pytest`` security/E2E gates,
and the live FastAPI + React ``/career`` web UI against an isolated temporary
``OPENJARVIS_HOME`` directory, then produces:

- ``docs/assets/demo.gif`` (45-60s, <= 960px wide, < 10 MB via FFmpeg palettegen)
- ``docs/assets/screenshot-1.png`` (1280x720 live ``/career`` UI capture)
- ``docs/assets/screenshot-2.png`` (1280x720 N8 Explain-It Defense gate capture)
- ``docs/assets/screenshot-3.png`` (1280x720 Kill Switch + Never-list N1-N8 capture)

If no local Ollama/cloud inference engine is running, the backend web server
uses an explicit offline ``InferenceEngine`` stub while all Career, DSA,
Defense, Approval, Audit, and Kill-Switch API/SQLite logic runs live.
"""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from PIL import Image
from playwright.sync_api import Browser, BrowserContext, Playwright, sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_DIR = REPO_ROOT / "docs" / "assets"
FRONTEND_DIR = REPO_ROOT / "frontend"

MAX_GIF_BYTES = 10 * 1024 * 1024
GIF_WIDTH = 960
GIF_HEIGHT = 540
SHOT_WIDTH = 1280
SHOT_HEIGHT = 720


@dataclass
class CommandCapture:
    """Captured real CLI or pytest invocation."""

    display_cmd: str
    stdout: str
    stderr: str
    returncode: int


class _OfflineDemoEngine:
    """Minimal offline InferenceEngine stub when no local Ollama model runs."""

    engine_id = "offline-demo"

    def health(self) -> bool:
        return True

    def list_models(self) -> List[str]:
        return ["offline-demo-model"]

    def generate(self, messages: Any, **kwargs: Any) -> Dict[str, Any]:
        return {
            "content": "Offline demo server active (Career/DSA/Security routes live).",
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "model": "offline-demo-model",
            "finish_reason": "stop",
        }


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _launch_chromium(pw: Playwright) -> Browser:
    """Launch headless Chromium using Playwright cache or system Chrome/Edge."""
    launch_args = ["--no-proxy-server"]
    try:
        return pw.chromium.launch(headless=True, args=launch_args)
    except Exception:
        pass

    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        cache_root = Path(local_app) / "ms-playwright"
        for pattern in (
            "chromium_headless_shell-*/chrome-headless-shell-win64/chrome-headless-shell.exe",
            "chromium-*/chrome-win64/chrome.exe",
        ):
            matches = sorted(cache_root.glob(pattern), reverse=True)
            if matches:
                return pw.chromium.launch(
                    headless=True,
                    executable_path=str(matches[0]),
                    args=launch_args,
                )

    for channel in ("chrome", "msedge"):
        try:
            return pw.chromium.launch(headless=True, channel=channel, args=launch_args)
        except Exception:
            continue

    raise RuntimeError("Unable to launch headless Chromium/Chrome/Edge via Playwright.")


def _sanitize_text(text: str, replacements: Sequence[Tuple[str, str]]) -> str:
    """Mask host-specific temp paths and usernames so no local paths leak."""
    out = text
    for raw, alias in replacements:
        if raw:
            out = out.replace(raw, alias)
            out = out.replace(raw.replace("\\", "\\\\"), alias)
            out = out.replace(raw.replace("\\", "/"), alias)
    return out


def _assert_no_local_leaks(text: str) -> None:
    """Fail fast if personal home paths or secret prefixes appear in text."""
    patterns = (
        r"[A-Za-z]:\\Users\\",
        r"/home/[A-Za-z0-9._-]+/",
        r"/Users/[A-Za-z0-9._-]+/",
        r"sk-(?:proj|live|ant)-[A-Za-z0-9]{10,}",
        r"ghp_[A-Za-z0-9]{20,}",
    )
    for pat in patterns:
        match = re.search(pat, text)
        if match:
            raise AssertionError(
                f"Sanitization check caught sensitive/local text: {match.group(0)!r}"
            )


def _run_cli(
    args: Sequence[str],
    display_cmd: str,
    *,
    cwd: Path,
    env: Dict[str, str],
    replacements: Sequence[Tuple[str, str]],
    expect_ok: bool = True,
) -> CommandCapture:
    """Execute ``python -m openjarvis.cli ...`` and return sanitized capture."""
    proc = subprocess.run(
        [sys.executable, "-m", "openjarvis.cli", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {display_cmd}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    stdout = _sanitize_text(proc.stdout.rstrip(), replacements)
    stderr = _sanitize_text(proc.stderr.rstrip(), replacements)
    _assert_no_local_leaks(f"{display_cmd}\n{stdout}\n{stderr}")
    return CommandCapture(
        display_cmd=display_cmd,
        stdout=stdout,
        stderr=stderr,
        returncode=proc.returncode,
    )


def _run_pytest_gate(
    *,
    cwd: Path,
    env: Dict[str, str],
    replacements: Sequence[Tuple[str, str]],
) -> CommandCapture:
    """Execute the real offline E2E + Never-list N1-N8 pytest suite."""
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/e2e/test_smoke_flow.py",
        "tests/security/test_never_list.py",
        "-v",
        "--no-header",
        "--disable-warnings",
    ]
    display_cmd = (
        "uv run pytest tests/e2e/test_smoke_flow.py "
        "tests/security/test_never_list.py -v"
    )
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Pytest gate failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    stdout = _sanitize_text(proc.stdout.rstrip(), replacements)
    stderr = _sanitize_text(proc.stderr.rstrip(), replacements)
    _assert_no_local_leaks(f"{display_cmd}\n{stdout}\n{stderr}")
    return CommandCapture(
        display_cmd=display_cmd,
        stdout=stdout,
        stderr=stderr,
        returncode=proc.returncode,
    )


def _summarize_json_lines(raw: str, keys: Sequence[str]) -> List[str]:
    """Extract real key-value lines from JSON CLI output for compact display."""
    parsed = json.loads(raw)
    subset = {k: parsed[k] for k in keys if k in parsed}
    return json.dumps(subset, indent=2).splitlines()


def _render_terminal_html(
    *,
    title: str,
    badge: str,
    lines: Sequence[Tuple[str, str]],
    width: int,
    height: int,
    progress_pct: Optional[float] = None,
    font_size: int = 14,
) -> str:
    """Build a crisp dark terminal HTML document for Playwright rendering."""
    body_rows: List[str] = []
    for kind, text in lines:
        escaped = html.escape(text) if text else "&nbsp;"
        body_rows.append(f'<div class="line {kind}">{escaped}</div>')

    progress_bar = ""
    if progress_pct is not None:
        pct = max(0.0, min(100.0, progress_pct))
        progress_bar = (
            '<div class="progress-track">'
            f'<div class="progress-fill" style="width: {pct:.1f}%"></div>'
            "</div>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: {width}px;
    height: {height}px;
    overflow: hidden;
    background: #0b0f17;
    color: #e6edf3;
    font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono", monospace;
  }}
  .shell {{
    width: 100%;
    height: 100%;
    padding: 16px;
    background: radial-gradient(circle at top right, #162033 0%, #0b0f17 65%);
    display: flex;
    flex-direction: column;
  }}
  .window {{
    flex: 1;
    border-radius: 12px;
    border: 1px solid #2b3547;
    background: #0d1117;
    box-shadow: 0 18px 48px rgba(0, 0, 0, 0.55);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }}
  .titlebar {{
    height: 40px;
    padding: 0 14px;
    background: #161b22;
    border-bottom: 1px solid #2b3547;
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 13px;
  }}
  .dots {{ display: flex; gap: 8px; align-items: center; }}
  .dot {{ width: 11px; height: 11px; border-radius: 50%; }}
  .dot.r {{ background: #ff5f56; }}
  .dot.y {{ background: #ffbd2e; }}
  .dot.g {{ background: #27c93f; }}
  .title-text {{ color: #c9d1d9; font-weight: 600; margin-left: 10px; }}
  .badge {{
    font-size: 12px;
    padding: 3px 10px;
    border-radius: 999px;
    background: rgba(56, 139, 253, 0.16);
    border: 1px solid rgba(56, 139, 253, 0.45);
    color: #79c0ff;
    font-weight: 600;
  }}
  .content {{
    flex: 1;
    padding: 12px 18px;
    font-size: {font_size}px;
    line-height: 1.32;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    justify-content: flex-start;
  }}
  .line {{
    white-space: pre-wrap;
    word-break: break-word;
  }}
  .cmd {{ color: #79c0ff; font-weight: 700; margin-top: 4px; }}
  .ok {{ color: #56d364; font-weight: 600; }}
  .err {{ color: #ff7b72; font-weight: 600; }}
  .warn {{ color: #e3b341; }}
  .dim {{ color: #8b949e; }}
  .head {{ color: #d2a8ff; font-weight: 700; margin-bottom: 4px; }}
  .out {{ color: #d0d7de; }}
  .progress-track {{
    height: 4px;
    width: 100%;
    background: #1f2633;
  }}
  .progress-fill {{
    height: 100%;
    background: linear-gradient(90deg, #2f81f7, #56d364);
  }}
</style>
</head>
<body>
  <div class="shell">
    <div class="window">
      <div class="titlebar">
        <div class="dots">
          <span class="dot r"></span>
          <span class="dot y"></span>
          <span class="dot g"></span>
          <span class="title-text">{html.escape(title)}</span>
        </div>
        <span class="badge">{html.escape(badge)}</span>
      </div>
      <div class="content">
        {"".join(body_rows)}
      </div>
      {progress_bar}
    </div>
  </div>
</body>
</html>
"""


def _classify_line(line: str) -> str:
    """Assign semantic CSS styling class based on real output line content."""
    lower = line.lower()
    if line.startswith("$ "):
        return "cmd"
    if (
        "passed" in lower
        or "added opp_" in lower
        or "logged dsa_" in lower
        or "added round" in lower
        or "kill switch released" in lower
        or '"interview_ready": true' in lower
        or '"defense_flag": "defended"' in lower
        or '"faithfulness_passed": true' in lower
        or "faithfulness gate passed" in lower
    ):
        return "ok"
    if (
        "error:" in lower
        or "n8 blocked" in lower
        or "blocked" in lower
        or "kill switch active" in lower
    ):
        return "err"
    if "missing" in lower or "warning" in lower or '"status": "pending"' in lower:
        return "warn"
    return "out"


def _render_html_to_png(
    context: BrowserContext,
    html_doc: str,
    dest: Path,
    *,
    width: int,
    height: int,
) -> None:
    page = context.new_page()
    try:
        page.set_viewport_size({"width": width, "height": height})
        page.set_content(html_doc, wait_until="load")
        page.screenshot(path=str(dest))
    finally:
        page.close()


def _wait_http_ok(url: str, timeout_s: float = 30.0) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    last_err: Optional[BaseException] = None
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=2.0) as resp:
                if 200 <= resp.status < 500:
                    return
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                return
            last_err = exc
        except BaseException as exc:
            last_err = exc
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


def _start_demo_api_server(
    oj_home: Path,
    api_port: int,
    demo_api_key: str,
) -> Tuple[Any, threading.Thread, Any]:
    """Start real FastAPI app via uvicorn against the demo OPENJARVIS_HOME."""
    import uvicorn

    from openjarvis.core.config import JarvisConfig
    from openjarvis.core.events import EventBus
    from openjarvis.security.audit import AuditLogger
    from openjarvis.security.kill_switch import KillSwitch
    from openjarvis.server.app import create_app

    cfg = JarvisConfig()
    cfg.server.host = "127.0.0.1"
    cfg.server.port = api_port
    cfg.traces.enabled = False
    cfg.analytics.enabled = False
    cfg.agent_manager.enabled = False

    engine: Any = _OfflineDemoEngine()
    engine_name = "offline-demo"
    model_name = "offline-demo-model"
    try:
        from openjarvis.engine import get_engine

        resolved = get_engine(cfg, None, model=None)
        if resolved is not None:
            engine_name, engine = resolved
            models = engine.list_models()
            if models:
                model_name = models[0]
    except Exception:
        pass

    bus = EventBus(record_history=False)
    audit = AuditLogger(db_path=oj_home / "audit.db")
    ks = KillSwitch(state_path=oj_home / "kill_switch.json", audit_logger=audit)

    app = create_app(
        engine,
        model_name,
        bus=bus,
        engine_name=engine_name,
        config=cfg,
        audit_logger=audit,
        kill_switch=ks,
        api_key=demo_api_key,
        bind_host="127.0.0.1",
    )
    app.state.career_db_path = str(oj_home / "career.db")
    app.state.dsa_db_path = str(oj_home / "dsa.db")
    app.state.scheduler_db_path = str(oj_home / "scheduler.db")

    uvi_cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=api_port,
        log_level="warning",
    )
    server = uvicorn.Server(uvi_cfg)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_http_ok(f"http://127.0.0.1:{api_port}/health", timeout_s=20.0)
    return server, thread, audit


def _start_vite_frontend(
    api_port: int,
    vite_port: int,
) -> subprocess.Popen[bytes]:
    """Start the React Vite dev server proxying /v1/* to the local API server."""
    npm_exe = shutil.which("npm.cmd") or shutil.which("npm")
    if not npm_exe:
        raise RuntimeError("npm executable not found on PATH.")
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    }
    env.update(
        {
            "OPENJARVIS_VITE_PROXY_TARGET": f"http://127.0.0.1:{api_port}",
            "NO_PROXY": "127.0.0.1,localhost",
            "BROWSER": "none",
        }
    )
    kwargs: Dict[str, Any] = {
        "cwd": str(FRONTEND_DIR),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen(
        [
            npm_exe,
            "run",
            "dev",
            "--",
            "--host",
            "127.0.0.1",
            "--port",
            str(vite_port),
            "--strictPort",
        ],
        **kwargs,
    )
    _wait_http_ok(f"http://127.0.0.1:{vite_port}/career", timeout_s=45.0)
    return proc


def _capture_ui_screenshots(
    browser: Browser,
    *,
    vite_url: str,
    demo_api_key: str,
    shot1_path: Path,
    gif_ui_top_path: Path,
    gif_ui_bottom_path: Path,
) -> None:
    """Capture live /career UI screenshots at 1280x720 and 960x540."""
    context = browser.new_context(viewport={"width": SHOT_WIDTH, "height": SHOT_HEIGHT})
    try:
        settings_json = json.dumps({"theme": "dark", "apiKey": demo_api_key})
        context.add_init_script(
            f"""
            localStorage.setItem('openjarvis-settings', {settings_json!r});
            localStorage.setItem('openjarvis-optin-seen', 'true');
            localStorage.setItem('openjarvis-analytics-choice-seen', 'true');
            """
        )
        page = context.new_page()
        page.goto(vite_url, wait_until="networkidle", timeout=30_000)
        page.get_by_text("Acme Corp").first.wait_for(timeout=15_000)
        page.get_by_text("Distributed Queue").first.wait_for(timeout=15_000)

        # Exercise the real browser JD Analyze & ATS Export action cleanly.
        jd_box = page.get_by_placeholder("Paste untrusted JD text...")
        jd_box.fill("Need Python, SQL, and Rust.")
        page.get_by_role(
            "button",
            name="Analyze JD, Verify N3 & Export 1-Page ATS DOCX/PDF",
        ).click()
        page.get_by_text("Faithfulness check passed").wait_for(timeout=15_000)
        page.get_by_text("Honest Match:").wait_for(timeout=15_000)
        # Scroll the CareerPage container so Honest Match, Immutable Versions,
        # Explain-It Defense (N8), Prep Kits (Acme Corp), and Weekly Review fit cleanly.
        career_scroll = page.get_by_text("Honest Match:").locator(
            "xpath=ancestor::div[contains(@class, 'overflow-y-auto')][1]"
        )
        career_scroll.evaluate("el => { el.scrollTop = 490; }")
        page.wait_for_timeout(400)
        page.screenshot(path=str(shot1_path))

        # Capture 960x540 frames for the GIF finale.
        page.set_viewport_size({"width": GIF_WIDTH, "height": GIF_HEIGHT})
        career_scroll.evaluate("el => { el.scrollTop = 0; }")
        page.wait_for_timeout(300)
        page.screenshot(path=str(gif_ui_top_path))

        career_scroll.evaluate("el => { el.scrollTop = el.scrollHeight; }")
        page.wait_for_timeout(300)
        page.screenshot(path=str(gif_ui_bottom_path))
    finally:
        context.close()


def _build_gif_frames(
    context: BrowserContext,
    frames_dir: Path,
    scenes: Sequence[Tuple[str, str, Sequence[Tuple[str, str]], float]],
    ui_frames: Sequence[Tuple[Path, float]],
) -> List[Tuple[Path, float]]:
    """Render terminal scene slides + real UI frames totaling ~50s."""
    timeline: List[Tuple[Path, float]] = []
    idx = 0
    total_steps = len(scenes) + len(ui_frames)

    for step_idx, (title, badge, lines, hold_sec) in enumerate(scenes):
        lines_list = list(lines)
        cmd_indices = [i for i, (kind, _) in enumerate(lines_list) if kind == "cmd"]
        # Reveal commands sequentially to look like a real live terminal session.
        if not cmd_indices:
            cmd_indices = [0]
        chunks: List[Tuple[List[Tuple[str, str]], float]] = []
        for pos, cmd_i in enumerate(cmd_indices):
            next_cmd = (
                cmd_indices[pos + 1] if pos + 1 < len(cmd_indices) else len(lines_list)
            )
            cmd_text = lines_list[cmd_i][1]
            # Typing frame (command prompt typed before output prints).
            typed_lines = [*lines_list[:cmd_i], ("cmd", cmd_text)]
            chunks.append((typed_lines, 0.55))
            # Output frame after command returns.
            out_lines = lines_list[:next_cmd]
            is_last = pos == len(cmd_indices) - 1
            dur = hold_sec if is_last else 1.35
            chunks.append((out_lines, dur))

        for chunk_lines, dur in chunks:
            visible = chunk_lines[-23:]
            pct = ((step_idx + 0.5) / total_steps) * 100.0
            doc = _render_terminal_html(
                title=title,
                badge=badge,
                lines=visible,
                width=GIF_WIDTH,
                height=GIF_HEIGHT,
                progress_pct=pct,
                font_size=13,
            )
            frame_path = frames_dir / f"frame_{idx:03d}.png"
            _render_html_to_png(
                context, doc, frame_path, width=GIF_WIDTH, height=GIF_HEIGHT
            )
            timeline.append((frame_path, dur))
            idx += 1

    for ui_path, dur in ui_frames:
        timeline.append((ui_path, dur))

    return timeline


def _encode_gif_ffmpeg(
    timeline: Sequence[Tuple[Path, float]],
    frames_dir: Path,
    output_gif: Path,
) -> None:
    """Assemble variable-duration PNG frames into a compact GIF via FFmpeg."""
    ffmpeg_exe = shutil.which("ffmpeg.exe") or shutil.which("ffmpeg")
    if not ffmpeg_exe:
        raise RuntimeError("ffmpeg executable not found on PATH.")

    concat_file = frames_dir / "frames.txt"
    lines: List[str] = []
    for path, dur in timeline:
        posix_path = path.resolve().as_posix().replace("'", "'\\''")
        lines.append(f"file '{posix_path}'")
        lines.append(f"duration {dur:.3f}")
    # FFmpeg concat demuxer requires the last file repeated without duration.
    last_posix = timeline[-1][0].resolve().as_posix().replace("'", "'\\''")
    lines.append(f"file '{last_posix}'")
    concat_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    vf = (
        f"fps=10,scale={GIF_WIDTH}:-1:flags=lanczos,"
        "split[s0][s1];"
        "[s0]palettegen=max_colors=128:stats_mode=diff[p];"
        "[s1][p]paletteuse=dither=bayer:bayer_scale=3"
    )
    proc = subprocess.run(
        [
            ffmpeg_exe,
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_file),
            "-vf",
            vf,
            str(output_gif),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"FFmpeg GIF encoding failed:\n{proc.stderr}")


def _verify_assets(
    gif_path: Path,
    shot_paths: Sequence[Path],
    expected_duration_range: Tuple[float, float] = (45.0, 60.0),
) -> None:
    """Validate dimensions, GIF duration, and size constraints."""
    for path in shot_paths:
        if not path.exists():
            raise AssertionError(f"Missing screenshot: {path}")
        with Image.open(path) as img:
            if img.size != (SHOT_WIDTH, SHOT_HEIGHT):
                raise AssertionError(
                    f"{path.name} size {img.size} != ({SHOT_WIDTH}, {SHOT_HEIGHT})"
                )

    if not gif_path.exists():
        raise AssertionError(f"Missing GIF: {gif_path}")
    size_bytes = gif_path.stat().st_size
    if size_bytes >= MAX_GIF_BYTES:
        raise AssertionError(f"{gif_path.name} exceeds 10 MB ({size_bytes} bytes)")

    with Image.open(gif_path) as gif:
        w, h = gif.size
        if w > GIF_WIDTH:
            raise AssertionError(f"{gif_path.name} width {w} > {GIF_WIDTH}")
        total_ms = 0
        for idx in range(getattr(gif, "n_frames", 1)):
            gif.seek(idx)
            total_ms += int(gif.info.get("duration", 100))
        duration_s = total_ms / 1000.0
        lo, hi = expected_duration_range
        if not (lo <= duration_s <= hi):
            raise AssertionError(
                f"{gif_path.name} duration {duration_s:.2f}s not in [{lo}, {hi}]s"
            )
    print(
        f"Verified {gif_path.name}: {w}x{h}, {duration_s:.1f}s, "
        f"{size_bytes / 1024:.1f} KB"
    )


def main() -> int:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    demo_gif = ASSETS_DIR / "demo.gif"
    shot_1 = ASSETS_DIR / "screenshot-1.png"
    shot_2 = ASSETS_DIR / "screenshot-2.png"
    shot_3 = ASSETS_DIR / "screenshot-3.png"

    with tempfile.TemporaryDirectory(
        prefix="oj_demo_", ignore_cleanup_errors=True
    ) as td:
        tmp_root = Path(td)
        oj_home = tmp_root / "oj_home"
        exports_dir = tmp_root / "exports"
        frames_dir = tmp_root / "frames"
        oj_home.mkdir()
        exports_dir.mkdir()
        frames_dir.mkdir()

        replacements = [
            (str(oj_home), "$OPENJARVIS_HOME"),
            (str(tmp_root), "$DEMO_TMP"),
            (str(REPO_ROOT), "~/Jarvis-FineTuned"),
        ]
        env = {
            **os.environ,
            "OPENJARVIS_HOME": str(oj_home),
            "OPENJARVIS_KILL_SWITCH_PATH": str(oj_home / "kill_switch.json"),
            "COLUMNS": "104",
            "PYTHONIOENCODING": "utf-8",
        }

        # ------------------------------------------------------------------
        # Scene 1: Career Core, Master Resume, JD Gap, Tailor & ATS Export
        # ------------------------------------------------------------------
        c_init = _run_cli(
            ["init", "--preset", "morning-digest-minimal", "--force"],
            "jarvis init --preset morning-digest-minimal --force",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_add = _run_cli(
            [
                "career",
                "add",
                "Acme Corp",
                "Backend Intern",
                "--deadline",
                "2026-12-20T18:00:00+00:00",
            ],
            'jarvis career add "Acme Corp" "Backend Intern" --deadline 2026-12-20',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        opp_match = re.search(r"(opp_[a-f0-9]+)", c_add.stdout)
        if not opp_match:
            raise RuntimeError(f"Could not parse opp_id from: {c_add.stdout}")
        opp_id = opp_match.group(1)

        c_madd = _run_cli(
            [
                "career",
                "master-add",
                "project",
                "Distributed Queue",
                "--org",
                "NIT Lab",
                "--skills",
                "Python,SQL",
                "--variant",
                "sde_fullstack",
                "--bullet",
                "Processed 5000 jobs/hr with SQL leases.",
            ],
            (
                'jarvis career master-add project "Distributed Queue" '
                '--skills "Python,SQL" --variant sde_fullstack'
            ),
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        item_id = json.loads(c_madd.stdout)["id"]

        c_jd = _run_cli(
            [
                "career",
                "jd-analyze",
                "--text",
                "Need Python, SQL, and Rust.",
                "--variant",
                "sde_fullstack",
            ],
            (
                'jarvis career jd-analyze --text "Need Python, SQL, and Rust." '
                "--variant sde_fullstack"
            ),
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        jd_payload = json.loads(c_jd.stdout)
        jd_id = jd_payload["jd"]["id"]

        c_tailor = _run_cli(
            [
                "career",
                "tailor",
                jd_id,
                "--variant",
                "sde_fullstack",
                "--opp-id",
                opp_id,
            ],
            f"jarvis career tailor {jd_id} --variant sde_fullstack --opp-id {opp_id}",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        draft_id = json.loads(c_tailor.stdout)["id"]

        c_export = _run_cli(
            [
                "career",
                "export",
                draft_id,
                "--out-dir",
                "./exports",
                "--opp-id",
                opp_id,
                "--format",
                "docx",
                "--format",
                "pdf",
            ],
            (
                f"jarvis career export {draft_id} --out-dir ./exports "
                "--format docx --format pdf"
            ),
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        export_payload = json.loads(c_export.stdout)

        # ------------------------------------------------------------------
        # Scene 2: Explain-It Defense Gate (F22, N8)
        # ------------------------------------------------------------------
        c_def_blocked = _run_cli(
            ["career", "defense-ready", "project", item_id],
            f"jarvis career defense-ready project {item_id}",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
            expect_ok=False,
        )
        c_def_start = _run_cli(
            ["career", "defense-start", "project", item_id],
            f"jarvis career defense-start project {item_id}",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        chk_id = json.loads(c_def_start.stdout)["id"]
        c_def_sub = _run_cli(
            [
                "career",
                "defense-submit",
                chk_id,
                "--explanation",
                "SQLite WAL lease pool",
                "--why",
                "Zero external broker",
                "--breaks",
                "Lock contention",
                "--scale",
                "Shard queues",
            ],
            (
                f"jarvis career defense-submit {chk_id} --explanation "
                '"SQLite WAL lease pool" --why "Zero external broker"'
            ),
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_def_grade = _run_cli(
            ["career", "defense-grade", chk_id, "--pass"],
            f"jarvis career defense-grade {chk_id} --pass",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_def_ready = _run_cli(
            ["career", "defense-ready", "project", item_id],
            f"jarvis career defense-ready project {item_id}",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )

        # ------------------------------------------------------------------
        # Scene 3: Spaced DSA, Assessment Prep Kit & Weekly Review (F18, F24)
        # ------------------------------------------------------------------
        now_utc = datetime.now(timezone.utc)
        yesterday_iso = (now_utc - timedelta(days=1)).date().isoformat()
        round_iso = (now_utc + timedelta(days=3)).replace(microsecond=0).isoformat()

        c_dsa_log = _run_cli(
            [
                "dsa",
                "log",
                "LRU Cache",
                "--pattern",
                "sliding_window",
                "--brute",
                "Scan list",
                "--final",
                "Hash map + DLL",
                "--minutes",
                "30",
                "--hint",
                "--date",
                yesterday_iso,
            ],
            ('jarvis dsa log "LRU Cache" --pattern sliding_window --minutes 30 --hint'),
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_dsa_due = _run_cli(
            ["dsa", "due"],
            "jarvis dsa due",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_round = _run_cli(
            [
                "career",
                "add-round",
                opp_id,
                "Online Assessment",
                "--at",
                round_iso,
                "--section",
                "DSA",
            ],
            f'jarvis career add-round {opp_id} "Online Assessment" --section DSA',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_kit = _run_cli(
            ["career", "prep-kit", "Acme Corp", "--opp-id", opp_id],
            f'jarvis career prep-kit "Acme Corp" --opp-id {opp_id}',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        # Add one Applied opportunity and active program so Weekly Review & UI shine.
        _run_cli(
            [
                "career",
                "add",
                "Nimbus Systems",
                "SWE Intern",
                "--status",
                "Applied",
                "--confirm-applied",
            ],
            'jarvis career add "Nimbus Systems" "SWE Intern" --status Applied',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        _run_cli(
            [
                "career",
                "program-add",
                "Amazon ML Summer School",
                "--provider",
                "Amazon",
                "--next-step",
                "Complete OA prep",
            ],
            'jarvis career program-add "Amazon ML Summer School"',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_review = _run_cli(
            ["career", "weekly-review"],
            "jarvis career weekly-review",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )

        # ------------------------------------------------------------------
        # Scene 4: Emergency Kill Switch & Never-List Security Gate (N1-N8)
        # ------------------------------------------------------------------
        c_halt = _run_cli(
            ["halt", "--actor", "demo-operator", "--reason", "Stop automation"],
            'jarvis halt --actor demo-operator --reason "Stop automation"',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_ks_block = _run_cli(
            ["career", "add", "BlockedCo", "SWE"],
            'jarvis career add "BlockedCo" "SWE"',
            cwd=tmp_root,
            env=env,
            replacements=replacements,
            expect_ok=False,
        )
        c_release = _run_cli(
            ["killswitch", "release", "--actor", "demo-operator", "--confirm"],
            "jarvis killswitch release --actor demo-operator --confirm",
            cwd=tmp_root,
            env=env,
            replacements=replacements,
        )
        c_pytest = _run_pytest_gate(
            cwd=REPO_ROOT,
            env=env,
            replacements=replacements,
        )

        # ------------------------------------------------------------------
        # Start live FastAPI + React UI and capture Playwright screenshots
        # ------------------------------------------------------------------
        api_port = _find_free_port()
        vite_port = _find_free_port()
        demo_api_key = f"oj_demo_{secrets.token_hex(12)}"

        os.environ["OPENJARVIS_HOME"] = str(oj_home)
        os.environ["OPENJARVIS_KILL_SWITCH_PATH"] = str(oj_home / "kill_switch.json")

        server, srv_thread, audit_logger = _start_demo_api_server(
            oj_home, api_port, demo_api_key
        )
        vite_proc = _start_vite_frontend(api_port, vite_port)

        gif_ui_top = frames_dir / "ui_top.png"
        gif_ui_bottom = frames_dir / "ui_bottom.png"

        try:
            with sync_playwright() as pw:
                browser = _launch_chromium(pw)
                try:
                    _capture_ui_screenshots(
                        browser,
                        vite_url=f"http://127.0.0.1:{vite_port}/career",
                        demo_api_key=demo_api_key,
                        shot1_path=shot_1,
                        gif_ui_top_path=gif_ui_top,
                        gif_ui_bottom_path=gif_ui_bottom,
                    )

                    render_ctx = browser.new_context(
                        viewport={"width": SHOT_WIDTH, "height": SHOT_HEIGHT}
                    )
                    try:
                        # Screenshot 2: N8 Explain-It Defense Gate (1280x720)
                        s2_lines: List[Tuple[str, str]] = [
                            (
                                "head",
                                "Explain-It Interview Defense Gate (F22, N8)",
                            ),
                            ("cmd", f"$ {c_def_blocked.display_cmd}"),
                            ("err", c_def_blocked.stderr),
                            ("cmd", f"$ {c_def_start.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_start.stdout,
                                    (
                                        "id",
                                        "subject_label",
                                        "status",
                                        "interview_ready",
                                        "defense_flag",
                                    ),
                                )
                            ],
                            ("cmd", f"$ {c_def_sub.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_sub.stdout,
                                    ("id", "explanation", "follow_up_answers"),
                                )
                            ],
                            ("cmd", f"$ {c_def_grade.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_grade.stdout,
                                    ("id", "status", "defense_flag", "graded_by"),
                                )
                            ],
                            ("cmd", f"$ {c_def_ready.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_ready.stdout,
                                    (
                                        "id",
                                        "subject_label",
                                        "status",
                                        "interview_ready",
                                        "defense_flag",
                                    ),
                                )
                            ],
                        ]
                        _render_html_to_png(
                            render_ctx,
                            _render_terminal_html(
                                title="jarvis career defense-* — Explain-It Gate (N8)",
                                badge="F22 / N8 Verified",
                                lines=s2_lines,
                                width=SHOT_WIDTH,
                                height=SHOT_HEIGHT,
                                font_size=12,
                            ),
                            shot_2,
                            width=SHOT_WIDTH,
                            height=SHOT_HEIGHT,
                        )

                        # Screenshot 3: Kill Switch + Never-List Security Gate
                        s3_lines: List[Tuple[str, str]] = [
                            (
                                "head",
                                "Fail-Closed Kill Switch & PRD Never-List Gate (N1-N8)",
                            ),
                            ("cmd", f"$ {c_halt.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_halt.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_ks_block.display_cmd}"),
                            ("err", c_ks_block.stderr),
                            ("cmd", f"$ {c_release.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_release.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_pytest.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_pytest.stdout.splitlines()
                                if ln.strip()
                            ],
                        ]
                        _render_html_to_png(
                            render_ctx,
                            _render_terminal_html(
                                title="jarvis killswitch + pytest — Never-List Gate",
                                badge="10 Passed / 0 Failed",
                                lines=s3_lines,
                                width=SHOT_WIDTH,
                                height=SHOT_HEIGHT,
                                font_size=13,
                            ),
                            shot_3,
                            width=SHOT_WIDTH,
                            height=SHOT_HEIGHT,
                        )

                        # Build 4-scene + UI finale GIF timeline (~50 seconds)
                        init_tail = [
                            ln for ln in c_init.stdout.splitlines() if "Preset" in ln
                        ]
                        jd_rep = jd_payload["report"]
                        jd_summary = [
                            f"honest_match_score: {jd_rep['honest_match_score']}% "
                            f"(strong={jd_rep['strong_count']}, "
                            f"missing={jd_rep['missing_count']})",
                            f"missing_requirements: {jd_rep['missing_requirements']}",
                        ]
                        exp_v = export_payload["versions"][0]
                        exp_summary = [
                            f"version: {exp_v['version_id']} (docx + pdf, "
                            f"page_count={exp_v['page_count']})",
                            f"sha256: {exp_v['sha256_hash'][:32]}...",
                            export_payload["faithfulness_summary"],
                        ]

                        scene1_lines: List[Tuple[str, str]] = [
                            ("cmd", f"$ {c_init.display_cmd}"),
                            *[("out", ln) for ln in init_tail],
                            ("cmd", f"$ {c_add.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_add.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_madd.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_madd.stdout, ("id", "title", "skills", "verified")
                                )
                            ],
                            ("cmd", f"$ {c_jd.display_cmd}"),
                            *[(_classify_line(ln), ln) for ln in jd_summary],
                            ("cmd", f"$ {c_tailor.display_cmd}"),
                            ("out", f"Tailored draft {draft_id} anchored to {item_id}"),
                            ("cmd", f"$ {c_export.display_cmd}"),
                            *[(_classify_line(ln), ln) for ln in exp_summary],
                        ]

                        scene2_lines: List[Tuple[str, str]] = [
                            ("cmd", f"$ {c_def_blocked.display_cmd}"),
                            ("err", c_def_blocked.stderr),
                            ("cmd", f"$ {c_def_start.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_start.stdout,
                                    ("id", "status", "defense_flag"),
                                )
                            ],
                            ("cmd", f"$ {c_def_sub.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_sub.stdout, ("id", "explanation")
                                )
                            ],
                            ("cmd", f"$ {c_def_grade.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_grade.stdout, ("id", "status", "defense_flag")
                                )
                            ],
                            ("cmd", f"$ {c_def_ready.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_def_ready.stdout,
                                    ("id", "status", "interview_ready", "defense_flag"),
                                )
                            ],
                        ]

                        scene3_lines: List[Tuple[str, str]] = [
                            ("cmd", f"$ {c_dsa_log.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_dsa_log.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_dsa_due.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_dsa_due.stdout.splitlines()
                                if ln.strip()
                            ],
                            ("cmd", f"$ {c_round.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_round.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_kit.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_kit.stdout,
                                    ("id", "company", "round_name", "countdown_label"),
                                )
                            ],
                            ("cmd", f"$ {c_review.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in _summarize_json_lines(
                                    c_review.stdout,
                                    (
                                        "applications_sent",
                                        "total_opportunities",
                                        "dsa_hint_free_rate",
                                        "defended_items",
                                        "adjustment_for_next_week",
                                    ),
                                )
                            ],
                        ]

                        scene4_lines: List[Tuple[str, str]] = [
                            ("cmd", f"$ {c_halt.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_halt.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_ks_block.display_cmd}"),
                            ("err", c_ks_block.stderr),
                            ("cmd", f"$ {c_release.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_release.stdout.splitlines()
                            ],
                            ("cmd", f"$ {c_pytest.display_cmd}"),
                            *[
                                (_classify_line(ln), ln)
                                for ln in c_pytest.stdout.splitlines()
                                if ln.strip() and "==" not in ln[:4]
                            ],
                            *[
                                ("ok", ln)
                                for ln in c_pytest.stdout.splitlines()
                                if "passed" in ln and "==" in ln
                            ],
                        ]

                        scenes = [
                            (
                                "1/4 Career Core & ATS Export",
                                "F19-F21 / N3",
                                scene1_lines,
                                3.2,
                            ),
                            (
                                "2/4 Explain-It Defense Gate",
                                "F22 / N8",
                                scene2_lines,
                                3.0,
                            ),
                            (
                                "3/4 Spaced DSA & Weekly Review",
                                "F18 / F24",
                                scene3_lines,
                                3.0,
                            ),
                            (
                                "4/4 Kill Switch & Never-List Gate",
                                "F11-F12 / N1-N8",
                                scene4_lines,
                                3.8,
                            ),
                        ]
                        timeline = _build_gif_frames(
                            render_ctx,
                            frames_dir,
                            scenes,
                            ui_frames=[(gif_ui_top, 3.0), (gif_ui_bottom, 3.4)],
                        )
                        _encode_gif_ffmpeg(timeline, frames_dir, demo_gif)
                    finally:
                        render_ctx.close()
                finally:
                    browser.close()
        finally:
            if vite_proc.poll() is None:
                if os.name == "nt":
                    try:
                        subprocess.run(
                            ["taskkill", "/T", "/F", "/PID", str(vite_proc.pid)],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                if vite_proc.poll() is None:
                    vite_proc.terminate()
                    try:
                        vite_proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        vite_proc.kill()
            server.should_exit = True
            srv_thread.join(timeout=2.0)
            try:
                audit_logger.close()
            except Exception:
                pass

    _verify_assets(demo_gif, [shot_1, shot_2, shot_3])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
