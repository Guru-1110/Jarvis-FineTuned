"""F30 verification: execute every Python demo block in docs/SECURITY_DEMO.md."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

_DEMO_DOC = Path(__file__).resolve().parents[2] / "docs" / "SECURITY_DEMO.md"


def test_security_demo_markdown_snippets_execute_offline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _DEMO_DOC.is_file(), f"Missing {_DEMO_DOC}"
    text = _DEMO_DOC.read_text(encoding="utf-8")
    snippets = re.findall(r'uv run python -c @"\s*(.*?)\s*"@', text, flags=re.DOTALL)
    assert len(snippets) == 5

    home = tmp_path / "demo_home"
    ws = home / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("OPENJARVIS_HOME", str(home))
    monkeypatch.setenv("OPENJARVIS_WORKSPACE", str(ws))

    for idx, code in enumerate(snippets, start=1):
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, (
            f"SECURITY_DEMO.md snippet #{idx} failed:\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
