"""Subprocess regression tests keeping heavy optional imports lazy."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest


@pytest.mark.parametrize(
    "import_stmt",
    [
        "import openjarvis.tools",
        "import openjarvis.learning.routing.complexity",
        "import openjarvis.tools; import openjarvis.learning.routing.complexity",
    ],
)
def test_tools_and_complexity_imports_do_not_load_openai(import_stmt: str) -> None:
    """Importing tools and complexity must stay decoupled from openai/agents."""
    code = (
        f"{import_stmt}; "
        "import json, sys; "
        "from openjarvis.core.registry import ToolRegistry; "
        "print(json.dumps({"
        "'openai': 'openai' in sys.modules, "
        "'agents': 'openjarvis.agents' in sys.modules, "
        "'tools': sorted(ToolRegistry.keys())"
        "}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    payload = json.loads(proc.stdout.strip())
    assert payload["openai"] is False
    assert payload["agents"] is False
    if "openjarvis.tools" in import_stmt:
        for tool_name in (
            "email_triage_read",
            "email_draft_reply",
            "calendar_check_conflicts",
            "job_discover",
            "semantic_search_local",
        ):
            assert tool_name in payload["tools"]


def test_learning_public_exports_and_ensure_registered() -> None:
    """Lazy learning package preserves __all__ exports and ensure_registered()."""
    ensure_code = (
        "import json, sys, openjarvis.learning as pkg; "
        "pkg.ensure_registered(); "
        "from openjarvis.core.registry import LearningRegistry, RouterPolicyRegistry; "
        "print(json.dumps({"
        "'openai': 'openai' in sys.modules, "
        "'router': sorted(RouterPolicyRegistry.keys()), "
        "'learning': sorted(LearningRegistry.keys())"
        "}))"
    )
    ensure_proc = subprocess.run(
        [sys.executable, "-c", ensure_code],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    ensure_data = json.loads(ensure_proc.stdout.strip())
    assert ensure_data["openai"] is False
    assert {"heuristic", "learned"} <= set(ensure_data["router"])
    assert {"sft", "grpo", "dspy", "gepa", "ace"} <= set(ensure_data["learning"])

    exports_code = (
        "import openjarvis.learning as pkg; "
        "missing = [n for n in pkg.__all__ if not hasattr(pkg, n)]; "
        "assert not missing, missing; "
        "assert set(pkg.__all__).issubset(set(dir(pkg)))"
    )
    subprocess.run(
        [sys.executable, "-c", exports_code],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )


def test_explicit_agent_registration_after_lightweight_imports() -> None:
    """CLI and server import agents explicitly. Import order must not lose any."""

    def agent_names(prefix: str) -> list[str]:
        code = (
            prefix + "import openjarvis.agents, json; "
            "from openjarvis.core.registry import AgentRegistry; "
            "print(json.dumps(sorted(AgentRegistry.keys())))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return json.loads(result.stdout)

    expected = agent_names("")
    assert {"simple", "orchestrator"} <= set(expected)
    assert (
        agent_names(
            "import openjarvis.tools, openjarvis.learning.routing.complexity; "
            "openjarvis.learning.ensure_registered(); "
        )
        == expected
    )
