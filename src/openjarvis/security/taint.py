"""Taint tracking — information flow control and untrusted-content separation.

Prevents secret/PII exfiltration through tool chains and enforces N2
capability separation when a run ingests untrusted content (web pages,
emails/channels, files outside the workspace, MCP outputs, or external tools).
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import re
import threading
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

_PREV_TAINT_LABEL = globals().get("TaintLabel")
_PREV_TAINT_SET = globals().get("TaintSet")
_PREV_RUN_TAINT_STATE = globals().get("RunTaintState")
_PREV_RUN_TAINT_CTX = globals().get("_ACTIVE_RUN_TAINT_CTX")
_PREV_RUN_TAINT_LOCK = globals().get("_RUN_TAINT_LOCK")
_PREV_RUN_TAINT_REGISTRY = globals().get("_RUN_TAINT_REGISTRY")


def _preserve_enum(existing: Any, candidate: type[Enum]) -> Any:
    if (
        isinstance(existing, type)
        and issubclass(existing, Enum)
        and list(existing.__members__) == list(candidate.__members__)
    ):
        return existing
    return candidate


class TaintLabel(str, Enum):
    """Labels for tainted data."""

    PII = "pii"
    SECRET = "secret"
    USER_PRIVATE = "user_private"
    EXTERNAL = "external"


TaintLabel = _preserve_enum(_PREV_TAINT_LABEL, TaintLabel)


@dataclass(frozen=True)
class TaintSet:
    """Immutable set of taint labels attached to data."""

    labels: FrozenSet[TaintLabel] = field(default_factory=frozenset)

    def union(self, other: TaintSet) -> TaintSet:
        """Merge two taint sets."""
        return TaintSet(labels=self.labels | other.labels)

    def has(self, label: TaintLabel) -> bool:
        """Check if a specific label is present."""
        return label in self.labels

    def __bool__(self) -> bool:
        return bool(self.labels)

    @classmethod
    def from_labels(cls, *labels: TaintLabel) -> TaintSet:
        """Create from one or more labels."""
        return cls(labels=frozenset(labels))


if (
    isinstance(_PREV_TAINT_SET, type)
    and getattr(_PREV_TAINT_SET, "__module__", "") == __name__
):
    TaintSet = _PREV_TAINT_SET  # type: ignore[misc]


TAINT_CLEAR_ACTION_TYPE = "clear_taint"

# Capabilities that MUST be removed from model exposure and hard-blocked at
# execution time once a run is tainted by untrusted external content (N2).
STRIPPED_CAPABILITIES_WHEN_TAINTED: FrozenSet[str] = frozenset(
    {
        "channel:send",
        "file:write",
        "code:execute",
        "memory:write",
        "schedule:create",
    }
)

# Tool categories treated as unsafe when tainted if a custom tool has no
# capability list declared.
_STRIPPED_CATEGORIES_WHEN_TAINTED: FrozenSet[str] = frozenset(
    {"shell", "code", "execution", "write", "messaging"}
)

# Explicit high-risk tool names blocked when tainted even if uninventoried or
# mocked with an empty ToolSpec.required_capabilities list.
_STRIPPED_TOOL_NAMES_WHEN_TAINTED: FrozenSet[str] = frozenset(
    {
        "shell_exec",
        "docker_shell_exec",
        "repl",
        "rlm_repl",
        "code_interpreter",
        "code_interpreter_docker",
        "file_write",
        "apply_patch",
        "git_commit",
        "channel_send",
        "execute_pending_actions",
        "db_query",
        "memory_store",
        "memory_index",
        "memory_manage",
        "kg_add_entity",
        "kg_add_relation",
        "career_defense",
        "career_track",
        "schedule_task",
        "cancel_scheduled_task",
        "pause_scheduled_task",
        "resume_scheduled_task",
        "skill_manage",
        "user_profile_manage",
        "image_generate",
        "text_to_speech",
        "email_draft_reply",
        TAINT_CLEAR_ACTION_TYPE,
    }
)

_SAFE_READ_TOOL_NAMES: FrozenSet[str] = frozenset(
    {
        "calculator",
        "career_list",
        "think",
        "file_read",
        "pdf_extract",
        "git_diff",
        "git_log",
        "git_status",
        "knowledge_search",
        "knowledge_sql",
        "retrieval",
        "scan_chunks",
        "semantic_search_local",
        "memory_retrieve",
        "memory_search",
        "kg_query",
        "kg_neighbors",
        "calendar_search",
        "calendar_upcoming",
        "calendar_check_conflicts",
        "channel_list",
        "channel_status",
        "agent_list",
        "agent_spawn",
        "agent_send",
        "check_permission",
        "get_pending_actions",
        "list_scheduled_tasks",
        "web_search",
        "digest_collect",
    }
)

_DANGEROUS_NAME_PATTERN = re.compile(
    r"(?:^|_)(?:shell|exec|repl|code_interpreter|write|send|patch|commit)(?:$|_)",
    re.IGNORECASE,
)

# Tools whose successful/executed outputs always taint the consuming run.
EXTERNAL_INGESTION_TOOLS: FrozenSet[str] = frozenset(
    {
        "web_search",
        "http_request",
        "browser_navigate",
        "browser_extract",
        "browser_axtree",
        "browser_click",
        "browser_type",
        "browser_screenshot",
        "digest_collect",
        "email_triage_read",
        "job_discover",
        "get_weather",
        "fx_macro_data",
    }
)


@dataclass
class RunTaintState:
    """Mutable per-run untrusted-content taint state (fail-closed)."""

    run_id: str
    tainted: bool = False
    sources: List[str] = field(default_factory=list)
    parent_run_id: str = ""
    corrupted: bool = False
    epoch: int = 0
    cleared_by_approval_id: str = ""

    def mark_tainted(self, source: str, *, corrupted: bool = False) -> None:
        clean_src = str(source or "external").strip() or "external"
        was_tainted = self.tainted
        self.tainted = True
        if corrupted:
            self.corrupted = True
        if clean_src not in self.sources:
            self.sources.append(clean_src)
        if not was_tainted or corrupted:
            self.epoch += 1

    def inherit_from(self, other: RunTaintState) -> None:
        if other is self:
            return
        try:
            is_tainted, other_sources, is_corrupt = other.status_tuple()
        except Exception:
            self.mark_tainted("corrupt_parent_taint_state", corrupted=True)
            return
        if not is_tainted:
            return
        if other.run_id and not self.parent_run_id:
            self.parent_run_id = other.run_id
        for src in other_sources:
            self.mark_tainted(src, corrupted=is_corrupt)
        if not other_sources:
            label = (
                f"inherited:{other.run_id}"
                if other.run_id
                else "inherited_parent_taint"
            )
            self.mark_tainted(label, corrupted=is_corrupt)

    def clear_approved(self, approval_id: str) -> None:
        self.tainted = False
        self.corrupted = False
        self.sources.clear()
        self.cleared_by_approval_id = str(approval_id or "")
        self.epoch += 1

    def status_tuple(self) -> Tuple[bool, Tuple[str, ...], bool]:
        if not isinstance(self.tainted, bool) or not isinstance(self.corrupted, bool):
            return (True, ("corrupt_taint_state",), True)
        if self.corrupted:
            srcs = tuple(self.sources) if self.sources else ("corrupt_taint_state",)
            return (True, srcs, True)
        if self.tainted:
            srcs = tuple(self.sources) if self.sources else ("external",)
            return (True, srcs, False)
        return (False, (), False)

    def to_dict(self) -> Dict[str, Any]:
        is_tainted, srcs, is_corrupt = self.status_tuple()
        return {
            "run_id": self.run_id,
            "tainted": is_tainted,
            "sources": list(srcs),
            "parent_run_id": self.parent_run_id,
            "corrupted": is_corrupt,
            "epoch": self.epoch,
        }


if (
    isinstance(_PREV_RUN_TAINT_STATE, type)
    and getattr(_PREV_RUN_TAINT_STATE, "__module__", "") == __name__
):
    RunTaintState = _PREV_RUN_TAINT_STATE  # type: ignore[misc]


_RUN_TAINT_LOCK: threading.RLock = (
    _PREV_RUN_TAINT_LOCK
    if isinstance(_PREV_RUN_TAINT_LOCK, type(threading.RLock()))
    else threading.RLock()
)
_RUN_TAINT_REGISTRY: Dict[str, RunTaintState] = (
    _PREV_RUN_TAINT_REGISTRY if isinstance(_PREV_RUN_TAINT_REGISTRY, dict) else {}
)
_ACTIVE_RUN_TAINT_CTX: contextvars.ContextVar[Optional[RunTaintState]] = (
    _PREV_RUN_TAINT_CTX
    if isinstance(_PREV_RUN_TAINT_CTX, contextvars.ContextVar)
    else contextvars.ContextVar("_ACTIVE_RUN_TAINT_CTX", default=None)
)


def parse_taint_state_payload(raw: Any) -> RunTaintState:
    """Parse serialized taint state fail-closed: unknown/corrupt => tainted=True."""
    if raw is None:
        return RunTaintState(
            run_id="unknown",
            tainted=True,
            sources=["unknown_taint_state"],
            corrupted=True,
        )
    if isinstance(raw, RunTaintState):
        tainted, srcs, corrupt = raw.status_tuple()
        return RunTaintState(
            run_id=raw.run_id or "unknown",
            tainted=tainted,
            sources=list(srcs),
            parent_run_id=raw.parent_run_id,
            corrupted=corrupt,
            epoch=raw.epoch,
        )
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped or stripped.lower() == "unknown":
            return RunTaintState(
                run_id="unknown",
                tainted=True,
                sources=["unknown_taint_state"],
                corrupted=True,
            )
        try:
            data = json.loads(stripped)
        except Exception:
            return RunTaintState(
                run_id="corrupt",
                tainted=True,
                sources=["corrupt_taint_state"],
                corrupted=True,
            )
    elif isinstance(raw, dict):
        data = raw
    else:
        return RunTaintState(
            run_id="corrupt",
            tainted=True,
            sources=["corrupt_taint_state"],
            corrupted=True,
        )

    if not isinstance(data, dict):
        return RunTaintState(
            run_id="corrupt",
            tainted=True,
            sources=["corrupt_taint_state"],
            corrupted=True,
        )

    tainted_val = data.get("tainted")
    state_label = data.get("state")
    if tainted_val is None and state_label is not None:
        if state_label == "clean":
            tainted_val = False
        elif state_label == "tainted":
            tainted_val = True
    if not isinstance(tainted_val, bool):
        return RunTaintState(
            run_id=str(data.get("run_id") or "unknown"),
            tainted=True,
            sources=["unknown_or_corrupt_taint_state"],
            corrupted=True,
        )

    raw_sources = data.get("sources", [])
    if raw_sources is None:
        raw_sources = []
    if not isinstance(raw_sources, list) or not all(
        isinstance(s, str) for s in raw_sources
    ):
        return RunTaintState(
            run_id=str(data.get("run_id") or "corrupt"),
            tainted=True,
            sources=["corrupt_taint_sources"],
            corrupted=True,
        )

    corrupted = bool(data.get("corrupted", False))
    effective_tainted = tainted_val or corrupted
    sources = list(dict.fromkeys(s for s in raw_sources if s))
    if effective_tainted and not sources:
        sources = ["corrupt_taint_state" if corrupted else "external"]

    return RunTaintState(
        run_id=str(data.get("run_id") or f"run_{uuid.uuid4().hex[:12]}"),
        tainted=effective_tainted,
        sources=sources,
        parent_run_id=str(data.get("parent_run_id") or ""),
        corrupted=corrupted,
        epoch=int(data.get("epoch") or 0),
    )


def resolve_taint_state(source: Any) -> RunTaintState:
    """Resolve taint state from a Path, callable store, or payload fail-closed."""
    try:
        if isinstance(source, Path):
            if not source.exists():
                return RunTaintState(
                    run_id="unknown",
                    tainted=True,
                    sources=["missing_taint_state_file"],
                    corrupted=True,
                )
            os.stat(source)
            return parse_taint_state_payload(source.read_text(encoding="utf-8"))
        if callable(source):
            return parse_taint_state_payload(source())
        return parse_taint_state_payload(source)
    except Exception:
        return RunTaintState(
            run_id="corrupt",
            tainted=True,
            sources=["unreadable_taint_state"],
            corrupted=True,
        )


def register_run_taint(state: RunTaintState) -> None:
    if state.run_id:
        with _RUN_TAINT_LOCK:
            _RUN_TAINT_REGISTRY[state.run_id] = state


def get_registered_run_taint(run_id: str) -> Optional[RunTaintState]:
    if not run_id:
        return None
    with _RUN_TAINT_LOCK:
        return _RUN_TAINT_REGISTRY.get(run_id)


def get_active_run_taint() -> Optional[RunTaintState]:
    return _ACTIVE_RUN_TAINT_CTX.get()


def mark_active_run_tainted(source: str) -> Optional[RunTaintState]:
    active = _ACTIVE_RUN_TAINT_CTX.get()
    if active is not None:
        active.mark_tainted(source)
    return active


@contextlib.contextmanager
def run_taint_scope(
    state: Optional[RunTaintState],
) -> Iterator[Optional[RunTaintState]]:
    """Bind *state* as the active run taint scope (inheriting any outer taint)."""
    outer = _ACTIVE_RUN_TAINT_CTX.get()
    if state is None:
        fail_closed_state = RunTaintState(
            run_id="unknown",
            tainted=True,
            sources=["unknown_taint_state"],
            corrupted=True,
        )
        token = _ACTIVE_RUN_TAINT_CTX.set(fail_closed_state)
        try:
            yield fail_closed_state
        finally:
            _ACTIVE_RUN_TAINT_CTX.reset(token)
        return

    if outer is not None and outer is not state:
        state.inherit_from(outer)
    register_run_taint(state)
    token = _ACTIVE_RUN_TAINT_CTX.set(state)
    try:
        yield state
    finally:
        _ACTIVE_RUN_TAINT_CTX.reset(token)


@contextlib.contextmanager
def tainted_run_scope(
    source: str,
    *,
    run_id: str = "",
) -> Iterator[RunTaintState]:
    """Run inside a freshly TAINTED scope for external ingestion (e.g. channels)."""
    rid = run_id or f"run_{uuid.uuid4().hex[:12]}"
    state = RunTaintState(run_id=rid)
    state.mark_tainted(source)
    outer = _ACTIVE_RUN_TAINT_CTX.get()
    if outer is not None:
        state.inherit_from(outer)
    register_run_taint(state)
    token = _ACTIVE_RUN_TAINT_CTX.set(state)
    try:
        yield state
    finally:
        _ACTIVE_RUN_TAINT_CTX.reset(token)


def tool_capabilities_for_taint(tool: Any) -> List[str]:
    """Collect declared + canonical capabilities for a tool (fail-closed)."""
    caps: List[str] = []
    spec = getattr(tool, "spec", None)
    if spec is not None:
        for cap in getattr(spec, "required_capabilities", ()) or ():
            val = cap.value if hasattr(cap, "value") else str(cap)
            if val not in caps:
                caps.append(val)
    try:
        from openjarvis.security.capabilities import canonical_tool_capabilities

        for cap in canonical_tool_capabilities(tool):
            val = cap.value if hasattr(cap, "value") else str(cap)
            if val not in caps:
                caps.append(val)
    except Exception:
        caps.append("system:admin")
    return caps


def is_tool_stripped_when_tainted(tool: Any) -> bool:
    """Return True if *tool* exposes send, write, shell, or code-exec capability."""
    spec = getattr(tool, "spec", None)
    tool_name = str(
        getattr(spec, "name", "") or getattr(tool, "tool_id", "") or ""
    ).strip()
    lower_name = tool_name.lower()

    if lower_name in _STRIPPED_TOOL_NAMES_WHEN_TAINTED:
        return True

    caps = set(tool_capabilities_for_taint(tool))
    if caps & STRIPPED_CAPABILITIES_WHEN_TAINTED:
        return True

    if spec is not None:
        category = str(getattr(spec, "category", "") or "").strip().lower()
        if (
            category in _STRIPPED_CATEGORIES_WHEN_TAINTED
            and lower_name not in _SAFE_READ_TOOL_NAMES
        ):
            return True

    if (
        lower_name
        and lower_name not in _SAFE_READ_TOOL_NAMES
        and _DANGEROUS_NAME_PATTERN.search(lower_name)
    ):
        return True

    return False


# Sink policy: which taint labels are forbidden for each tool
# If a tool appears here, data with any of the listed labels MUST NOT
# be passed to that tool.
SINK_POLICY: Dict[str, Set[TaintLabel]] = {
    "web_search": {TaintLabel.PII, TaintLabel.SECRET},
    # http_request is the primary outbound-exfiltration sink (is_local=False):
    # tainted data must never be POSTed/GET-appended to an arbitrary URL.
    "http_request": {TaintLabel.PII, TaintLabel.SECRET},
    "channel_send": {TaintLabel.SECRET},
    "channel_tools": {TaintLabel.SECRET},
    "code_interpreter": {TaintLabel.SECRET},
    # File writes can stage data for later exfiltration; block secrets.
    "file_write": {TaintLabel.SECRET},
}

# Patterns for auto-detecting taint in text
_PII_PATTERNS = [
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # SSN
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),  # email
    re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b"),  # credit card
    re.compile(r"\b\+?1?\s*\(?[2-9]\d{2}\)?\s*[-.\s]?\d{3}\s*[-.\s]?\d{4}\b"),  # phone
]

_SECRET_PATTERNS = [
    re.compile(r"(?:sk|pk|api)[_-][a-zA-Z0-9]{20,}"),  # API keys
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"),  # GitHub tokens
    re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"),  # Private keys
    re.compile(
        r"(?:bearer|token|password|secret|key)\s*[=:]\s*\S{8,}",
        re.IGNORECASE,
    ),  # Generic secrets
]


def check_taint(tool_name: str, taint: TaintSet) -> Optional[str]:
    """Check if *taint* labels violate the sink policy for *tool_name*.

    Returns a violation description string, or None if clean.
    """
    forbidden = SINK_POLICY.get(tool_name)
    if forbidden is None:
        return None
    violations = taint.labels & forbidden
    if violations:
        labels_str = ", ".join(
            v.value for v in sorted(violations, key=lambda x: x.value)
        )
        return f"Data with labels [{labels_str}] cannot be sent to '{tool_name}'."
    return None


def declassify(taint: TaintSet, remove: TaintLabel, reason: str) -> TaintSet:
    """Remove a taint label with an explicit reason (for audit).

    The *reason* is not stored on the TaintSet itself but should be
    logged externally for accountability.
    """
    return TaintSet(labels=taint.labels - {remove})


def auto_detect_taint(text: str) -> TaintSet:
    """Auto-detect taint labels in text content.

    Uses regex patterns to detect PII and secrets in tool output.
    """
    labels: set[TaintLabel] = set()

    for pattern in _PII_PATTERNS:
        if pattern.search(text):
            labels.add(TaintLabel.PII)
            break

    for pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            labels.add(TaintLabel.SECRET)
            break

    return TaintSet(labels=frozenset(labels))


def propagate_taint(
    input_taint: TaintSet,
    output_text: str,
) -> TaintSet:
    """Propagate taint: union of input taint with auto-detected output taint."""
    output_taint = auto_detect_taint(output_text)
    return input_taint.union(output_taint)


# ---------------------------------------------------------------------------
# N4 minimal: Memory write taint gating & external-source classification
# ---------------------------------------------------------------------------

_MEMORY_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "memory_store",
        "memory_index",
        "kg_add_entity",
        "kg_add_relation",
        "memory_manage",
        "user_profile_manage",
    }
)

_EXTERNAL_MEMORY_SOURCES: frozenset[str] = frozenset(
    {
        "channel",
        "email",
        "gmail",
        "slack",
        "discord",
        "telegram",
        "whatsapp",
        "imessage",
        "irc",
        "signal",
        "webhook",
        "web",
        "http",
        "https",
        "url",
        "browser",
        "external",
        "tainted",
    }
)

_PREV_N4_MEM_APPROVED_CTX = globals().get("_N4_MEMORY_WRITE_APPROVED_CTX")
_N4_MEMORY_WRITE_APPROVED_CTX: contextvars.ContextVar[bool] = (
    _PREV_N4_MEM_APPROVED_CTX
    if isinstance(_PREV_N4_MEM_APPROVED_CTX, contextvars.ContextVar)
    else contextvars.ContextVar("_N4_MEMORY_WRITE_APPROVED_CTX", default=False)
)


def is_external_memory_source(source: str) -> bool:
    """Return True if *source* identifies an untrusted/external origin."""
    raw = str(source or "").strip().lower()
    if not raw:
        return False
    if raw in _EXTERNAL_MEMORY_SOURCES:
        return True
    return any(
        raw.startswith((f"{pfx}:", f"{pfx}.", f"{pfx}/"))
        for pfx in _EXTERNAL_MEMORY_SOURCES
    )


def is_memory_write_tool(tool_name: str, params: Optional[Any] = None) -> bool:
    """Return True if *tool_name* with *params* mutates long-term memory."""
    if tool_name in {
        "memory_store",
        "memory_index",
        "kg_add_entity",
        "kg_add_relation",
    }:
        return True
    if tool_name in {"memory_manage", "user_profile_manage"}:
        action = ""
        if hasattr(params, "get"):
            action = str(params.get("action", "") or "").strip().lower()
        return action not in (
            {"read", "suggest"} if tool_name == "memory_manage" else {"read"}
        )
    return False


def memory_write_approved_scope() -> Any:
    """Context manager marking an N4-reviewed memory write as approved."""
    from contextlib import contextmanager

    @contextmanager
    def _scope() -> Any:
        tok = _N4_MEMORY_WRITE_APPROVED_CTX.set(True)
        try:
            yield
        finally:
            _N4_MEMORY_WRITE_APPROVED_CTX.reset(tok)

    return _scope()


def check_direct_memory_write_taint(
    tool_name: str, params: Optional[Any] = None
) -> Optional[str]:
    """Return an N4 denial reason if a direct memory-write runs while tainted."""
    if _N4_MEMORY_WRITE_APPROVED_CTX.get():
        return None
    if not is_memory_write_tool(tool_name, params):
        return None
    if hasattr(params, "get") and is_external_memory_source(
        str(params.get("source", "") or "")
    ):
        return (
            "Access denied (N4): long-term memory write from "
            "external source requires user review."
        )
    active = get_active_run_taint()
    if active is not None:
        tainted, _, corrupt = active.status_tuple()
        if tainted or corrupt:
            return (
                "Access denied (N4): long-term memory write from "
                "external/tainted content requires user review."
            )
    return None


__all__ = [
    "EXTERNAL_INGESTION_TOOLS",
    "RunTaintState",
    "SINK_POLICY",
    "STRIPPED_CAPABILITIES_WHEN_TAINTED",
    "TAINT_CLEAR_ACTION_TYPE",
    "TaintLabel",
    "TaintSet",
    "auto_detect_taint",
    "check_direct_memory_write_taint",
    "check_taint",
    "declassify",
    "get_active_run_taint",
    "get_registered_run_taint",
    "is_external_memory_source",
    "is_memory_write_tool",
    "is_tool_stripped_when_tainted",
    "mark_active_run_tainted",
    "memory_write_approved_scope",
    "parse_taint_state_payload",
    "propagate_taint",
    "register_run_taint",
    "resolve_taint_state",
    "run_taint_scope",
    "tainted_run_scope",
    "tool_capabilities_for_taint",
]
