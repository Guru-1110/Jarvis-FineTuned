"""Security data types — threat levels, scan findings, and security events."""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

AUDIT_SCHEMA_VERSION = "1.0"
DEFAULT_REDACT_MAX_LENGTH = 256

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

_PREV_THREAT_LEVEL = globals().get("ThreatLevel")
_PREV_REDACTION_MODE = globals().get("RedactionMode")
_PREV_SECURITY_EVENT_TYPE = globals().get("SecurityEventType")
_PREV_AUDIT_EVENT_TYPE = globals().get("AuditEventType")
_PREV_AUDIT_WRITE_ERROR = globals().get("AuditWriteError")


def _preserve_enum(existing: Any, candidate: type[Enum]) -> Any:
    if (
        isinstance(existing, type)
        and issubclass(existing, Enum)
        and list(existing.__members__) == list(candidate.__members__)
    ):
        return existing
    return candidate


class ThreatLevel(str, Enum):
    """Severity classification for security findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


ThreatLevel = _preserve_enum(_PREV_THREAT_LEVEL, ThreatLevel)


class RedactionMode(str, Enum):
    """Action mode when findings are detected."""

    WARN = "warn"
    REDACT = "redact"
    BLOCK = "block"


RedactionMode = _preserve_enum(_PREV_REDACTION_MODE, RedactionMode)


class SecurityEventType(str, Enum):
    """Categories of security events."""

    SECRET_DETECTED = "secret_detected"
    PII_DETECTED = "pii_detected"
    SENSITIVE_FILE_BLOCKED = "sensitive_file_blocked"
    TOOL_BLOCKED = "tool_blocked"
    TOOL_EXECUTED = "tool_executed"


SecurityEventType = _preserve_enum(_PREV_SECURITY_EVENT_TYPE, SecurityEventType)


class AuditEventType(str, Enum):
    """Structured lifecycle event types recorded in the tamper-evident audit log."""

    TOOL_CALL_STARTED = "tool_call_started"
    TOOL_CALL_SUCCEEDED = "tool_call_succeeded"
    TOOL_CALL_FAILED = "tool_call_failed"
    TOOL_CALL_DENIED = "tool_call_denied"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_DENIED = "approval_denied"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_HASH_MISMATCH = "approval_hash_mismatch"
    APPROVAL_REPLAY_REJECTED = "approval_replay_rejected"
    APPROVAL_CONSUMED = "approval_consumed"
    KILL_SWITCH_ACTIVATED = "kill_switch_activated"
    KILL_SWITCH_RELEASED = "kill_switch_released"
    CAPABILITY_BLOCKED = "capability_blocked"


AuditEventType = _preserve_enum(_PREV_AUDIT_EVENT_TYPE, AuditEventType)


class AuditWriteError(RuntimeError):
    """Raised when writing an audit log entry fails."""


if isinstance(_PREV_AUDIT_WRITE_ERROR, type) and issubclass(
    _PREV_AUDIT_WRITE_ERROR, RuntimeError
):
    AuditWriteError = _PREV_AUDIT_WRITE_ERROR


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ScanFinding:
    """A single finding from a security scanner."""

    pattern_name: str
    matched_text: str
    threat_level: ThreatLevel
    start: int
    end: int
    description: str = ""


@dataclass(slots=True)
class ScanResult:
    """Aggregated result from one or more scanners."""

    findings: List[ScanFinding] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        """Return ``True`` if no findings were detected."""
        return len(self.findings) == 0

    @property
    def highest_threat(self) -> Optional[ThreatLevel]:
        """Return the highest threat level among findings, or ``None``."""
        if not self.findings:
            return None
        order = [
            ThreatLevel.LOW,
            ThreatLevel.MEDIUM,
            ThreatLevel.HIGH,
            ThreatLevel.CRITICAL,
        ]
        best = max(
            self.findings,
            key=lambda f: order.index(f.threat_level),
        )
        return best.threat_level


@dataclass(slots=True)
class SecurityEvent:
    """A recorded security event for audit logging."""

    event_type: SecurityEventType
    timestamp: float
    findings: List[ScanFinding] = field(default_factory=list)
    content_preview: str = ""
    action_taken: str = ""


@dataclass(slots=True)
class AuditEvent:
    """Versioned audit record for tool calls, approvals, and security controls."""

    event_type: AuditEventType | str
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool_name: str = ""
    action_type: str = ""
    target: str = ""
    risk_tier: str = ""
    source_run: str = ""
    approval_id: str = ""
    action_hash: str = ""
    outcome: str = ""
    reason: str = ""
    error_code: str = ""
    params_summary: Dict[str, Any] = field(default_factory=dict)
    actor: str = ""
    schema_version: str = AUDIT_SCHEMA_VERSION
    prev_hash: str = ""
    row_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        etype = (
            self.event_type.value
            if isinstance(self.event_type, Enum)
            else str(self.event_type)
        )
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": etype,
            "tool_name": self.tool_name,
            "action_type": self.action_type,
            "target": self.target,
            "risk_tier": self.risk_tier,
            "source_run": self.source_run,
            "approval_id": self.approval_id,
            "action_hash": self.action_hash,
            "outcome": self.outcome,
            "reason": self.reason,
            "error_code": self.error_code,
            "params_summary": dict(self.params_summary),
            "actor": self.actor,
            "schema_version": self.schema_version,
            "prev_hash": self.prev_hash,
            "row_hash": self.row_hash,
        }


# ---------------------------------------------------------------------------
# Central N7 secret redaction helper
# ---------------------------------------------------------------------------

_SENSITIVE_KEY_TOKENS = (
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "bearer",
)

_SECRET_TEXT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "authorization_header",
        re.compile(
            r"(?i)\bauthorization\s*[:=]\s*(?:bearer|basic|token)?\s*[^\s,;\"']{4,}"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    ),
    (
        "basic_auth",
        re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}"),
    ),
    (
        "openai_or_sk_key",
        re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"),
    ),
    (
        "stripe_key",
        re.compile(r"\b(?:sk|pk)_(?:test|live)_[A-Za-z0-9_-]{12,}"),
    ),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}"
            r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
        ),
    ),
    (
        "aws_key",
        re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
    ),
    (
        "slack_token",
        re.compile(r"\bxox[bpors]-[A-Za-z0-9-]{8,}"),
    ),
    (
        "db_url",
        re.compile(
            r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
            r"[^\s'\"`]+:[^\s'\"`@]+@[^\s'\"`]+"
        ),
    ),
    (
        "inline_secret_kv",
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|token|password|"
            r"passwd|pwd|cookie|private[_-]?key|credential)\s*[:=]\s*"
            r"(?:\"(?:[^\"]{4,})\"|'(?:[^']{4,})'|[^\s,;\"']{4,})"
        ),
    ),
    (
        "hex_blob",
        re.compile(r"(?<!sha256=)(?<!sha256:)\b[0-9a-fA-F]{32,}\b"),
    ),
)

_BASE64_PADDED_RE = re.compile(
    r"(?<!sha256=)(?<!sha256:)(?<![A-Za-z0-9_./+-])"
    r"[A-Za-z0-9+/]{24,}={1,2}(?![A-Za-z0-9_./+-])"
)
_BASE64_UNPADDED_RE = re.compile(
    r"(?<!sha256=)(?<!sha256:)(?<![A-Za-z0-9_./+-])"
    r"[A-Za-z0-9+/_-]{32,}(?![A-Za-z0-9_./+-])"
)
_INLINE_MARKER_RE = re.compile(
    r"(\[(?:REDACTED:[a-z0-9_]+ len=\d+ sha256=[0-9a-f]{64}"
    r"|TRUNCATED len=\d+ sha256=[0-9a-f]{64})\])"
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _redacted_marker(kind: str, raw_text: str) -> str:
    return f"[REDACTED:{kind} len={len(raw_text)} sha256={_sha256_text(raw_text)}]"


def _truncated_marker(raw_text: str) -> str:
    return f"[TRUNCATED len={len(raw_text)} sha256={_sha256_text(raw_text)}]"


def _is_redaction_marker(value: Any) -> bool:
    return isinstance(value, str) and bool(_INLINE_MARKER_RE.fullmatch(value))


def _is_sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
    compact = normalized.replace("_", "")
    for token in _SENSITIVE_KEY_TOKENS:
        if token in normalized or token.replace("_", "") in compact:
            return True
    return False


def _looks_like_secret_blob(token: str) -> bool:
    has_digit = any(c.isdigit() for c in token)
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_symbol = any(c in "+/=" for c in token)
    if not has_digit:
        return False
    return (has_upper and has_lower) or has_symbol or len(token) >= 40


def _redact_segment(segment: str) -> str:
    cleaned = segment
    for kind, pattern in _SECRET_TEXT_PATTERNS:
        cleaned = pattern.sub(
            lambda m, k=kind: _redacted_marker(k, m.group(0)), cleaned
        )
    cleaned = _BASE64_PADDED_RE.sub(
        lambda m: _redacted_marker("base64_blob", m.group(0)), cleaned
    )
    cleaned = _BASE64_UNPADDED_RE.sub(
        lambda m: (
            _redacted_marker("base64_blob", m.group(0))
            if _looks_like_secret_blob(m.group(0))
            else m.group(0)
        ),
        cleaned,
    )
    return cleaned


def _redact_string(text: str, *, max_length: int) -> str:
    if _is_redaction_marker(text):
        return text
    if not _INLINE_MARKER_RE.search(text):
        if len(text) > max_length:
            # Store only length + SHA-256 for oversized values (zero raw substrings).
            return _truncated_marker(text)
        return _redact_segment(text)

    if len(_INLINE_MARKER_RE.sub("", text)) > max_length:
        return _truncated_marker(text)
    parts = _INLINE_MARKER_RE.split(text)
    return "".join(
        part if idx % 2 == 1 else _redact_segment(part)
        for idx, part in enumerate(parts)
    )


def redact(value: Any, *, max_length: int = DEFAULT_REDACT_MAX_LENGTH) -> Any:
    """Recursively mask sensitive keys, secret patterns, and oversized values (N7)."""
    if max_length <= 0:
        raise ValueError("max_length must be positive")
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(value)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        return f"[REDACTED:bytes len={len(raw_bytes)} sha256={digest}]"
    if isinstance(value, BaseException):
        exc_msg = _redact_string(str(value), max_length=max_length)
        return f"{type(value).__name__}: {exc_msg}" if exc_msg else type(value).__name__
    if isinstance(value, str):
        return _redact_string(value, max_length=max_length)
    if isinstance(value, Mapping):
        sanitized: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                if _is_redaction_marker(v):
                    sanitized[key_str] = v
                elif isinstance(v, (bytes, bytearray, memoryview)):
                    sanitized[key_str] = redact(v, max_length=max_length)
                else:
                    raw_repr = v if isinstance(v, str) else repr(v)
                    sanitized[key_str] = _redacted_marker("key", raw_repr)
            else:
                sanitized[key_str] = redact(v, max_length=max_length)
        return sanitized
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        capped = items[:50]
        redacted_items = [redact(item, max_length=max_length) for item in capped]
        if len(items) > 50:
            redacted_items.append(f"... (+{len(items) - 50} more items)")
        return (
            redacted_items
            if isinstance(value, (list, set, frozenset))
            else tuple(redacted_items)
        )
    return _redact_string(repr(value), max_length=max_length)


__all__ = [
    "AUDIT_SCHEMA_VERSION",
    "AuditEvent",
    "AuditEventType",
    "AuditWriteError",
    "DEFAULT_REDACT_MAX_LENGTH",
    "RedactionMode",
    "ScanFinding",
    "ScanResult",
    "SecurityEvent",
    "SecurityEventType",
    "ThreatLevel",
    "redact",
]
