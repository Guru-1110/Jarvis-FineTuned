"""SQLite pending-memory suggestion queue for N4 human-in-the-loop review."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from openjarvis.core.paths import get_config_dir

logger = logging.getLogger(__name__)

STATUS_PENDING = "pending"
STATUS_ACCEPTED = "accepted"
STATUS_EDITED = "edited"
STATUS_REJECTED = "rejected"
STATUS_EXPIRED = "expired"


def _default_pending_db_path() -> Path:
    return get_config_dir() / "pending_memories.db"


@dataclass(slots=True)
class PendingMemoryItem:
    """A staged external or tainted memory candidate awaiting user review."""

    id: str
    text: str
    source: str = ""
    source_type: str = "external"
    confidence: float = 1.0
    expires_at: Optional[float] = None
    confirmed_by: str = ""
    status: str = STATUS_PENDING
    target_kind: str = "fact"
    approval_id: str = ""
    metadata: Dict[str, Any] | None = None
    created_at: float = 0.0
    decided_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "text": self.text,
            "source": self.source,
            "source_type": self.source_type,
            "confidence": self.confidence,
            "expires_at": self.expires_at,
            "confirmed_by": self.confirmed_by,
            "status": self.status,
            "target_kind": self.target_kind,
            "approval_id": self.approval_id,
            "metadata": dict(self.metadata or {}),
            "created_at": self.created_at,
            "decided_at": self.decided_at,
        }


class PendingMemoryStore:
    """Thread-safe SQLite store for unconfirmed external/tainted memory proposals."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        audit_logger: Any = None,
        bus: Any = None,
    ) -> None:
        resolved = (
            Path(db_path).expanduser()
            if db_path is not None and str(db_path).strip()
            else _default_pending_db_path()
        )
        self._db_path = resolved
        self._audit_logger = audit_logger
        self._bus = bus
        self._lock = threading.RLock()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(resolved), check_same_thread=False, timeout=30.0
        )
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._create_tables()
        self._conn.commit()

    def _create_tables(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pending_memories (
                id TEXT PRIMARY KEY,
                text TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT '',
                source_type TEXT NOT NULL DEFAULT 'external',
                confidence REAL NOT NULL DEFAULT 1.0,
                expires_at REAL,
                confirmed_by TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                target_kind TEXT NOT NULL DEFAULT 'fact',
                approval_id TEXT NOT NULL DEFAULT '',
                metadata TEXT NOT NULL DEFAULT '{}',
                created_at REAL NOT NULL,
                decided_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_pending_status
                ON pending_memories(status, created_at);
            """
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @property
    def db_path(self) -> Path:
        return self._db_path

    @staticmethod
    def _from_row(row: tuple[Any, ...]) -> PendingMemoryItem:
        (
            item_id,
            text,
            source,
            source_type,
            confidence,
            expires_at,
            confirmed_by,
            status,
            target_kind,
            approval_id,
            meta_json,
            created_at,
            decided_at,
        ) = row
        try:
            meta = json.loads(meta_json) if meta_json else {}
            if not isinstance(meta, dict):
                meta = {}
        except (json.JSONDecodeError, ValueError):
            meta = {}
        return PendingMemoryItem(
            id=str(item_id),
            text=str(text),
            source=str(source or ""),
            source_type=str(source_type or "external"),
            confidence=float(confidence if confidence is not None else 1.0),
            expires_at=float(expires_at) if expires_at is not None else None,
            confirmed_by=str(confirmed_by or ""),
            status=str(status or STATUS_PENDING),
            target_kind=str(target_kind or "fact"),
            approval_id=str(approval_id or ""),
            metadata=meta,
            created_at=float(created_at or 0.0),
            decided_at=float(decided_at) if decided_at is not None else None,
        )

    def _emit_audit(
        self,
        event_type: Any,
        item: PendingMemoryItem,
        *,
        outcome: str,
        reason: str = "",
        error_code: str = "",
        actor: str = "",
        audit_logger: Any = None,
        bus: Any = None,
    ) -> None:
        from openjarvis.security.boundary import _resolve_audit_logger
        from openjarvis.security.types import AuditEvent, redact

        resolved_audit = _resolve_audit_logger(
            audit_logger if audit_logger is not None else self._audit_logger
        )
        resolved_bus = bus if bus is not None else self._bus
        ev = AuditEvent(
            event_type=event_type,
            tool_name="memory_review",
            action_type=f"memory_{outcome}",
            target=str(redact(item.source or item.id)),
            risk_tier="medium",
            approval_id=item.approval_id or item.id,
            outcome=outcome,
            reason=str(redact(reason)),
            error_code=str(redact(error_code)),
            params_summary=redact(
                {
                    "suggestion_id": item.id,
                    "source_type": item.source_type,
                    "target_kind": item.target_kind,
                    "status": item.status,
                    "text_preview": item.text[:120],
                }
            ),
            actor=str(redact(actor or item.confirmed_by or "user")),
        )
        persisted = False
        if resolved_audit is not None:
            try:
                resolved_audit.log_audit(ev)
                persisted = True
            except Exception as exc:
                logger.debug("Pending memory audit write failed: %s", exc)
        if resolved_bus is not None and hasattr(resolved_bus, "publish_audit_event"):
            try:
                resolved_bus.publish_audit_event(
                    {**ev.to_dict(), "_audit_persisted": persisted}
                )
            except Exception:
                pass

    def stage(
        self,
        text: str,
        *,
        source: str = "",
        source_type: str = "external",
        confidence: float = 1.0,
        expires_at: float | int | str | None = None,
        target_kind: str = "fact",
        approval_id: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        audit_logger: Any = None,
        bus: Any = None,
    ) -> PendingMemoryItem:
        """Stage a memory candidate without modifying trusted/primary memory."""
        from openjarvis.memory.store import parse_expires_at
        from openjarvis.security.types import AuditEventType

        clean_text = (text or "").strip()
        if not clean_text:
            raise ValueError("Pending memory text cannot be empty")
        exp_ts = parse_expires_at(expires_at)
        conf = max(0.0, min(1.0, float(confidence)))
        src = str(source or "")
        src_type = str(source_type or "external").strip() or "external"
        t_kind = str(target_kind or "fact").strip() or "fact"
        meta_json = json.dumps(dict(metadata or {}), ensure_ascii=False)
        now = time.time()

        with self._lock:
            existing_rows = self._conn.execute(
                "SELECT id, text, source, source_type, confidence, expires_at, "
                "confirmed_by, status, target_kind, approval_id, metadata, "
                "created_at, decided_at "
                "FROM pending_memories WHERE status = ? AND target_kind = ?",
                (STATUS_PENDING, t_kind),
            ).fetchall()
            lowered = clean_text.lower()
            for row in existing_rows:
                item = self._from_row(row)
                if item.text.lower() == lowered and item.source == src:
                    return item

            item_id = f"pm_{uuid.uuid4().hex[:12]}"
            self._conn.execute(
                """
                INSERT INTO pending_memories (
                    id, text, source, source_type, confidence, expires_at,
                    confirmed_by, status, target_kind, approval_id, metadata,
                    created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, NULL)
                """,
                (
                    item_id,
                    clean_text,
                    src,
                    src_type,
                    conf,
                    exp_ts,
                    STATUS_PENDING,
                    t_kind,
                    str(approval_id or ""),
                    meta_json,
                    now,
                ),
            )
            self._conn.commit()
            created = self.get(item_id)
            assert created is not None

        self._emit_audit(
            AuditEventType.APPROVAL_REQUESTED,
            created,
            outcome="pending_review",
            reason="N4: external/tainted memory staged pending user review",
            error_code="UntrustedMemoryPending",
            actor="memory_service",
            audit_logger=audit_logger,
            bus=bus,
        )
        return created

    def get(self, item_id: str) -> Optional[PendingMemoryItem]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, text, source, source_type, confidence, expires_at, "
                "confirmed_by, status, target_kind, approval_id, metadata, "
                "created_at, decided_at "
                "FROM pending_memories WHERE id = ?",
                (item_id,),
            ).fetchone()
            return self._from_row(row) if row else None

    def list_pending(
        self,
        *,
        include_expired: bool = False,
        status: Optional[str] = STATUS_PENDING,
        limit: int = 200,
    ) -> List[PendingMemoryItem]:
        now = time.time()
        with self._lock:
            clauses: List[str] = []
            params: List[Any] = []
            if status is not None:
                clauses.append("status = ?")
                params.append(status)
            if not include_expired:
                clauses.append("(expires_at IS NULL OR expires_at > ?)")
                params.append(now)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = self._conn.execute(
                f"SELECT id, text, source, source_type, confidence, expires_at, "
                f"confirmed_by, status, target_kind, approval_id, metadata, "
                f"created_at, decided_at FROM pending_memories {where} "
                f"ORDER BY created_at ASC LIMIT ?",
                (*params, max(1, int(limit))),
            ).fetchall()
            return [self._from_row(r) for r in rows]

    def _require_pending_locked(self, item_id: str) -> PendingMemoryItem:
        item = self.get(item_id)
        if item is None:
            raise KeyError(f"Pending memory suggestion not found: {item_id}")
        if item.status != STATUS_PENDING:
            raise ValueError(
                f"Pending memory '{item_id}' already decided (status={item.status})"
            )
        if item.expires_at is not None and time.time() >= item.expires_at:
            self._conn.execute(
                "UPDATE pending_memories SET status = ?, decided_at = ? WHERE id = ?",
                (STATUS_EXPIRED, time.time(), item_id),
            )
            self._conn.commit()
            raise ValueError(f"Pending memory '{item_id}' has expired")
        return item

    def accept(
        self,
        item_id: str,
        *,
        confirmed_by: str = "user",
        audit_logger: Any = None,
        bus: Any = None,
    ) -> PendingMemoryItem:
        from openjarvis.security.types import AuditEventType

        actor = str(confirmed_by or "user").strip() or "user"
        with self._lock:
            self._require_pending_locked(item_id)
            now = time.time()
            self._conn.execute(
                "UPDATE pending_memories SET status = ?, confirmed_by = ?, "
                "decided_at = ? WHERE id = ?",
                (STATUS_ACCEPTED, actor, now, item_id),
            )
            self._conn.commit()
            updated = self.get(item_id)
            assert updated is not None
        self._emit_audit(
            AuditEventType.APPROVAL_GRANTED,
            updated,
            outcome="accepted",
            reason="User accepted pending memory suggestion",
            actor=actor,
            audit_logger=audit_logger,
            bus=bus,
        )
        return updated

    def edit(
        self,
        item_id: str,
        new_text: str,
        *,
        confirmed_by: str = "user",
        expires_at: float | int | str | None | object = ...,
        audit_logger: Any = None,
        bus: Any = None,
    ) -> PendingMemoryItem:
        from openjarvis.memory.store import parse_expires_at
        from openjarvis.security.types import AuditEventType

        clean = (new_text or "").strip()
        if not clean:
            raise ValueError("Edited memory text cannot be empty")
        actor = str(confirmed_by or "user").strip() or "user"
        with self._lock:
            current = self._require_pending_locked(item_id)
            next_exp = (
                current.expires_at
                if expires_at is ...
                else parse_expires_at(expires_at)  # type: ignore[arg-type]
            )
            now = time.time()
            self._conn.execute(
                "UPDATE pending_memories SET text = ?, expires_at = ?, "
                "source_type = 'manual_review', status = ?, confirmed_by = ?, "
                "decided_at = ? WHERE id = ?",
                (clean, next_exp, STATUS_EDITED, actor, now, item_id),
            )
            self._conn.commit()
            updated = self.get(item_id)
            assert updated is not None
        self._emit_audit(
            AuditEventType.APPROVAL_GRANTED,
            updated,
            outcome="edited",
            reason="User edited and accepted pending memory suggestion",
            actor=actor,
            audit_logger=audit_logger,
            bus=bus,
        )
        return updated

    def reject(
        self,
        item_id: str,
        *,
        confirmed_by: str = "user",
        reason: str = "",
        audit_logger: Any = None,
        bus: Any = None,
    ) -> PendingMemoryItem:
        from openjarvis.security.types import AuditEventType

        actor = str(confirmed_by or "user").strip() or "user"
        with self._lock:
            self._require_pending_locked(item_id)
            now = time.time()
            self._conn.execute(
                "UPDATE pending_memories SET status = ?, confirmed_by = ?, "
                "decided_at = ? WHERE id = ?",
                (STATUS_REJECTED, actor, now, item_id),
            )
            self._conn.commit()
            updated = self.get(item_id)
            assert updated is not None
        self._emit_audit(
            AuditEventType.APPROVAL_DENIED,
            updated,
            outcome="rejected",
            reason=reason or "User rejected pending memory suggestion",
            actor=actor,
            audit_logger=audit_logger,
            bus=bus,
        )
        return updated

    def prune_expired(self, *, now: float | None = None) -> int:
        """Delete or expire items past *expires_at*, returning removed count."""
        cutoff = time.time() if now is None else float(now)
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM pending_memories "
                "WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (cutoff,),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)


__all__ = [
    "PendingMemoryItem",
    "PendingMemoryStore",
    "STATUS_ACCEPTED",
    "STATUS_EDITED",
    "STATUS_EXPIRED",
    "STATUS_PENDING",
    "STATUS_REJECTED",
]
