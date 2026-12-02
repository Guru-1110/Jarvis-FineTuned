"""Audit logger — persist security & tool events to SQLite with Merkle hash chain."""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import threading
import uuid
from datetime import datetime, timezone
from enum import Enum
from functools import wraps
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from openjarvis.core.config import DEFAULT_CONFIG_DIR
from openjarvis.core.events import Event, EventBus, EventType
from openjarvis.security.types import (
    AUDIT_SCHEMA_VERSION,
    AuditEvent,
    AuditEventType,
    AuditWriteError,
    ScanFinding,
    SecurityEvent,
    SecurityEventType,
    ThreatLevel,
    redact,
)

DEFAULT_CHECKPOINT_INTERVAL = 10


def _db_locked(func):
    """Serialize access to an audit connection shared by worker threads."""

    @wraps(func)
    def wrapped(self, *args, **kwargs):
        with self._db_lock:
            return func(self, *args, **kwargs)

    return wrapped


def _merkle_root(hashes: List[str]) -> str:
    """Compute a deterministic binary SHA-256 Merkle root over leaf hashes."""
    if not hashes:
        return ""
    level = list(hashes)
    while len(level) > 1:
        next_level: List[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = f"{left}|{right}".encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


def _canonical_record_hash(record: Dict[str, Any]) -> str:
    """Hash a complete audit record serialized as canonical sorted JSON."""
    encoded = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AuditLogger:
    """Append-only SQLite audit log with Merkle hash chain and checkpoints.

    Parameters
    ----------
    db_path:
        Path to the SQLite database file.
    bus:
        Optional event bus — if provided, subscribes to security and audit events.
    checkpoint_interval:
        Create a Merkle root checkpoint automatically every *checkpoint_interval*
        records (``0`` disables automatic periodic checkpoints).
    """

    def __init__(
        self,
        db_path: Union[str, Path] = DEFAULT_CONFIG_DIR / "audit.db",
        bus: Optional[EventBus] = None,
        *,
        checkpoint_interval: int = DEFAULT_CHECKPOINT_INTERVAL,
    ) -> None:
        self._db_path = Path(db_path)
        from openjarvis.security.file_utils import secure_create

        secure_create(self._db_path)
        self._db_lock = threading.RLock()
        self._checkpoint_interval = max(0, int(checkpoint_interval))
        self._suppressed_legacy_events: Dict[tuple[str, str, str], int] = {}
        self._conn = sqlite3.connect(
            str(self._db_path), check_same_thread=False, timeout=30.0
        )
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                id                  INTEGER PRIMARY KEY,
                timestamp           REAL,
                event_type          TEXT,
                findings_json       TEXT,
                content_preview     TEXT,
                action_taken        TEXT,
                row_hash            TEXT DEFAULT '',
                prev_hash           TEXT DEFAULT '',
                seq                 INTEGER DEFAULT 0,
                event_id            TEXT DEFAULT '',
                utc_timestamp       TEXT DEFAULT '',
                tool_name           TEXT DEFAULT '',
                action_type         TEXT DEFAULT '',
                target              TEXT DEFAULT '',
                risk_tier           TEXT DEFAULT '',
                source_run          TEXT DEFAULT '',
                approval_id         TEXT DEFAULT '',
                action_hash         TEXT DEFAULT '',
                outcome             TEXT DEFAULT '',
                reason              TEXT DEFAULT '',
                error_code          TEXT DEFAULT '',
                params_summary_json TEXT DEFAULT '{}',
                actor               TEXT DEFAULT '',
                schema_version      TEXT DEFAULT '',
                chain_version       TEXT DEFAULT '2'
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_chain_state (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                event_count INTEGER NOT NULL DEFAULT 0,
                last_seq    INTEGER NOT NULL DEFAULT 0,
                tail_hash   TEXT NOT NULL DEFAULT ''
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_checkpoints (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                seq_end              INTEGER NOT NULL,
                event_count          INTEGER NOT NULL,
                tail_hash            TEXT NOT NULL,
                merkle_root          TEXT NOT NULL,
                prev_checkpoint_hash TEXT NOT NULL,
                checkpoint_hash      TEXT NOT NULL,
                created_at           TEXT NOT NULL
            )
            """
        )
        self._conn.commit()
        self._migrate_schema()

        if bus is not None:
            bus.subscribe(EventType.SECURITY_SCAN, self._on_event)
            bus.subscribe(EventType.SECURITY_ALERT, self._on_event)
            bus.subscribe(EventType.SECURITY_BLOCK, self._on_event)
            bus.subscribe(EventType.TOOL_CALL_END, self._on_tool_event)
            bus.subscribe(EventType.CAPABILITY_DENIED, self._on_tool_event)
            bus.subscribe(EventType.RATE_LIMITED, self._on_tool_event)
            bus.subscribe(EventType.AUDIT_EVENT, self._on_audit_event)

    @_db_locked
    def _migrate_schema(self) -> None:
        """Add F11 / Merkle columns if missing (idempotent schema migration)."""
        columns = {
            row[1]
            for row in self._conn.execute(
                "PRAGMA table_info(security_events)"
            ).fetchall()
        }
        migrations = (
            (
                "row_hash",
                "ALTER TABLE security_events ADD COLUMN row_hash TEXT DEFAULT ''",
            ),
            (
                "prev_hash",
                "ALTER TABLE security_events ADD COLUMN prev_hash TEXT DEFAULT ''",
            ),
            ("seq", "ALTER TABLE security_events ADD COLUMN seq INTEGER DEFAULT 0"),
            (
                "event_id",
                "ALTER TABLE security_events ADD COLUMN event_id TEXT DEFAULT ''",
            ),
            (
                "utc_timestamp",
                "ALTER TABLE security_events ADD COLUMN utc_timestamp TEXT DEFAULT ''",
            ),
            (
                "tool_name",
                "ALTER TABLE security_events ADD COLUMN tool_name TEXT DEFAULT ''",
            ),
            (
                "action_type",
                "ALTER TABLE security_events ADD COLUMN action_type TEXT DEFAULT ''",
            ),
            ("target", "ALTER TABLE security_events ADD COLUMN target TEXT DEFAULT ''"),
            (
                "risk_tier",
                "ALTER TABLE security_events ADD COLUMN risk_tier TEXT DEFAULT ''",
            ),
            (
                "source_run",
                "ALTER TABLE security_events ADD COLUMN source_run TEXT DEFAULT ''",
            ),
            (
                "approval_id",
                "ALTER TABLE security_events ADD COLUMN approval_id TEXT DEFAULT ''",
            ),
            (
                "action_hash",
                "ALTER TABLE security_events ADD COLUMN action_hash TEXT DEFAULT ''",
            ),
            (
                "outcome",
                "ALTER TABLE security_events ADD COLUMN outcome TEXT DEFAULT ''",
            ),
            ("reason", "ALTER TABLE security_events ADD COLUMN reason TEXT DEFAULT ''"),
            (
                "error_code",
                "ALTER TABLE security_events ADD COLUMN error_code TEXT DEFAULT ''",
            ),
            (
                "params_summary_json",
                "ALTER TABLE security_events "
                "ADD COLUMN params_summary_json TEXT DEFAULT '{}'",
            ),
            ("actor", "ALTER TABLE security_events ADD COLUMN actor TEXT DEFAULT ''"),
            (
                "schema_version",
                "ALTER TABLE security_events ADD COLUMN schema_version TEXT DEFAULT ''",
            ),
            (
                "chain_version",
                "ALTER TABLE security_events ADD COLUMN chain_version TEXT DEFAULT '1'",
            ),
        )
        for col, ddl in migrations:
            if col not in columns:
                self._conn.execute(ddl)

        state_row = self._conn.execute(
            "SELECT event_count, last_seq, tail_hash "
            "FROM audit_chain_state WHERE id = 1"
        ).fetchone()
        if state_row is None:
            existing = self._conn.execute(
                "SELECT id, row_hash, seq FROM security_events ORDER BY id"
            ).fetchall()
            if existing:
                for pos, (rid, _rhash, rseq) in enumerate(existing, start=1):
                    if not rseq:
                        self._conn.execute(
                            "UPDATE security_events SET seq = ? WHERE id = ?",
                            (pos, rid),
                        )
                last_hash = existing[-1][1] or ""
                self._conn.execute(
                    "INSERT INTO audit_chain_state "
                    "(id, event_count, last_seq, tail_hash) "
                    "VALUES (1, ?, ?, ?)",
                    (len(existing), len(existing), last_hash),
                )
        self._conn.commit()

    # -- public API ----------------------------------------------------------

    def _insert_row_locked(
        self,
        *,
        ts: float,
        etype: str,
        findings_json: str,
        content_preview: str,
        action_taken: str,
        event_id: str,
        utc_timestamp: str,
        tool_name: str,
        action_type: str,
        target: str,
        risk_tier: str,
        source_run: str,
        approval_id: str,
        action_hash: str,
        outcome: str,
        reason: str,
        error_code: str,
        params_summary_json: str,
        actor: str,
        schema_version: str,
    ) -> str:
        # Serialize writers across both threads and independent connections.
        # A deferred transaction would let two writers read the same tail
        # before either insert commits, breaking the Merkle chain.
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except Exception as exc:
            raise AuditWriteError(
                f"Failed to begin audit transaction: {redact(exc)}"
            ) from exc

        try:
            prev_hash = self.tail_hash()
            seq_row = self._conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM security_events"
            ).fetchone()
            row_count = int(seq_row[0]) if seq_row else 0
            max_seq = int(seq_row[1]) if seq_row else 0
            seq = max(row_count, max_seq) + 1

            hash_payload = {
                "action_hash": action_hash,
                "action_taken": action_taken,
                "action_type": action_type,
                "actor": actor,
                "approval_id": approval_id,
                "content_preview": content_preview,
                "error_code": error_code,
                "event_id": event_id,
                "event_type": etype,
                "findings_json": findings_json,
                "outcome": outcome,
                "params_summary_json": params_summary_json,
                "prev_hash": prev_hash,
                "reason": reason,
                "risk_tier": risk_tier,
                "schema_version": schema_version,
                "seq": seq,
                "source_run": source_run,
                "target": target,
                "timestamp": ts,
                "tool_name": tool_name,
                "utc_timestamp": utc_timestamp,
            }
            row_hash = _canonical_record_hash(hash_payload)

            self._conn.execute(
                """
                INSERT INTO security_events
                    (timestamp, event_type, findings_json, content_preview,
                     action_taken, row_hash, prev_hash, seq, event_id,
                     utc_timestamp, tool_name, action_type, target, risk_tier,
                     source_run, approval_id, action_hash, outcome, reason,
                     error_code, params_summary_json, actor, schema_version,
                     chain_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '2')
                """,
                (
                    ts,
                    etype,
                    findings_json,
                    content_preview,
                    action_taken,
                    row_hash,
                    prev_hash,
                    seq,
                    event_id,
                    utc_timestamp,
                    tool_name,
                    action_type,
                    target,
                    risk_tier,
                    source_run,
                    approval_id,
                    action_hash,
                    outcome,
                    reason,
                    error_code,
                    params_summary_json,
                    actor,
                    schema_version,
                ),
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO audit_chain_state "
                "(id, event_count, last_seq, tail_hash) VALUES (1, ?, ?, ?)",
                (row_count + 1, seq, row_hash),
            )
            if self._checkpoint_interval > 0 and seq % self._checkpoint_interval == 0:
                self._create_checkpoint_locked(seq, row_count + 1, row_hash)
            self._conn.commit()
            return prev_hash, row_hash
        except AuditWriteError:
            self._conn.rollback()
            raise
        except BaseException as exc:
            self._conn.rollback()
            raise AuditWriteError(
                f"Failed to write audit record: {redact(exc)}"
            ) from exc

    def _create_checkpoint_locked(
        self, seq_end: int, event_count: int, tail_hash: str
    ) -> Dict[str, Any]:
        rows = self._conn.execute(
            "SELECT row_hash FROM security_events ORDER BY id"
        ).fetchall()
        hashes = [r[0] or "" for r in rows]
        merkle = _merkle_root(hashes)
        prev_cp = self._conn.execute(
            "SELECT checkpoint_hash FROM audit_checkpoints ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_cp_hash = prev_cp[0] if prev_cp and prev_cp[0] else ""
        created_at = datetime.now(timezone.utc).isoformat()
        cp_hash = _canonical_record_hash(
            {
                "created_at": created_at,
                "event_count": event_count,
                "merkle_root": merkle,
                "prev_checkpoint_hash": prev_cp_hash,
                "seq_end": seq_end,
                "tail_hash": tail_hash,
            }
        )
        self._conn.execute(
            """
            INSERT INTO audit_checkpoints
                (seq_end, event_count, tail_hash, merkle_root,
                 prev_checkpoint_hash, checkpoint_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                seq_end,
                event_count,
                tail_hash,
                merkle,
                prev_cp_hash,
                cp_hash,
                created_at,
            ),
        )
        return {
            "seq_end": seq_end,
            "event_count": event_count,
            "tail_hash": tail_hash,
            "merkle_root": merkle,
            "prev_checkpoint_hash": prev_cp_hash,
            "checkpoint_hash": cp_hash,
            "created_at": created_at,
        }

    @_db_locked
    def create_checkpoint(self) -> Optional[Dict[str, Any]]:
        """Persist a Merkle root checkpoint covering all recorded events."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM security_events"
            ).fetchone()
            count = int(row[0]) if row else 0
            if count == 0:
                self._conn.rollback()
                return None
            max_seq = int(row[1]) if row else count
            tail = self.tail_hash()
            checkpoint = self._create_checkpoint_locked(max_seq, count, tail)
            self._conn.commit()
            return checkpoint
        except BaseException:
            self._conn.rollback()
            raise

    @_db_locked
    def list_checkpoints(self) -> List[Dict[str, Any]]:
        """Return all persisted Merkle root checkpoints."""
        rows = self._conn.execute(
            "SELECT id, seq_end, event_count, tail_hash, merkle_root, "
            "prev_checkpoint_hash, checkpoint_hash, created_at "
            "FROM audit_checkpoints ORDER BY id"
        ).fetchall()
        return [
            {
                "id": r[0],
                "seq_end": r[1],
                "event_count": r[2],
                "tail_hash": r[3],
                "merkle_root": r[4],
                "prev_checkpoint_hash": r[5],
                "checkpoint_hash": r[6],
                "created_at": r[7],
            }
            for r in rows
        ]

    @_db_locked
    def log(self, event: SecurityEvent) -> None:
        """Insert a SecurityEvent into the tamper-evident audit log."""
        findings_json = json.dumps(
            [
                {
                    "pattern_name": f.pattern_name,
                    "matched_text": redact(f.matched_text),
                    "threat_level": f.threat_level.value,
                    "start": f.start,
                    "end": f.end,
                    "description": f.description,
                }
                for f in event.findings
            ]
        )
        safe_preview = redact(event.content_preview)
        safe_action = redact(event.action_taken)
        utc_ts = datetime.fromtimestamp(event.timestamp, tz=timezone.utc).isoformat()
        self._insert_row_locked(
            ts=float(event.timestamp),
            etype=event.event_type.value,
            findings_json=findings_json,
            content_preview=safe_preview
            if isinstance(safe_preview, str)
            else str(safe_preview),
            action_taken=safe_action
            if isinstance(safe_action, str)
            else str(safe_action),
            event_id=uuid.uuid4().hex,
            utc_timestamp=utc_ts,
            tool_name="",
            action_type="",
            target="",
            risk_tier="",
            source_run="",
            approval_id="",
            action_hash="",
            outcome=safe_action if isinstance(safe_action, str) else "",
            reason="",
            error_code="",
            params_summary_json="{}",
            actor="",
            schema_version=AUDIT_SCHEMA_VERSION,
        )

    @_db_locked
    def log_audit(self, event: AuditEvent) -> AuditEvent:
        """Insert a versioned, redacted AuditEvent into the Merkle audit chain."""
        etype = (
            event.event_type.value
            if isinstance(event.event_type, Enum)
            else str(event.event_type)
        )
        event_id = event.event_id or uuid.uuid4().hex
        utc_ts = event.timestamp or datetime.now(timezone.utc).isoformat()
        try:
            parsed_dt = datetime.fromisoformat(utc_ts)
            if parsed_dt.tzinfo is None:
                parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
            epoch_ts = parsed_dt.timestamp()
        except ValueError:
            epoch_ts = datetime.now(timezone.utc).timestamp()
            utc_ts = datetime.fromtimestamp(epoch_ts, tz=timezone.utc).isoformat()

        safe_params = redact(event.params_summary or {})
        if not isinstance(safe_params, dict):
            safe_params = {"value": safe_params}
        safe_target = str(redact(event.target or ""))
        safe_reason = str(redact(event.reason or ""))
        safe_error = str(redact(event.error_code or ""))
        safe_actor = str(redact(event.actor or ""))
        action_type = event.action_type or event.tool_name
        schema_version = event.schema_version or AUDIT_SCHEMA_VERSION

        params_json = json.dumps(
            safe_params,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        preview_parts = []
        if event.tool_name or action_type:
            preview_parts.append(f"tool={event.tool_name or action_type}")
        if event.source_run:
            preview_parts.append(f"agent={event.source_run}")
        if event.outcome:
            preview_parts.append(f"outcome={event.outcome}")
        content_preview = " ".join(preview_parts)

        prev_hash, row_hash = self._insert_row_locked(
            ts=epoch_ts,
            etype=etype,
            findings_json="[]",
            content_preview=content_preview,
            action_taken=event.outcome or etype,
            event_id=event_id,
            utc_timestamp=utc_ts,
            tool_name=event.tool_name,
            action_type=action_type,
            target=safe_target,
            risk_tier=event.risk_tier,
            source_run=event.source_run,
            approval_id=event.approval_id,
            action_hash=event.action_hash,
            outcome=event.outcome,
            reason=safe_reason,
            error_code=safe_error,
            params_summary_json=params_json,
            actor=safe_actor,
            schema_version=schema_version,
        )
        return AuditEvent(
            event_type=event.event_type,
            event_id=event_id,
            timestamp=utc_ts,
            tool_name=event.tool_name,
            action_type=action_type,
            target=safe_target,
            risk_tier=event.risk_tier,
            source_run=event.source_run,
            approval_id=event.approval_id,
            action_hash=event.action_hash,
            outcome=event.outcome,
            reason=safe_reason,
            error_code=safe_error,
            params_summary=safe_params,
            actor=safe_actor,
            schema_version=schema_version,
            prev_hash=prev_hash,
            row_hash=row_hash,
        )

    @_db_locked
    def query(
        self,
        *,
        event_type: Optional[str] = None,
        since: Optional[float] = None,
        limit: int = 100,
    ) -> List[SecurityEvent]:
        """Query legacy-compatible SecurityEvent summaries with optional filters."""
        sql = (
            "SELECT timestamp, event_type, findings_json,"
            " content_preview, action_taken"
            " FROM security_events WHERE 1=1"
        )
        params: list = []

        if event_type is not None:
            sql += " AND event_type = ?"
            params.append(event_type)
        if since is not None:
            sql += " AND timestamp >= ?"
            params.append(since)

        sql += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        rows = self._conn.execute(sql, params).fetchall()
        events: List[SecurityEvent] = []
        valid_legacy_types = {e.value for e in SecurityEventType}
        for row in rows:
            ts, etype, findings_json, preview, action = row
            findings_raw = json.loads(findings_json) if findings_json else []
            findings = [
                ScanFinding(
                    pattern_name=f["pattern_name"],
                    matched_text=f["matched_text"],
                    threat_level=ThreatLevel(f["threat_level"]),
                    start=f["start"],
                    end=f["end"],
                    description=f.get("description", ""),
                )
                for f in findings_raw
            ]
            if etype in valid_legacy_types:
                sec_type = SecurityEventType(etype)
            elif (
                "denied" in etype
                or "failed" in etype
                or "rejected" in etype
                or "mismatch" in etype
                or "expired" in etype
                or "blocked" in etype
            ):
                sec_type = SecurityEventType.TOOL_BLOCKED
            else:
                sec_type = SecurityEventType.TOOL_EXECUTED
            events.append(
                SecurityEvent(
                    event_type=sec_type,
                    timestamp=ts,
                    findings=findings,
                    content_preview=preview or "",
                    action_taken=action or "",
                )
            )
        return events

    @_db_locked
    def get_audit_events(
        self,
        *,
        event_type: Optional[Union[AuditEventType, str]] = None,
        tool_name: Optional[str] = None,
        action_type: Optional[str] = None,
        source_run: Optional[str] = None,
        approval_id: Optional[str] = None,
        outcome: Optional[str] = None,
        since: Optional[Union[float, str]] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        """Query structured F11 AuditEvent records for UI/verification filters."""
        sql = (
            "SELECT event_id, utc_timestamp, timestamp, event_type, tool_name, "
            "action_type, target, risk_tier, source_run, approval_id, "
            "action_hash, outcome, reason, error_code, params_summary_json, "
            "actor, schema_version, prev_hash, row_hash "
            "FROM security_events WHERE 1=1"
        )
        params: list[Any] = []

        if event_type is not None:
            etype_val = (
                event_type.value if isinstance(event_type, Enum) else str(event_type)
            )
            sql += " AND event_type = ?"
            params.append(etype_val)
        if tool_name is not None:
            sql += " AND tool_name = ?"
            params.append(tool_name)
        if action_type is not None:
            sql += " AND action_type = ?"
            params.append(action_type)
        if source_run is not None:
            sql += " AND source_run = ?"
            params.append(source_run)
        if approval_id is not None:
            sql += " AND approval_id = ?"
            params.append(approval_id)
        if outcome is not None:
            sql += " AND outcome = ?"
            params.append(outcome)
        if since is not None:
            if isinstance(since, str):
                since_dt = datetime.fromisoformat(since)
                if since_dt.tzinfo is None:
                    since_dt = since_dt.replace(tzinfo=timezone.utc)
                since_ts = since_dt.timestamp()
            else:
                since_ts = float(since)
            sql += " AND timestamp >= ?"
            params.append(since_ts)

        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = self._conn.execute(sql, params).fetchall()
        audit_type_values = {e.value for e in AuditEventType}
        results: List[AuditEvent] = []
        for r in rows:
            (
                eid,
                utc_ts,
                ts,
                etype,
                tname,
                atype,
                target,
                tier,
                srun,
                aid,
                ahash,
                out,
                reason,
                ecode,
                pjson,
                actor,
                sversion,
                phash,
                rhash,
            ) = r
            resolved_etype: Union[AuditEventType, str] = (
                AuditEventType(etype)
                if etype in audit_type_values
                else str(etype or "")
            )
            resolved_ts = utc_ts or (
                datetime.fromtimestamp(float(ts or 0.0), tz=timezone.utc).isoformat()
            )
            try:
                parsed_params = json.loads(pjson) if pjson else {}
            except json.JSONDecodeError:
                parsed_params = {}
            results.append(
                AuditEvent(
                    event_type=resolved_etype,
                    event_id=eid or "",
                    timestamp=resolved_ts,
                    tool_name=tname or "",
                    action_type=atype or "",
                    target=target or "",
                    risk_tier=tier or "",
                    source_run=srun or "",
                    approval_id=aid or "",
                    action_hash=ahash or "",
                    outcome=out or "",
                    reason=reason or "",
                    error_code=ecode or "",
                    params_summary=parsed_params
                    if isinstance(parsed_params, dict)
                    else {},
                    actor=actor or "",
                    schema_version=sversion or AUDIT_SCHEMA_VERSION,
                    prev_hash=phash or "",
                    row_hash=rhash or "",
                )
            )
        return results

    @_db_locked
    def tail_hash(self) -> str:
        """Return the hash of the last row in the chain, or empty string."""
        row = self._conn.execute(
            "SELECT row_hash FROM security_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row[0] if row and row[0] else ""

    @_db_locked
    def verify_chain_details(self) -> Dict[str, Any]:
        """Verify linear chain, deletion/reorder/insert invariants, and checkpoints."""
        rows = self._conn.execute(
            "SELECT id, timestamp, event_type, findings_json, content_preview, "
            "action_taken, row_hash, prev_hash, seq, event_id, utc_timestamp, "
            "tool_name, action_type, target, risk_tier, source_run, approval_id, "
            "action_hash, outcome, reason, error_code, params_summary_json, "
            "actor, schema_version, chain_version "
            "FROM security_events ORDER BY id"
        ).fetchall()

        expected_prev = ""
        row_hashes: List[str] = []
        for idx, row in enumerate(rows):
            (
                rid,
                ts,
                etype,
                fj,
                preview,
                action,
                stored_hash,
                stored_prev,
                seq,
                eid,
                utc_ts,
                tname,
                atype,
                target,
                tier,
                srun,
                aid,
                ahash,
                out,
                reason,
                ecode,
                pjson,
                actor,
                sversion,
                cversion,
            ) = row

            if not stored_hash:
                return {
                    "valid": False,
                    "broken_index": idx,
                    "broken_row_id": rid,
                    "reason": "missing_row_hash",
                    "checked_count": len(rows),
                }
            if int(seq or 0) != idx + 1:
                return {
                    "valid": False,
                    "broken_index": idx,
                    "broken_row_id": rid,
                    "reason": "sequence_gap_or_reorder",
                    "checked_count": len(rows),
                }
            if (stored_prev or "") != expected_prev:
                return {
                    "valid": False,
                    "broken_index": idx,
                    "broken_row_id": rid,
                    "reason": "prev_hash_mismatch",
                    "checked_count": len(rows),
                }

            if cversion == "2":
                computed = _canonical_record_hash(
                    {
                        "action_hash": ahash or "",
                        "action_taken": action or "",
                        "action_type": atype or "",
                        "actor": actor or "",
                        "approval_id": aid or "",
                        "content_preview": preview or "",
                        "error_code": ecode or "",
                        "event_id": eid or "",
                        "event_type": etype or "",
                        "findings_json": fj or "[]",
                        "outcome": out or "",
                        "params_summary_json": pjson or "{}",
                        "prev_hash": stored_prev or "",
                        "reason": reason or "",
                        "risk_tier": tier or "",
                        "schema_version": sversion or "",
                        "seq": int(seq),
                        "source_run": srun or "",
                        "target": target or "",
                        "timestamp": ts,
                        "tool_name": tname or "",
                        "utc_timestamp": utc_ts or "",
                    }
                )
            else:
                hash_input = f"{stored_prev}|{ts}|{etype}|{fj}|{preview}|{action}"
                computed = hashlib.sha256(hash_input.encode()).hexdigest()

            if computed != stored_hash:
                return {
                    "valid": False,
                    "broken_index": idx,
                    "broken_row_id": rid,
                    "reason": "row_hash_mismatch",
                    "checked_count": len(rows),
                }
            expected_prev = stored_hash
            row_hashes.append(stored_hash)

        state_row = self._conn.execute(
            "SELECT event_count, last_seq, tail_hash "
            "FROM audit_chain_state WHERE id = 1"
        ).fetchone()
        if state_row is not None:
            state_count, _state_seq, state_tail = state_row
            if int(state_count) != len(rows) or (state_tail or "") != expected_prev:
                broken_idx = min(int(state_count), len(rows))
                return {
                    "valid": False,
                    "broken_index": broken_idx,
                    "broken_row_id": None,
                    "reason": "tail_truncation_or_extra_rows",
                    "checked_count": len(rows),
                }

        checkpoints = self.list_checkpoints()
        prev_cp_hash = ""
        for cp in checkpoints:
            cp_count = int(cp["event_count"])
            if cp_count > len(rows) or cp_count <= 0:
                return {
                    "valid": False,
                    "broken_index": len(rows),
                    "broken_row_id": None,
                    "reason": "checkpoint_truncated",
                    "checked_count": len(rows),
                }
            expected_merkle = _merkle_root(row_hashes[:cp_count])
            expected_tail = row_hashes[cp_count - 1]
            expected_cp_hash = _canonical_record_hash(
                {
                    "created_at": cp["created_at"],
                    "event_count": cp_count,
                    "merkle_root": expected_merkle,
                    "prev_checkpoint_hash": prev_cp_hash,
                    "seq_end": cp["seq_end"],
                    "tail_hash": expected_tail,
                }
            )
            if (
                cp["merkle_root"] != expected_merkle
                or cp["tail_hash"] != expected_tail
                or cp["prev_checkpoint_hash"] != prev_cp_hash
                or cp["checkpoint_hash"] != expected_cp_hash
            ):
                return {
                    "valid": False,
                    "broken_index": cp_count - 1,
                    "broken_row_id": rows[cp_count - 1][0],
                    "reason": "checkpoint_mismatch",
                    "checked_count": len(rows),
                }
            prev_cp_hash = cp["checkpoint_hash"]

        return {
            "valid": True,
            "broken_index": None,
            "broken_row_id": None,
            "reason": None,
            "checked_count": len(rows),
        }

    @_db_locked
    def verify_chain(self) -> Tuple[bool, Optional[int]]:
        """Verify Merkle hash chain integrity, returning (valid, broken_index)."""
        details = self.verify_chain_details()
        return bool(details["valid"]), details["broken_index"]

    @_db_locked
    def count(self) -> int:
        """Return the total number of logged security events."""
        row = self._conn.execute("SELECT COUNT(*) FROM security_events").fetchone()
        return row[0] if row else 0

    @_db_locked
    def close(self) -> None:
        """Close the SQLite connection."""
        self._conn.close()

    # -- EventBus handlers ---------------------------------------------------

    def _on_event(self, event: Event) -> None:
        """Handle a security scan/alert/block event from the EventBus."""
        data = event.data
        mapping = {
            EventType.SECURITY_SCAN: SecurityEventType.SECRET_DETECTED,
            EventType.SECURITY_ALERT: SecurityEventType.SECRET_DETECTED,
            EventType.SECURITY_BLOCK: SecurityEventType.SECRET_DETECTED,
        }
        event_type = mapping.get(event.event_type, SecurityEventType.SECRET_DETECTED)

        findings: List[ScanFinding] = []
        for f in data.get("findings", []):
            findings.append(
                ScanFinding(
                    pattern_name=f.get("pattern", ""),
                    matched_text="",
                    threat_level=ThreatLevel(f.get("threat", "low")),
                    start=0,
                    end=0,
                    description=f.get("description", ""),
                )
            )

        sec_event = SecurityEvent(
            event_type=event_type,
            timestamp=event.timestamp,
            findings=findings,
            content_preview=str(redact(data.get("content_preview", ""))),
            action_taken=str(redact(data.get("mode", ""))),
        )
        self.log(sec_event)

    def _record_suppressed_legacy(
        self, etype: str, tool_name: str, actor: str, error_code: str
    ) -> None:
        if etype in ("tool_call_succeeded", "tool_call_failed"):
            key = ("tool_call_end", tool_name, actor or "tool_executor")
        elif (
            etype in ("tool_call_denied", "capability_blocked")
            and error_code == "CapabilityDenied"
        ):
            key = ("capability_denied", tool_name, actor or "tool_executor")
        else:
            return
        self._suppressed_legacy_events[key] = (
            self._suppressed_legacy_events.get(key, 0) + 1
        )

    def _consume_suppressed_legacy(self, key: tuple[str, str, str]) -> bool:
        pending = self._suppressed_legacy_events.get(key, 0)
        if pending <= 0:
            return False
        if pending == 1:
            self._suppressed_legacy_events.pop(key, None)
        else:
            self._suppressed_legacy_events[key] = pending - 1
        return True

    @_db_locked
    def _on_tool_event(self, event: Event) -> None:
        """Handle legacy TOOL_CALL_END / CAPABILITY_DENIED / RATE_LIMITED events."""
        data = event.data
        if data.get("_audit_logged"):
            return
        if event.event_type == EventType.TOOL_CALL_END:
            actor_key = str(data.get("agent") or "") or "tool_executor"
            if self._consume_suppressed_legacy(
                ("tool_call_end", str(data.get("tool") or ""), actor_key)
            ):
                return
            success = bool(data.get("success"))
            sec_event = SecurityEvent(
                event_type=SecurityEventType.TOOL_EXECUTED,
                timestamp=event.timestamp,
                findings=[],
                content_preview=str(
                    redact(f"tool={data.get('tool', '')} agent={data.get('agent', '')}")
                ),
                action_taken="success" if success else "failure",
            )
        else:
            if event.event_type == EventType.CAPABILITY_DENIED:
                actor_key = str(data.get("agent_id") or "") or "tool_executor"
                if self._consume_suppressed_legacy(
                    ("capability_denied", str(data.get("tool") or ""), actor_key)
                ):
                    return
            sec_event = SecurityEvent(
                event_type=SecurityEventType.TOOL_BLOCKED,
                timestamp=event.timestamp,
                findings=[],
                content_preview=str(
                    redact(
                        f"tool={data.get('tool', '')} agent={data.get('agent_id', '')}"
                    )
                ),
                action_taken=event.event_type.value,
            )
        self.log(sec_event)

    @_db_locked
    def _on_audit_event(self, event: Event) -> None:
        """Persist redacted AUDIT_EVENT payloads published via EventBus."""
        data = event.data or {}
        event_id = str(data.get("event_id") or "")
        raw_etype = str(
            data.get("audit_event_type")
            or data.get("event_type")
            or "tool_call_started"
        )
        tool_name = str(data.get("tool_name") or "")
        actor = str(data.get("actor") or "")
        error_code = str(data.get("error_code") or "")
        if data.get("_audit_persisted") and event_id:
            existing = self._conn.execute(
                "SELECT 1 FROM security_events WHERE event_id = ? LIMIT 1",
                (event_id,),
            ).fetchone()
            if existing is not None:
                self._record_suppressed_legacy(raw_etype, tool_name, actor, error_code)
                return

        raw_params = data.get("params_summary") or {}
        if not isinstance(raw_params, dict):
            raw_params = {"value": raw_params}
        audit_ev = AuditEvent(
            event_type=raw_etype,
            event_id=event_id or uuid.uuid4().hex,
            timestamp=str(
                data.get("timestamp")
                or datetime.fromtimestamp(event.timestamp, tz=timezone.utc).isoformat()
            ),
            tool_name=tool_name,
            action_type=str(data.get("action_type") or ""),
            target=str(data.get("target") or ""),
            risk_tier=str(data.get("risk_tier") or ""),
            source_run=str(data.get("source_run") or ""),
            approval_id=str(data.get("approval_id") or ""),
            action_hash=str(data.get("action_hash") or ""),
            outcome=str(data.get("outcome") or ""),
            reason=str(data.get("reason") or ""),
            error_code=error_code,
            params_summary=raw_params,
            actor=actor,
            schema_version=str(data.get("schema_version") or AUDIT_SCHEMA_VERSION),
        )
        self.log_audit(audit_ev)
        self._record_suppressed_legacy(raw_etype, tool_name, actor, error_code)


_default_audit_logger: Optional[AuditLogger] = globals().get("_default_audit_logger")
_default_audit_lock = globals().get("_default_audit_lock") or threading.Lock()


def get_default_audit_logger(
    db_path: Optional[Union[str, Path]] = None,
    bus: Optional[EventBus] = None,
) -> AuditLogger:
    """Return a reload-safe module-level AuditLogger instance."""
    global _default_audit_logger
    with _default_audit_lock:
        if _default_audit_logger is None:
            _default_audit_logger = AuditLogger(
                db_path=db_path or (DEFAULT_CONFIG_DIR / "audit.db"),
                bus=bus,
            )
        return _default_audit_logger


def verify_audit_log(
    db_path: Union[str, Path] = DEFAULT_CONFIG_DIR / "audit.db",
) -> Tuple[bool, Optional[int]]:
    """Open *db_path*, verify its Merkle audit chain, and close cleanly."""
    logger_inst = AuditLogger(db_path=db_path)
    try:
        return logger_inst.verify_chain()
    finally:
        logger_inst.close()


def _main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify OpenJarvis Merkle audit log integrity."
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_CONFIG_DIR / "audit.db"),
        help="Path to audit SQLite database.",
    )
    args = parser.parse_args(argv)
    valid, broken_at = verify_audit_log(args.db)
    print(json.dumps({"valid": valid, "broken_index": broken_at}))
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(_main())


__all__ = [
    "AuditEvent",
    "AuditEventType",
    "AuditLogger",
    "AuditWriteError",
    "DEFAULT_CHECKPOINT_INTERVAL",
    "get_default_audit_logger",
    "redact",
    "verify_audit_log",
]
