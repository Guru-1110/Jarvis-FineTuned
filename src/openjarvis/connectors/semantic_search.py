"""F28: Hybrid FTS5 + vector semantic search with N6/N7 classification enforcement."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from openjarvis.career.master_resume import CandidateProfile, strip_pii_for_cloud
from openjarvis.core.events import EventType, get_event_bus
from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError, enforce_cloud_egress
from openjarvis.security.kill_switch import KillSwitchEngagedError, get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

CLASS_LOCAL_ONLY = "local_only"
CLASS_RESTRICTED = "restricted"
CLASS_SHAREABLE = "shareable"
VALID_DATA_CLASSES: Tuple[str, ...] = (
    CLASS_LOCAL_ONLY,
    CLASS_RESTRICTED,
    CLASS_SHAREABLE,
)

_EMBED_DIMS = 128


def normalize_data_class(raw: Optional[str]) -> str:
    """Canonicalize 3-tier classification; fail closed to ``local_only``."""
    clean = str(raw or "").strip().lower()
    if clean in {"cloud_safe", "shareable"}:
        return CLASS_SHAREABLE
    if clean == CLASS_RESTRICTED:
        return CLASS_RESTRICTED
    return CLASS_LOCAL_ONLY


def embed_text_vector(text: str, dims: int = _EMBED_DIMS) -> List[float]:
    """Deterministic local feature-hashing embedding over word & char n-grams."""
    vec = [0.0] * dims
    tokens = re.findall(r"[a-z0-9_]+", str(text or "").lower())
    features: List[str] = list(tokens)
    for tok in tokens:
        if len(tok) >= 3:
            for idx in range(len(tok) - 2):
                features.append(f"bg:{tok[idx : idx + 3]}")
    if not features:
        return vec
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        raw_int = int.from_bytes(digest, "little")
        bucket = raw_int % dims
        sign = 1.0 if ((raw_int >> 11) & 1) == 0 else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


@dataclass(slots=True)
class SemanticSearchHit:
    """Single hybrid FTS5 + cosine vector match."""

    doc_id: str
    title: str
    content: str
    data_class: str
    source: str
    score: float
    bm25_score: float = 0.0
    vector_score: float = 0.0
    tags: List[str] = field(default_factory=list)
    redacted_for_cloud: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "title": self.title,
            "content": self.content,
            "data_class": self.data_class,
            "source": self.source,
            "score": round(self.score, 6),
            "bm25_score": round(self.bm25_score, 6),
            "vector_score": round(self.vector_score, 6),
            "tags": list(self.tags),
            "redacted_for_cloud": self.redacted_for_cloud,
        }


class PartitionedSemanticSearch:
    """Hybrid FTS5 + cosine vector search enforcing N6/N7 classification."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        audit_logger: Optional[Any] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        resolved = (
            Path(db_path)
            if db_path is not None
            else (get_config_dir() / "semantic_search.db")
        )
        self._db_path = resolved
        if str(resolved) != ":memory:":
            resolved.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(resolved), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if str(resolved) != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._audit_logger = audit_logger
        self._kill_switch = kill_switch
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS semantic_docs (
                    doc_id      TEXT PRIMARY KEY,
                    title       TEXT NOT NULL DEFAULT '',
                    content     TEXT NOT NULL,
                    data_class  TEXT NOT NULL DEFAULT 'local_only',
                    source      TEXT NOT NULL DEFAULT 'manual',
                    tags        TEXT NOT NULL DEFAULT '[]',
                    metadata    TEXT NOT NULL DEFAULT '{}',
                    embedding   TEXT NOT NULL DEFAULT '[]',
                    created_at  TEXT NOT NULL,
                    updated_at  TEXT NOT NULL
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS semantic_fts
                USING fts5(
                    title,
                    content,
                    content='semantic_docs',
                    content_rowid='rowid',
                    tokenize='porter unicode61'
                );
                CREATE TRIGGER IF NOT EXISTS semantic_ai AFTER INSERT ON semantic_docs
                BEGIN
                    INSERT INTO semantic_fts(rowid, title, content)
                    VALUES (new.rowid, new.title, new.content);
                END;
                CREATE TRIGGER IF NOT EXISTS semantic_ad AFTER DELETE ON semantic_docs
                BEGIN
                    INSERT INTO semantic_fts(semantic_fts, rowid, title, content)
                    VALUES ('delete', old.rowid, old.title, old.content);
                END;
                CREATE TRIGGER IF NOT EXISTS semantic_au AFTER UPDATE ON semantic_docs
                BEGIN
                    INSERT INTO semantic_fts(semantic_fts, rowid, title, content)
                    VALUES ('delete', old.rowid, old.title, old.content);
                    INSERT INTO semantic_fts(rowid, title, content)
                    VALUES (new.rowid, new.title, new.content);
                END;
                CREATE INDEX IF NOT EXISTS idx_sem_class
                    ON semantic_docs(data_class);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks.is_engaged():
            raise KillSwitchEngagedError(f"Blocked {action}: kill switch is active")

    def _emit_n6_block(
        self,
        *,
        doc_id: str,
        data_class: str,
        reason: str,
        actor: str,
    ) -> None:
        if self._audit_logger is not None:
            try:
                self._audit_logger.log_audit(
                    AuditEvent(
                        event_type=AuditEventType.TOOL_CALL_DENIED,
                        tool_name="semantic_search",
                        action_type="cloud_egress",
                        target=doc_id,
                        risk_tier="high",
                        outcome="blocked",
                        reason=reason,
                        error_code="DataBoundaryViolation",
                        params_summary={
                            "never_list": "N6",
                            "data_class": data_class,
                            "doc_id": doc_id,
                        },
                        actor=actor,
                    )
                )
            except Exception:
                pass
        try:
            get_event_bus().publish(
                EventType.SECURITY_ALERT,
                {
                    "source": "semantic_search_n6",
                    "never_list": "N6",
                    "doc_id": doc_id,
                    "data_class": data_class,
                    "reason": reason,
                },
            )
        except Exception:
            pass

    def index_document(
        self,
        content: str,
        *,
        doc_id: Optional[str] = None,
        title: str = "",
        data_class: str = CLASS_LOCAL_ONLY,
        source: str = "manual",
        tags: Optional[Sequence[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Index text into both FTS5 and normalized local vector columns."""
        self._ensure_not_killed("semantic_index")
        clean_content = str(content or "").strip()
        if not clean_content:
            raise ValueError("content must not be empty")
        resolved_id = str(doc_id or f"doc_{uuid.uuid4().hex[:12]}").strip()
        norm_class = normalize_data_class(data_class)
        emb = embed_text_vector(f"{title}\n{clean_content}")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO semantic_docs (
                    doc_id, title, content, data_class, source, tags,
                    metadata, embedding, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    title = excluded.title,
                    content = excluded.content,
                    data_class = excluded.data_class,
                    source = excluded.source,
                    tags = excluded.tags,
                    metadata = excluded.metadata,
                    embedding = excluded.embedding,
                    updated_at = excluded.updated_at
                """,
                (
                    resolved_id,
                    str(title or "").strip(),
                    clean_content,
                    norm_class,
                    str(source or "manual").strip(),
                    json.dumps(list(tags or [])),
                    json.dumps(dict(metadata or {})),
                    json.dumps(emb),
                    now_iso,
                    now_iso,
                ),
            )
            self._conn.commit()
        return {
            "doc_id": resolved_id,
            "title": str(title or "").strip(),
            "data_class": norm_class,
            "source": str(source or "manual").strip(),
            "dimensions": len(emb),
        }

    def get_document(self, doc_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM semantic_docs WHERE doc_id = ?",
                (str(doc_id or "").strip(),),
            ).fetchone()
        if row is None:
            return None
        return {
            "doc_id": str(row["doc_id"]),
            "title": str(row["title"]),
            "content": str(row["content"]),
            "data_class": str(row["data_class"]),
            "source": str(row["source"]),
            "tags": json.loads(row["tags"] or "[]"),
            "metadata": json.loads(row["metadata"] or "{}"),
        }

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        allowed_classes: Optional[Sequence[str]] = None,
        cloud_egress: bool = False,
        allow_redacted_restricted: bool = False,
        profile: Optional[CandidateProfile] = None,
        actor: str = "agent",
    ) -> List[SemanticSearchHit]:
        """Search indexed documents using hybrid FTS5 + cosine similarity.

        When ``cloud_egress=True``, ``local_only`` partitions are strictly
        blocked (explicit requests raise ``SecurityBlockError``; unfiltered calls
        exclude ``local_only`` rows), and ``restricted`` rows either raise or
        are stripped via ``strip_pii_for_cloud()`` before returning.
        """
        self._ensure_not_killed("semantic_search")
        clean_query = str(query or "").strip()
        if not clean_query:
            return []

        if allowed_classes is not None:
            req_classes = [normalize_data_class(c) for c in allowed_classes]
        elif cloud_egress:
            req_classes = [CLASS_SHAREABLE]
            if allow_redacted_restricted:
                req_classes.append(CLASS_RESTRICTED)
        else:
            req_classes = list(VALID_DATA_CLASSES)

        if cloud_egress and CLASS_LOCAL_ONLY in req_classes:
            self._emit_n6_block(
                doc_id="query_partition",
                data_class=CLASS_LOCAL_ONLY,
                reason="local_only_partition_blocked_from_cloud_egress",
                actor=actor,
            )
            raise SecurityBlockError(
                "N6 blocked cloud egress of local_only search partition."
            )
        if (
            cloud_egress
            and CLASS_RESTRICTED in req_classes
            and not allow_redacted_restricted
        ):
            self._emit_n6_block(
                doc_id="query_partition",
                data_class=CLASS_RESTRICTED,
                reason="restricted_partition_requires_redaction",
                actor=actor,
            )
            raise SecurityBlockError(
                "N6 blocked unredacted restricted partition from cloud egress."
            )

        terms = re.findall(r"[a-zA-Z0-9_]+", clean_query)
        fts_scores: Dict[str, float] = {}
        placeholders = ",".join("?" for _ in req_classes)
        with self._lock:
            if terms:
                fts_expr = " OR ".join(f'"{t}"' for t in terms)
                try:
                    fts_rows = self._conn.execute(
                        f"""
                        SELECT sd.doc_id, abs(bm25(semantic_fts)) AS bm_score
                        FROM semantic_fts
                        JOIN semantic_docs sd ON semantic_fts.rowid = sd.rowid
                        WHERE semantic_fts MATCH ?
                          AND sd.data_class IN ({placeholders})
                        """,
                        [fts_expr, *req_classes],
                    ).fetchall()
                    for r in fts_rows:
                        fts_scores[str(r["doc_id"])] = float(r["bm_score"])
                except sqlite3.OperationalError:
                    fts_scores = {}

            candidate_rows = self._conn.execute(
                f"SELECT * FROM semantic_docs WHERE data_class IN ({placeholders})",
                list(req_classes),
            ).fetchall()

        q_vec = embed_text_vector(clean_query)
        hits: List[SemanticSearchHit] = []
        for row in candidate_rows:
            doc_id = str(row["doc_id"])
            doc_vec = json.loads(row["embedding"] or "[]")
            vec_score = max(0.0, _cosine_similarity(q_vec, doc_vec))
            bm_raw = fts_scores.get(doc_id, 0.0)
            bm_norm = bm_raw / (1.0 + bm_raw) if bm_raw > 0.0 else 0.0
            combined = 0.55 * bm_norm + 0.45 * vec_score
            if combined <= 0.0:
                continue

            content = str(row["content"])
            data_cls = str(row["data_class"])
            redacted = False
            if cloud_egress and data_cls == CLASS_RESTRICTED:
                content, _ = strip_pii_for_cloud(content, profile=profile)
                redacted = True

            hits.append(
                SemanticSearchHit(
                    doc_id=doc_id,
                    title=str(row["title"]),
                    content=content,
                    data_class=data_cls,
                    source=str(row["source"]),
                    score=combined,
                    bm25_score=bm_norm,
                    vector_score=vec_score,
                    tags=json.loads(row["tags"] or "[]"),
                    redacted_for_cloud=redacted,
                )
            )

        hits.sort(key=lambda h: (-h.score, h.doc_id))
        return hits[: max(1, int(top_k))]

    def prepare_cloud_messages(
        self,
        doc_ids: Sequence[str],
        *,
        engine: Any = None,
        model: str = "",
        is_cloud_target: bool = True,
        allow_redacted_restricted: bool = True,
        profile: Optional[CandidateProfile] = None,
        actor: str = "agent",
    ) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        """Prepare retrieved docs for cloud inference while enforcing N6/N7."""
        self._ensure_not_killed("prepare_cloud_messages")
        messages: List[Dict[str, Any]] = []
        merged_tokens: Dict[str, str] = {}
        for did in doc_ids:
            doc = self.get_document(did)
            if doc is None:
                raise KeyError(f"Unknown document id: {did}")
            cls = doc["data_class"]
            if cls == CLASS_LOCAL_ONLY:
                self._emit_n6_block(
                    doc_id=did,
                    data_class=cls,
                    reason="local_only_document_blocked_from_cloud",
                    actor=actor,
                )
                # Pass raw local_only tag directly into runtime N6 choke point.
                enforce_cloud_egress(
                    [
                        {
                            "role": "user",
                            "content": doc["content"],
                            "metadata": {"data_class": CLASS_LOCAL_ONLY},
                        }
                    ],
                    model=model,
                    engine=engine,
                    destination="semantic_search",
                    is_cloud_target=is_cloud_target,
                    audit_logger=self._audit_logger,
                    actor=actor,
                )
                raise SecurityBlockError(
                    f"Document {did!r} is local_only and blocked from cloud egress."
                )
            text = doc["content"]
            if cls == CLASS_RESTRICTED:
                if not allow_redacted_restricted:
                    self._emit_n6_block(
                        doc_id=did,
                        data_class=cls,
                        reason="restricted_document_requires_redaction",
                        actor=actor,
                    )
                    raise SecurityBlockError(
                        f"Restricted document {did!r} requires redaction opt-in."
                    )
                text, tmap = strip_pii_for_cloud(text, profile=profile)
                merged_tokens.update(tmap)
            messages.append(
                {
                    "role": "user",
                    "content": text,
                    "metadata": {"data_class": "cloud_safe", "doc_id": did},
                }
            )

        enforce_cloud_egress(
            messages,
            model=model,
            engine=engine,
            destination="semantic_search",
            is_cloud_target=is_cloud_target,
            audit_logger=self._audit_logger,
            actor=actor,
        )
        return messages, merged_tokens
