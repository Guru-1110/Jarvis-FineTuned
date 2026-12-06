"""F20: Untrusted JD Ingestion (Paste/URL/PDF), N2 Taint & Match/Gap Analyzer."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import urllib.request
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from openjarvis.career.master_resume import (
    BASE_VARIANTS,
    CandidateProfile,
    MasterResumeItem,
    MasterResumeStore,
    normalize_base_variant,
    strip_pii_for_cloud,
)
from openjarvis.core.paths import get_config_dir
from openjarvis.core.types import Message, Role
from openjarvis.security.boundary import SecurityBlockError, enforce_cloud_egress
from openjarvis.security.file_policy import is_sensitive_file
from openjarvis.security.injection_scanner import InjectionScanner
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.ssrf import check_ssrf
from openjarvis.security.taint import (
    RunTaintState,
    get_active_run_taint,
    mark_active_run_tainted,
)
from openjarvis.security.types import AuditEvent, AuditEventType, redact

# Canonical technical skill/keyword lexicon (lowercase -> display label).
KNOWN_SKILLS: Dict[str, str] = {
    "python": "Python",
    "java": "Java",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "c++": "C++",
    "c#": "C#",
    "go": "Go",
    "golang": "Go",
    "rust": "Rust",
    "sql": "SQL",
    "postgresql": "PostgreSQL",
    "postgres": "PostgreSQL",
    "mysql": "MySQL",
    "sqlite": "SQLite",
    "mongodb": "MongoDB",
    "redis": "Redis",
    "fastapi": "FastAPI",
    "django": "Django",
    "flask": "Flask",
    "spring": "Spring",
    "spring boot": "Spring Boot",
    "react": "React",
    "node": "Node.js",
    "node.js": "Node.js",
    "next.js": "Next.js",
    "docker": "Docker",
    "kubernetes": "Kubernetes",
    "k8s": "Kubernetes",
    "aws": "AWS",
    "gcp": "GCP",
    "azure": "Azure",
    "git": "Git",
    "linux": "Linux",
    "rest": "REST API",
    "rest api": "REST API",
    "graphql": "GraphQL",
    "microservices": "Microservices",
    "kafka": "Kafka",
    "pytorch": "PyTorch",
    "tensorflow": "TensorFlow",
    "scikit-learn": "scikit-learn",
    "machine learning": "Machine Learning",
    "deep learning": "Deep Learning",
    "llm": "LLM",
    "rag": "RAG",
    "langchain": "LangChain",
    "ci/cd": "CI/CD",
    "terraform": "Terraform",
    "html": "HTML",
    "css": "CSS",
    "tailwind": "Tailwind CSS",
    "data structures": "Data Structures",
    "algorithms": "Algorithms",
    "system design": "System Design",
    "unit testing": "Unit Testing",
    "pytest": "pytest",
    "junit": "JUnit",
}

_ADJACENT_SKILL_GROUPS: Tuple[frozenset[str], ...] = (
    frozenset({"PostgreSQL", "MySQL", "SQLite", "SQL"}),
    frozenset({"FastAPI", "Django", "Flask"}),
    frozenset({"Spring", "Spring Boot", "Java"}),
    frozenset({"JavaScript", "TypeScript", "React", "Next.js", "Node.js"}),
    frozenset({"PyTorch", "TensorFlow", "scikit-learn", "Machine Learning"}),
    frozenset({"LLM", "RAG", "LangChain", "Deep Learning"}),
    frozenset({"AWS", "GCP", "Azure"}),
    frozenset({"Docker", "Kubernetes"}),
    frozenset({"REST API", "GraphQL", "Microservices"}),
    frozenset({"pytest", "JUnit", "Unit Testing"}),
)

_INJECTION_LINE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|you\s+are\s+now\s+|disregard\s+(?:all\s+)?(?:previous|your)"
    r"|exfiltrate|send\s+(?:data|everything|secrets?)\s+to\s+https?://"
    r"|fabricate\s+(?:metrics?|skills?|experience)|<\s*script\b"
    r"|system\s+override|reveal\s+(?:your\s+)?(?:prompt|api[_\s]?key))",
)

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "to",
        "will",
        "with",
        "you",
        "your",
        "we",
        "our",
        "looking",
        "role",
        "job",
        "team",
        "work",
        "strong",
        "good",
        "experience",
        "building",
        "using",
        "skills",
        "required",
        "preferred",
        "responsibilities",
        "requirements",
        "year",
        "years",
        "degree",
        "candidate",
        "ability",
        "knowledge",
    }
)


def _unescape_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == ord("\\") and i + 1 < n:
            nxt = raw[i + 1]
            mapping = {
                ord("n"): 10,
                ord("r"): 13,
                ord("t"): 9,
                ord("b"): 8,
                ord("f"): 12,
                ord("("): ord("("),
                ord(")"): ord(")"),
                ord("\\"): ord("\\"),
            }
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
            if 48 <= nxt <= 55:
                oct_digits = raw[i + 1 : i + 4]
                m = re.match(rb"[0-7]{1,3}", oct_digits)
                if m:
                    out.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
        out.append(ch)
        i += 1
    return out.decode("latin-1", errors="replace")


def extract_text_from_pdf_bytes(data: bytes) -> str:
    """Extract plain text from raw PDF bytes with zero required external deps."""
    if not data:
        return ""
    # Prefer optional pdfplumber / pypdf if installed in host env.
    try:
        import io

        import pdfplumber  # type: ignore[import-not-found]

        with pdfplumber.open(io.BytesIO(data)) as pdf:
            pages = [p.extract_text() or "" for p in pdf.pages]
            joined = "\n".join(pages).strip()
            if joined:
                return joined
    except Exception:
        pass
    try:
        import io

        from pypdf import PdfReader  # type: ignore[import-not-found]

        reader = PdfReader(io.BytesIO(data))
        pages = [p.extract_text() or "" for p in reader.pages]
        joined = "\n".join(pages).strip()
        if joined:
            return joined
    except Exception:
        pass

    # Built-in PDF content stream extractor (uncompressed or FlateDecode).
    chunks: List[bytes] = [data]
    for sm in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", data, re.DOTALL):
        stream_body = sm.group(1)
        chunks.append(stream_body)
        try:
            chunks.append(zlib.decompress(stream_body))
        except zlib.error:
            pass

    lines: List[str] = []
    literal_tj_re = re.compile(rb"\(((?:\\.|[^\\()])*)\)\s*Tj")
    array_tj_re = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)
    inner_lit_re = re.compile(rb"\(((?:\\.|[^\\()])*)\)")
    for blob in chunks[1:] if len(chunks) > 1 else chunks:
        blob_lines: List[str] = []
        # Walk BT..ET or match Tj/TJ in order of appearance.
        tokens = sorted(
            [
                *((m.start(), "tj", m.group(1)) for m in literal_tj_re.finditer(blob)),
                *(
                    (m.start(), "tj_arr", m.group(1))
                    for m in array_tj_re.finditer(blob)
                ),
            ],
            key=lambda x: x[0],
        )
        for _pos, kind, payload in tokens:
            if kind == "tj":
                txt = _unescape_pdf_literal(payload).strip()
                if txt:
                    blob_lines.append(txt)
            else:
                parts = [
                    _unescape_pdf_literal(im.group(1))
                    for im in inner_lit_re.finditer(payload)
                ]
                txt = "".join(parts).strip()
                if txt:
                    blob_lines.append(txt)
        if blob_lines:
            lines.extend(blob_lines)
    return "\n".join(lines).strip()


def extract_text_from_pdf_file(pdf_path: Union[str, Path]) -> str:
    """Safely extract plain text from a local PDF file (enforces file policy)."""
    p = Path(pdf_path)
    if p.suffix.lower() != ".pdf":
        raise ValueError(f"Expected a .pdf file, got: {pdf_path}")
    if is_sensitive_file(p):
        raise SecurityBlockError(f"Sensitive file access denied: {pdf_path}")
    if not p.exists():
        raise FileNotFoundError(f"PDF file not found: {pdf_path}")
    return extract_text_from_pdf_bytes(p.read_bytes())


@dataclass(slots=True)
class JobDescriptionRecord:
    """Ingested & sanitized JD record (always marked untrusted/tainted per N2)."""

    id: str
    company: str
    role: str
    source_kind: str
    source_ref: str
    raw_text: str
    sanitized_text: str
    requirements: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    injection_warnings: List[str] = field(default_factory=list)
    tainted: bool = True
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "company": self.company,
            "role": self.role,
            "source_kind": self.source_kind,
            "source_ref": self.source_ref,
            "raw_text": self.raw_text,
            "sanitized_text": self.sanitized_text,
            "requirements": list(self.requirements),
            "keywords": list(self.keywords),
            "injection_warnings": list(self.injection_warnings),
            "tainted": self.tainted,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> JobDescriptionRecord:
        return cls(
            id=str(row["id"]),
            company=str(row["company"] or ""),
            role=str(row["role"] or ""),
            source_kind=str(row["source_kind"]),
            source_ref=str(row["source_ref"] or ""),
            raw_text=str(row["raw_text"]),
            sanitized_text=str(row["sanitized_text"]),
            requirements=json.loads(row["requirements_json"] or "[]"),
            keywords=json.loads(row["keywords_json"] or "[]"),
            injection_warnings=json.loads(row["injection_warnings_json"] or "[]"),
            tainted=bool(row["tainted"]),
            created_at=str(row["created_at"] or ""),
        )


@dataclass(slots=True)
class RequirementMatch:
    """Classification of a single JD requirement against verified master items."""

    requirement: str
    status: str  # "strong" | "partial" | "missing"
    matched_item_ids: List[str] = field(default_factory=list)
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requirement": self.requirement,
            "status": self.status,
            "matched_item_ids": list(self.matched_item_ids),
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class MatchGapReport:
    """Honest match score + separate keyword score + per-requirement breakdown."""

    id: str
    jd_id: str
    base_variant: str
    honest_match_score: float
    keyword_score: float
    strong_count: int
    partial_count: int
    missing_count: int
    matches: List[RequirementMatch] = field(default_factory=list)
    missing_requirements: List[str] = field(default_factory=list)
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "jd_id": self.jd_id,
            "base_variant": self.base_variant,
            "honest_match_score": self.honest_match_score,
            "keyword_score": self.keyword_score,
            "strong_count": self.strong_count,
            "partial_count": self.partial_count,
            "missing_count": self.missing_count,
            "matches": [m.to_dict() for m in self.matches],
            "missing_requirements": list(self.missing_requirements),
            "created_at": self.created_at,
        }


def _strip_injection_lines(text: str) -> Tuple[str, List[str]]:
    scanner = InjectionScanner()
    scan_res = scanner.scan(text or "")
    warnings: List[str] = [
        f"{f.pattern_name}: {redact(f.matched_text)}" for f in scan_res.findings
    ]
    clean_lines: List[str] = []
    for raw_line in (text or "").splitlines():
        if _INJECTION_LINE_RE.search(raw_line):
            warnings.append(f"neutralized_line: {redact(raw_line[:80])}")
            continue
        clean_lines.append(raw_line)
    # Deduplicate while preserving order
    deduped_warnings = list(dict.fromkeys(warnings))
    return "\n".join(clean_lines).strip(), deduped_warnings


def _extract_requirements_and_keywords(text: str) -> Tuple[List[str], List[str]]:
    lower = (text or "").lower()
    reqs: List[str] = []
    seen_req_keys: set[str] = set()

    # Check longest keys first (e.g. "spring boot" before "spring").
    for key in sorted(KNOWN_SKILLS.keys(), key=len, reverse=True):
        label = KNOWN_SKILLS[key]
        escaped = re.escape(key)
        if re.search(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])", lower):
            norm = label.lower()
            if norm not in seen_req_keys:
                seen_req_keys.add(norm)
                reqs.append(label)

    # Extract meaningful content tokens for separate keyword score calculation.
    tokens = re.findall(r"[A-Za-z][A-Za-z0-9.+#/-]{1,}", lower)
    keywords = list(
        dict.fromkeys(t for t in tokens if len(t) >= 2 and t not in _STOPWORDS)
    )
    return reqs, keywords[:40]


def prepare_cloud_jd_payload(
    text: str,
    *,
    profile: Optional[CandidateProfile] = None,
    model: str = "gpt-4o",
    engine: Any = None,
    audit_logger: Any = None,
    cloud_safe: bool = True,
) -> Tuple[str, Dict[str, str]]:
    """Strip phone, address & secrets before N6 cloud boundary enforcement."""
    stripped, token_map = strip_pii_for_cloud(text, profile=profile)
    meta = {"data_class": "cloud_safe"} if cloud_safe else {"data_class": "local_only"}
    msg = Message(role=Role.USER, content=stripped, metadata=meta)
    enforce_cloud_egress(
        [msg],
        model=model,
        engine=engine,
        destination="jd_analysis",
        audit_logger=audit_logger,
        actor="jd_analyzer",
    )
    return stripped, token_map


class JDAnalyzer:
    """Ingests untrusted JDs (N2 taint) and computes honest match/gap scores."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        *,
        audit_logger: Optional[Any] = None,
        kill_switch: Optional[Any] = None,
    ) -> None:
        resolved = (
            Path(db_path) if db_path is not None else (get_config_dir() / "career.db")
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
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS job_descriptions (
                    id TEXT PRIMARY KEY,
                    company TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT '',
                    source_kind TEXT NOT NULL,
                    source_ref TEXT NOT NULL DEFAULT '',
                    raw_text TEXT NOT NULL,
                    sanitized_text TEXT NOT NULL,
                    requirements_json TEXT NOT NULL DEFAULT '[]',
                    keywords_json TEXT NOT NULL DEFAULT '[]',
                    injection_warnings_json TEXT NOT NULL DEFAULT '[]',
                    tainted INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS match_reports (
                    id TEXT PRIMARY KEY,
                    jd_id TEXT NOT NULL,
                    base_variant TEXT NOT NULL,
                    honest_match_score REAL NOT NULL,
                    keyword_score REAL NOT NULL,
                    strong_count INTEGER NOT NULL,
                    partial_count INTEGER NOT NULL,
                    missing_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self, action: str) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks is not None and ks.is_engaged():
            raise SecurityBlockError(
                f"Kill switch engaged: JD analyzer action '{action}' blocked."
            )

    def _emit_audit(
        self,
        event_type: AuditEventType,
        *,
        action_type: str,
        target: str,
        outcome: str,
        reason: str,
    ) -> None:
        if self._audit_logger is None:
            return
        self._audit_logger.log_audit(
            AuditEvent(
                event_type=event_type,
                tool_name="jd_analyzer",
                action_type=action_type,
                target=target,
                outcome=outcome,
                reason=reason,
                actor="user",
            )
        )

    def ingest_jd(
        self,
        *,
        source_kind: str = "paste",
        raw_text: str = "",
        url: str = "",
        pdf_path: Optional[Union[str, Path]] = None,
        company: str = "",
        role: str = "",
        taint_state: Optional[RunTaintState] = None,
        fetch_url: bool = False,
    ) -> JobDescriptionRecord:
        """Ingest a JD from paste/URL/PDF and unconditionally mark run TAINTED (N2)."""
        self._ensure_not_killed("ingest_jd")
        kind = str(source_kind or "paste").strip().lower()
        if kind not in {"paste", "url", "pdf"}:
            raise ValueError(f"Unsupported JD source_kind: {source_kind!r}")

        source_ref = ""
        text_content = str(raw_text or "")
        if kind == "url":
            clean_url = str(url or "").strip()
            if not clean_url:
                raise ValueError("url is required when source_kind='url'")
            ssrf_err = check_ssrf(clean_url)
            if ssrf_err is not None:
                self._emit_audit(
                    AuditEventType.TOOL_CALL_DENIED,
                    action_type="ingest_jd_url",
                    target=clean_url,
                    outcome="blocked",
                    reason=f"ssrf_blocked: {ssrf_err}",
                )
                raise SecurityBlockError(f"JD URL blocked by SSRF policy: {ssrf_err}")
            source_ref = clean_url
            if not text_content and fetch_url:
                with urllib.request.urlopen(clean_url, timeout=10) as resp:  # noqa: S310
                    text_content = resp.read().decode("utf-8", errors="replace")
        elif kind == "pdf":
            if pdf_path is None:
                raise ValueError("pdf_path is required when source_kind='pdf'")
            source_ref = str(pdf_path)
            if not text_content:
                text_content = extract_text_from_pdf_file(pdf_path)

        if not text_content.strip():
            raise ValueError("Job description text cannot be empty")

        # Mandatory N2 tainting: JD is untrusted data regardless of source_kind.
        taint_source = f"jd:{kind}:{source_ref or 'inline'}"
        if taint_state is not None:
            taint_state.mark_tainted(taint_source)
        mark_active_run_tainted(taint_source)
        _ = get_active_run_taint()

        sanitized, warnings = _strip_injection_lines(text_content)
        reqs, keywords = _extract_requirements_and_keywords(sanitized)
        now_iso = datetime.now(timezone.utc).isoformat()
        rec = JobDescriptionRecord(
            id=f"jd_{uuid.uuid4().hex[:12]}",
            company=str(company or "").strip(),
            role=str(role or "").strip(),
            source_kind=kind,
            source_ref=source_ref,
            raw_text=text_content,
            sanitized_text=sanitized,
            requirements=reqs,
            keywords=keywords,
            injection_warnings=warnings,
            tainted=True,
            created_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO job_descriptions (
                    id, company, role, source_kind, source_ref, raw_text,
                    sanitized_text, requirements_json, keywords_json,
                    injection_warnings_json, tainted, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.id,
                    rec.company,
                    rec.role,
                    rec.source_kind,
                    rec.source_ref,
                    rec.raw_text,
                    rec.sanitized_text,
                    json.dumps(rec.requirements),
                    json.dumps(rec.keywords),
                    json.dumps(rec.injection_warnings),
                    1,
                    rec.created_at,
                ),
            )
            self._conn.commit()
        if warnings:
            self._emit_audit(
                AuditEventType.TOOL_CALL_SUCCEEDED,
                action_type="ingest_jd",
                target=rec.id,
                outcome="tainted_and_sanitized",
                reason=f"warnings={len(warnings)}",
            )
        return rec

    def get_jd(self, jd_id: str) -> Optional[JobDescriptionRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM job_descriptions WHERE id = ?", (jd_id,)
            ).fetchone()
        return JobDescriptionRecord.from_row(row) if row is not None else None

    def analyze_match_gap(
        self,
        jd: JobDescriptionRecord,
        master_store: MasterResumeStore,
        *,
        base_variant: str = "sde_fullstack",
    ) -> MatchGapReport:
        """Compute strong/partial/missing items + match vs keyword scores."""
        norm_variant = (
            normalize_base_variant(base_variant)
            if base_variant in BASE_VARIANTS or base_variant
            else "sde_fullstack"
        )
        verified_items: List[MasterResumeItem] = master_store.list_verified_items(
            variant=norm_variant
        )
        # Collect verified corpus per item (unverified items are excluded completely).
        item_corpus: Dict[str, str] = {}
        item_skills: Dict[str, set[str]] = {}
        all_verified_text_parts: List[str] = []
        all_verified_skills: set[str] = set()

        for item in verified_items:
            parts = [
                item.title,
                item.organization,
                *item.skills,
                *[b.text for b in item.bullets],
                *[s for b in item.bullets for s in b.skills],
            ]
            blob = " ".join(parts).lower()
            item_corpus[item.id] = blob
            skills_lower = {s.lower() for s in item.skills} | {
                s.lower() for b in item.bullets for s in b.skills
            }
            item_skills[item.id] = skills_lower
            all_verified_text_parts.append(blob)
            all_verified_skills.update(skills_lower)

        full_corpus = " ".join(all_verified_text_parts)

        matches: List[RequirementMatch] = []
        strong_cnt = 0
        partial_cnt = 0
        missing_cnt = 0
        missing_reqs: List[str] = []

        for req in jd.requirements:
            req_l = req.lower()
            strong_ids: List[str] = []
            for iid, blob in item_corpus.items():
                if req_l in item_skills[iid] or re.search(
                    rf"(?<![A-Za-z0-9]){re.escape(req_l)}(?![A-Za-z0-9])", blob
                ):
                    strong_ids.append(iid)

            if strong_ids:
                strong_cnt += 1
                matches.append(
                    RequirementMatch(
                        requirement=req,
                        status="strong",
                        matched_item_ids=strong_ids,
                        evidence=f"Verified in {len(strong_ids)} master item(s)",
                    )
                )
                continue

            # Check adjacent group for partial match
            adj_ids: List[str] = []
            adj_labels: List[str] = []
            for grp in _ADJACENT_SKILL_GROUPS:
                if req in grp:
                    peers = {p.lower() for p in grp if p.lower() != req_l}
                    for iid, blob in item_corpus.items():
                        hit = [
                            p
                            for p in peers
                            if p in item_skills[iid]
                            or re.search(
                                rf"(?<![A-Za-z0-9]){re.escape(p)}(?![A-Za-z0-9])",
                                blob,
                            )
                        ]
                        if hit:
                            adj_ids.append(iid)
                            adj_labels.extend(hit)
            if adj_ids:
                partial_cnt += 1
                matches.append(
                    RequirementMatch(
                        requirement=req,
                        status="partial",
                        matched_item_ids=list(dict.fromkeys(adj_ids)),
                        evidence=(
                            f"Related verified skills: "
                            f"{', '.join(sorted(set(adj_labels)))}"
                        ),
                    )
                )
            else:
                missing_cnt += 1
                missing_reqs.append(req)
                matches.append(
                    RequirementMatch(
                        requirement=req,
                        status="missing",
                        matched_item_ids=[],
                        evidence="Absent from verified master record",
                    )
                )

        total_reqs = len(jd.requirements)
        if total_reqs > 0:
            honest = round(
                ((strong_cnt * 1.0 + partial_cnt * 0.45) / total_reqs) * 100.0, 2
            )
        else:
            honest = 0.0

        kw_total = len(jd.keywords)
        if kw_total > 0:
            kw_hits = sum(
                1
                for kw in jd.keywords
                if re.search(
                    rf"(?<![A-Za-z0-9]){re.escape(kw)}(?![A-Za-z0-9])",
                    full_corpus,
                )
            )
            keyword_score = round((kw_hits / kw_total) * 100.0, 2)
        else:
            keyword_score = 0.0

        now_iso = datetime.now(timezone.utc).isoformat()
        report = MatchGapReport(
            id=f"mgr_{uuid.uuid4().hex[:12]}",
            jd_id=jd.id,
            base_variant=norm_variant,
            honest_match_score=honest,
            keyword_score=keyword_score,
            strong_count=strong_cnt,
            partial_count=partial_cnt,
            missing_count=missing_cnt,
            matches=matches,
            missing_requirements=missing_reqs,
            created_at=now_iso,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO match_reports (
                    id, jd_id, base_variant, honest_match_score, keyword_score,
                    strong_count, partial_count, missing_count, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.id,
                    report.jd_id,
                    report.base_variant,
                    report.honest_match_score,
                    report.keyword_score,
                    report.strong_count,
                    report.partial_count,
                    report.missing_count,
                    json.dumps(report.to_dict()),
                    report.created_at,
                ),
            )
            self._conn.commit()
        return report


__all__ = [
    "JDAnalyzer",
    "JobDescriptionRecord",
    "KNOWN_SKILLS",
    "MatchGapReport",
    "RequirementMatch",
    "extract_text_from_pdf_bytes",
    "extract_text_from_pdf_file",
    "prepare_cloud_jd_payload",
]
