"""F21: Zero-dependency ATS single-column 1-page DOCX/PDF exporter."""

from __future__ import annotations

import hashlib
import sqlite3
import textwrap
import threading
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

from openjarvis.career.faithfulness import verify_faithfulness
from openjarvis.career.jd_analyzer import extract_text_from_pdf_file
from openjarvis.career.master_resume import CandidateProfile, MasterResumeStore
from openjarvis.career.tailoring import TailoredResumeDraft
from openjarvis.core.paths import get_config_dir
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import get_kill_switch
from openjarvis.security.types import AuditEvent, AuditEventType

# Single-page ATS layout metrics for US Letter (612x792 pt) with 44pt margins.
_PAGE_WIDTH_PT = 612
_PAGE_HEIGHT_PT = 792
_MARGIN_X_PT = 44
_TOP_Y_PT = 752
_BOTTOM_MIN_PT = 40
_MAX_CHARS_PER_LINE = 94
_MAX_SINGLE_PAGE_LINES = 52


class PageLimitExceededError(ValueError):
    """Raised when resume content overflows single-page ATS fit budget."""


@dataclass(slots=True)
class ResumeVersion:
    """Immutable exported resume artifact record with SHA-256 verification."""

    version_id: str
    draft_id: str
    opportunity_id: str
    base_variant: str
    format: str
    file_path: str
    sha256_hash: str
    page_count: int = 1
    faithfulness_passed: bool = True
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version_id": self.version_id,
            "draft_id": self.draft_id,
            "opportunity_id": self.opportunity_id,
            "base_variant": self.base_variant,
            "format": self.format,
            "file_path": self.file_path,
            "sha256_hash": self.sha256_hash,
            "page_count": self.page_count,
            "faithfulness_passed": self.faithfulness_passed,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> ResumeVersion:
        return cls(
            version_id=str(row["version_id"]),
            draft_id=str(row["draft_id"]),
            opportunity_id=str(row["opportunity_id"] or ""),
            base_variant=str(row["base_variant"] or ""),
            format=str(row["format"]),
            file_path=str(row["file_path"]),
            sha256_hash=str(row["sha256_hash"]),
            page_count=int(row["page_count"] or 1),
            faithfulness_passed=bool(row["faithfulness_passed"]),
            created_at=str(row["created_at"] or ""),
        )


@dataclass(slots=True)
class ExportResult:
    """Exported DOCX/PDF immutable version bundle."""

    versions: List[ResumeVersion] = field(default_factory=list)
    faithfulness_summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "versions": [v.to_dict() for v in self.versions],
            "faithfulness_summary": self.faithfulness_summary,
        }


def _to_ascii_safe(text: str) -> str:
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2022": "*",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u00a0": " ",
    }
    out = str(text or "")
    for src, dst in replacements.items():
        out = out.replace(src, dst)
    return out.encode("ascii", errors="replace").decode("ascii")


def _pdf_escape(text: str) -> str:
    safe = _to_ascii_safe(text)
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_single_column_lines(
    profile: Optional[CandidateProfile],
    sections: Sequence[Dict[str, Any]],
    skills_list: Sequence[str],
    *,
    section_order: Optional[Sequence[str]] = None,
) -> List[Tuple[str, str]]:
    """Build ordered (style, text) single-column lines for ATS rendering."""
    lines: List[Tuple[str, str]] = []
    if profile is not None and profile.full_name:
        lines.append(("header", profile.full_name))
        contact_parts = [
            p
            for p in (
                profile.email,
                profile.phone,
                profile.address,
                profile.linkedin,
                profile.github,
            )
            if p and str(p).strip()
        ]
        if contact_parts:
            lines.append(("sub", " | ".join(contact_parts)))

    sec_aliases = {
        "projects": "project",
        "achievements": "achievement",
        "certifications": "certification",
        "experiences": "experience",
    }
    raw_order = list(
        section_order
        or ["education", "skills", "experience", "projects", "achievements"]
    )
    order: List[str] = []
    for raw_sec in raw_order:
        mapped = (
            "skills"
            if raw_sec.lower() == "skills"
            else sec_aliases.get(raw_sec.lower(), raw_sec.lower())
        )
        if mapped not in order:
            order.append(mapped)

    by_sec: Dict[str, List[Dict[str, Any]]] = {}
    for entry in sections:
        raw_k = str(entry.get("section") or entry.get("item_type") or "other").lower()
        sec_key = sec_aliases.get(raw_k, raw_k)
        by_sec.setdefault(sec_key, []).append(entry)
    for k in by_sec:
        if k not in order:
            order.append(k)

    for sec_key in order:
        if sec_key == "skills" and skills_list:
            lines.append(("section", "SKILLS"))
            wrapped_skills = textwrap.wrap(
                ", ".join(skills_list), width=_MAX_CHARS_PER_LINE
            )
            for w in wrapped_skills:
                lines.append(("body", w))
            continue

        entries = by_sec.get(sec_key, [])
        if not entries:
            continue
        lines.append(("section", sec_key.upper()))
        for entry in entries:
            title = str(entry.get("title") or "").strip()
            org = str(entry.get("organization") or "").strip()
            dates = " - ".join(
                d
                for d in (
                    str(entry.get("start_date") or "").strip(),
                    str(entry.get("end_date") or "").strip(),
                )
                if d
            )
            head_parts = [p for p in (title, org, dates) if p]
            if head_parts:
                lines.append(("item_head", " | ".join(head_parts)))
            for bul in entry.get("bullets") or []:
                b_txt = (
                    str(bul.get("text") or "")
                    if isinstance(bul, dict)
                    else str(bul or "")
                ).strip()
                if not b_txt:
                    continue
                for idx, w in enumerate(
                    textwrap.wrap(b_txt, width=_MAX_CHARS_PER_LINE - 2)
                ):
                    prefix = "* " if idx == 0 else "  "
                    lines.append(("body", f"{prefix}{w}"))
    return lines


def _validate_single_page_budget(lines: Sequence[Tuple[str, str]]) -> None:
    if len(lines) > _MAX_SINGLE_PAGE_LINES:
        raise PageLimitExceededError(
            f"Resume content requires {len(lines)} lines, exceeding strict "
            f"1-page ATS limit ({_MAX_SINGLE_PAGE_LINES} lines). Trim items or bullets."
        )
    y = _TOP_Y_PT
    for style, _txt in lines:
        step = 18 if style == "header" else (15 if style == "section" else 13)
        y -= step
    if y < _BOTTOM_MIN_PT:
        raise PageLimitExceededError(
            f"Resume overflows single letter page (y={y}pt < {_BOTTOM_MIN_PT}pt)."
        )


def _write_ats_docx(lines: Sequence[Tuple[str, str]], out_path: Path) -> None:
    """Write a clean, valid, single-column OpenXML .docx archive (0 tables)."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" '
        'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.'
        'wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        "<Relationships "
        'xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )
    paras: List[str] = []
    for style, raw_txt in lines:
        safe = xml_escape(_to_ascii_safe(raw_txt))
        bold_xml = "<w:b/>" if style in {"header", "section", "item_head"} else ""
        sz = "28" if style == "header" else ("22" if style == "section" else "20")
        rpr = f'<w:rPr>{bold_xml}<w:sz w:val="{sz}"/></w:rPr>'
        paras.append(
            f'<w:p><w:r>{rpr}<w:t xml:space="preserve">{safe}</w:t></w:r></w:p>'
        )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>" + "".join(paras) + '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
        '<w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720"/>'
        "</w:sectPr>"
        "</w:body></w:document>"
    )
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)


def _write_ats_pdf(lines: Sequence[Tuple[str, str]], out_path: Path) -> None:
    """Write a valid single-page PDF 1.4 with Helvetica Type1 text extraction."""
    stream_cmds: List[str] = ["BT"]
    y = _TOP_Y_PT
    for style, txt in lines:
        font = "/F2" if style in {"header", "section", "item_head"} else "/F1"
        size = 14 if style == "header" else (11 if style == "section" else 10)
        step = 18 if style == "header" else (15 if style == "section" else 13)
        escaped = _pdf_escape(txt)
        stream_cmds.append(f"{font} {size} Tf")
        stream_cmds.append(f"1 0 0 1 {_MARGIN_X_PT} {y} Tm")
        stream_cmds.append(f"({escaped}) Tj")
        y -= step
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1")

    objs: List[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            f"3 0 obj << /Type /Page /Parent 2 0 R "
            f"/MediaBox [0 0 {_PAGE_WIDTH_PT} {_PAGE_HEIGHT_PT}] "
            "/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> "
            "/Contents 6 0 R >> endobj\n"
        ).encode("latin-1"),
        (
            b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >> endobj\n"
        ),
        (
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
            b"/Encoding /WinAnsiEncoding >> endobj\n"
        ),
        (
            f"6 0 obj << /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream endobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: List[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n".encode("latin-1"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    out_path.write_bytes(bytes(out))


def extract_docx_plain_text(docx_path: Union[str, Path]) -> str:
    """Extract plain reading-order text from an ATS .docx archive."""
    with zipfile.ZipFile(docx_path, "r") as zf:
        xml_bytes = zf.read("word/document.xml")
    root = ET.fromstring(xml_bytes)
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    paras: List[str] = []
    for p in root.findall(".//w:p", ns):
        texts = [t.text or "" for t in p.findall(".//w:t", ns)]
        line = "".join(texts).strip()
        if line:
            paras.append(line)
    return "\n".join(paras)


def extract_resume_plain_text(path: Union[str, Path]) -> str:
    """Extract plain ATS text from either .docx or .pdf output."""
    p = Path(path)
    if p.suffix.lower() == ".docx":
        return extract_docx_plain_text(p)
    if p.suffix.lower() == ".pdf":
        return extract_text_from_pdf_file(p)
    raise ValueError(f"Unsupported resume format: {p.suffix}")


class ATSExporter:
    """Enforces N3 faithfulness + 1-page ATS fit + immutable ResumeVersion log."""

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
                CREATE TABLE IF NOT EXISTS resume_versions (
                    version_id TEXT PRIMARY KEY,
                    draft_id TEXT NOT NULL,
                    opportunity_id TEXT NOT NULL DEFAULT '',
                    base_variant TEXT NOT NULL DEFAULT '',
                    format TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    page_count INTEGER NOT NULL DEFAULT 1,
                    faithfulness_passed INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_not_killed(self) -> None:
        ks = self._kill_switch or get_kill_switch()
        if ks is not None and ks.is_engaged():
            raise SecurityBlockError("Kill switch engaged: resume export blocked.")

    def export_resume(
        self,
        draft: Union[TailoredResumeDraft, Dict[str, Any]],
        master_store: MasterResumeStore,
        output_dir: Union[str, Path],
        *,
        formats: Tuple[str, ...] = ("docx", "pdf"),
        opportunity_id: str = "",
        companion_texts: Optional[Sequence[Dict[str, Any]]] = None,
        actor: str = "user",
    ) -> ExportResult:
        """Verify N3 faithfulness, 1-page ATS fit, and write immutable files."""
        self._ensure_not_killed()
        if isinstance(draft, TailoredResumeDraft):
            draft_id = draft.id
            sections = draft.sections
            skills_list = draft.selected_skills
            base_variant = draft.base_variant
            opp_id = opportunity_id or draft.opportunity_id
            company_note_name = draft.company_note_company
        else:
            draft_id = str(draft.get("id") or f"drf_{uuid.uuid4().hex[:8]}")
            sections = list(draft.get("sections") or [])
            skills_list = list(draft.get("selected_skills") or [])
            base_variant = str(draft.get("base_variant") or "sde_fullstack")
            opp_id = opportunity_id or str(draft.get("opportunity_id") or "")
            company_note_name = str(draft.get("company_note_company") or "")

        # Mandatory independent N3 faithfulness check BEFORE writing any output!
        report = verify_faithfulness(
            sections,
            master_store,
            skills_list=skills_list,
            companion_texts=companion_texts,
            audit_logger=self._audit_logger,
            actor=actor,
            raise_on_failure=True,
        )

        profile = master_store.get_profile()
        co_note = (
            master_store.get_company_format_note(company_note_name)
            if company_note_name
            else None
        )
        lines = _build_single_column_lines(
            profile,
            sections,
            skills_list,
            section_order=co_note.section_order if co_note else None,
        )
        _validate_single_page_budget(lines)

        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        now_iso = datetime.now(timezone.utc).isoformat()
        versions: List[ResumeVersion] = []

        norm_formats = [str(f).strip().lower() for f in formats]
        for fmt in norm_formats:
            if fmt not in {"docx", "pdf"}:
                raise ValueError(f"Unsupported export format: {fmt!r}")

        for fmt in norm_formats:
            ver_id = f"rv_{uuid.uuid4().hex[:10]}"
            fname = f"resume_{base_variant}_{stamp}_{ver_id}.{fmt}"
            file_path = out_dir / fname
            if file_path.exists():
                raise FileExistsError(
                    f"Refusing to overwrite immutable version: {file_path}"
                )
            if fmt == "docx":
                _write_ats_docx(lines, file_path)
            else:
                _write_ats_pdf(lines, file_path)
            sha = hashlib.sha256(file_path.read_bytes()).hexdigest()
            ver = ResumeVersion(
                version_id=ver_id,
                draft_id=draft_id,
                opportunity_id=opp_id,
                base_variant=base_variant,
                format=fmt,
                file_path=str(file_path),
                sha256_hash=sha,
                page_count=1,
                faithfulness_passed=True,
                created_at=now_iso,
            )
            with self._lock:
                self._conn.execute(
                    """
                    INSERT INTO resume_versions (
                        version_id, draft_id, opportunity_id, base_variant,
                        format, file_path, sha256_hash, page_count,
                        faithfulness_passed, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ver.version_id,
                        ver.draft_id,
                        ver.opportunity_id,
                        ver.base_variant,
                        ver.format,
                        ver.file_path,
                        ver.sha256_hash,
                        ver.page_count,
                        1,
                        ver.created_at,
                    ),
                )
                self._conn.commit()
            versions.append(ver)

        if self._audit_logger is not None:
            self._audit_logger.log_audit(
                AuditEvent(
                    event_type=AuditEventType.TOOL_CALL_SUCCEEDED,
                    tool_name="ats_exporter",
                    action_type="export_resume",
                    target=draft_id,
                    outcome="exported",
                    reason=f"versions={','.join(v.version_id for v in versions)}",
                    actor=actor,
                )
            )
        return ExportResult(versions=versions, faithfulness_summary=report.summary)

    def list_versions(
        self,
        *,
        opportunity_id: Optional[str] = None,
        draft_id: Optional[str] = None,
    ) -> List[ResumeVersion]:
        sql = "SELECT * FROM resume_versions WHERE 1=1"
        params: List[Any] = []
        if opportunity_id:
            sql += " AND opportunity_id = ?"
            params.append(opportunity_id)
        if draft_id:
            sql += " AND draft_id = ?"
            params.append(draft_id)
        sql += " ORDER BY created_at DESC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [ResumeVersion.from_row(r) for r in rows]


__all__ = [
    "ATSExporter",
    "ExportResult",
    "PageLimitExceededError",
    "ResumeVersion",
    "extract_docx_plain_text",
    "extract_resume_plain_text",
]
