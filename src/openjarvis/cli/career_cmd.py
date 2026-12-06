"""``jarvis career`` — F19–F21 Career tracker, master resume & tailoring CLI."""

from __future__ import annotations

import json
from typing import Dict, List, Optional

import click
from rich.console import Console
from rich.table import Table

from openjarvis.career.defense import DefenseRequiredError, DefenseStore
from openjarvis.career.exporter import ATSExporter, PageLimitExceededError
from openjarvis.career.faithfulness import FaithfulnessViolationError
from openjarvis.career.jd_analyzer import JDAnalyzer
from openjarvis.career.master_resume import BASE_VARIANTS, MasterResumeStore
from openjarvis.career.prep_kits import PrepKitStore, render_one_page_markdown
from openjarvis.career.programs import ProgramTrackerStore, build_weekly_review
from openjarvis.career.tailoring import TailoringEngine
from openjarvis.career.tracker import PIPELINE_STAGES, CareerTrackerStore
from openjarvis.learning.dsa_engine import DSAEngine
from openjarvis.security.boundary import SecurityBlockError


def _open_tracker() -> CareerTrackerStore:
    return CareerTrackerStore()


def _open_master() -> MasterResumeStore:
    return MasterResumeStore()


def _open_jd_analyzer() -> JDAnalyzer:
    return JDAnalyzer()


def _open_defense() -> DefenseStore:
    return DefenseStore()


def _open_prep_kits() -> PrepKitStore:
    return PrepKitStore()


def _open_dsa() -> DSAEngine:
    return DSAEngine()


def _open_programs() -> ProgramTrackerStore:
    return ProgramTrackerStore()


def _open_tailoring() -> TailoringEngine:
    return TailoringEngine()


def _open_exporter() -> ATSExporter:
    return ATSExporter()


@click.group()
def career() -> None:
    """Career tracker, master resume, JD analysis & truthful tailoring."""


@career.command("add")
@click.argument("company")
@click.argument("role")
@click.option("--location", default="")
@click.option("--eligibility", default="")
@click.option("--grad-year", type=int, default=None)
@click.option("--deadline", "deadline_at", default=None)
@click.option("--link", default="")
@click.option("--source", default="manual")
@click.option(
    "--status",
    default="Discovered",
    type=click.Choice(PIPELINE_STAGES, case_sensitive=False),
)
@click.option("--notes", default="")
@click.option("--confirm-applied", is_flag=True, default=False)
def career_add(
    company: str,
    role: str,
    location: str,
    eligibility: str,
    grad_year: Optional[int],
    deadline_at: Optional[str],
    link: str,
    source: str,
    status: str,
    notes: str,
    confirm_applied: bool,
) -> None:
    """Track a new opportunity and auto-schedule deadline reminders."""
    console = Console()
    store = _open_tracker()
    try:
        opp = store.create_opportunity(
            company,
            role,
            location=location,
            eligibility=eligibility,
            graduation_year=grad_year,
            deadline_at=deadline_at,
            link=link,
            source=source,
            status=status,
            notes=notes,
            actor="user",
            user_confirmed=confirm_applied,
        )
        console.print(
            f"[green]Added {opp.id}:[/green] {opp.company} — {opp.role} [{opp.status}]"
        )
        if opp.duplicate_warnings:
            for w in opp.duplicate_warnings:
                console.print(
                    f"[yellow]Duplicate warning ({w['reason']}):[/yellow] "
                    f"matches {w['existing_id']}"
                )
    except SecurityBlockError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("list")
@click.option("--status", default=None)
@click.option("--json-output", "as_json", is_flag=True, default=False)
def career_list(status: Optional[str], as_json: bool) -> None:
    """List tracked opportunities."""
    console = Console()
    store = _open_tracker()
    try:
        opps = store.list_opportunities(status=status)
        if as_json:
            click.echo(json.dumps([o.to_dict() for o in opps], indent=2))
            return
        table = Table(title="Tracked Opportunities")
        table.add_column("ID")
        table.add_column("Company")
        table.add_column("Role")
        table.add_column("Status")
        table.add_column("Deadline")
        for o in opps:
            table.add_row(o.id, o.company, o.role, o.status, o.deadline_at or "-")
        console.print(table)
    finally:
        store.close()


@career.command("search")
@click.argument("query")
def career_search(query: str) -> None:
    """Search opportunities using FTS5."""
    store = _open_tracker()
    try:
        opps = store.search_opportunities(query)
        click.echo(json.dumps([o.to_dict() for o in opps], indent=2))
    finally:
        store.close()


@career.command("status")
@click.argument("opp_id")
@click.argument("new_status", type=click.Choice(PIPELINE_STAGES, case_sensitive=False))
@click.option(
    "--confirm-applied",
    is_flag=True,
    default=False,
    help="Required explicit confirmation when marking status as Applied.",
)
@click.option("--notes", default=None)
def career_status(
    opp_id: str, new_status: str, confirm_applied: bool, notes: Optional[str]
) -> None:
    """Transition an opportunity pipeline status."""
    console = Console()
    store = _open_tracker()
    try:
        opp = store.transition_status(
            opp_id,
            new_status,
            actor="user",
            user_confirmed=confirm_applied,
            notes=notes,
        )
        console.print(f"[green]{opp.id} -> {opp.status}[/green]")
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("add-round")
@click.argument("opp_id")
@click.argument("round_name")
@click.option("--at", "scheduled_at", default=None)
@click.option("--mode", default="online")
@click.option("--section", "sections", multiple=True)
@click.option("--syllabus", "syllabus_link", default="")
@click.option("--notes", default="")
def career_add_round(
    opp_id: str,
    round_name: str,
    scheduled_at: Optional[str],
    mode: str,
    sections: tuple[str, ...],
    syllabus_link: str,
    notes: str,
) -> None:
    """Add an assessment or interview round to an opportunity."""
    console = Console()
    store = _open_tracker()
    try:
        sec_list: List[str] = list(sections)
        rnd = store.add_test_round(
            opp_id,
            round_name,
            scheduled_at=scheduled_at,
            mode=mode,
            sections=sec_list,
            syllabus_link=syllabus_link,
            notes=notes,
        )
        console.print(
            f"[green]Added round {rnd.id}:[/green] {rnd.round_name} ({rnd.mode}) "
            f"sections={','.join(rnd.sections) or '-'}"
        )
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("rounds")
@click.argument("opp_id", required=False)
def career_rounds(opp_id: Optional[str]) -> None:
    """List scheduled test/interview rounds."""
    store = _open_tracker()
    try:
        items = store.list_test_rounds(opportunity_id=opp_id)
        click.echo(json.dumps([r.to_dict() for r in items], indent=2))
    finally:
        store.close()


@career.command("master-profile")
@click.option("--name", required=True)
@click.option("--email", default="")
@click.option("--phone", default="")
@click.option("--address", default="")
@click.option("--grad-year", type=int, default=None)
@click.option("--cgpa", default="")
def career_master_profile(
    name: str,
    email: str,
    phone: str,
    address: str,
    grad_year: Optional[int],
    cgpa: str,
) -> None:
    """Set verified candidate profile contact & academic metadata."""
    master = _open_master()
    try:
        prof = master.set_profile(
            full_name=name,
            email=email,
            phone=phone,
            address=address,
            graduation_year=grad_year,
            cgpa=cgpa,
        )
        click.echo(json.dumps(prof.to_dict(), indent=2))
    finally:
        master.close()


@career.command("master-add")
@click.argument("item_type")
@click.argument("title")
@click.option("--org", "organization", default="")
@click.option("--start", "start_date", default="")
@click.option("--end", "end_date", default="")
@click.option("--skills", default="")
@click.option(
    "--variant",
    "variants",
    multiple=True,
    type=click.Choice(BASE_VARIANTS, case_sensitive=False),
)
@click.option("--bullet", "bullets", multiple=True)
def career_master_add(
    item_type: str,
    title: str,
    organization: str,
    start_date: str,
    end_date: str,
    skills: str,
    variants: tuple[str, ...],
    bullets: tuple[str, ...],
) -> None:
    """Add a user-verified item to the Master Resume repository."""
    master = _open_master()
    try:
        skill_list = [s.strip() for s in skills.split(",") if s.strip()]
        item = master.add_item(
            item_type,
            title,
            organization=organization,
            start_date=start_date,
            end_date=end_date,
            skills=skill_list,
            base_variants=list(variants) or list(BASE_VARIANTS),
            bullets=list(bullets),
            actor="user",
            user_confirmed=True,
        )
        click.echo(json.dumps(item.to_dict(), indent=2))
    finally:
        master.close()


@career.command("master-list")
@click.option("--variant", default=None)
def career_master_list(variant: Optional[str]) -> None:
    """List verified Master Resume items."""
    master = _open_master()
    try:
        items = master.list_verified_items(variant=variant)
        click.echo(json.dumps([i.to_dict() for i in items], indent=2))
    finally:
        master.close()


@career.command("jd-analyze")
@click.option("--text", "raw_text", default="")
@click.option("--pdf", "pdf_path", default=None)
@click.option("--url", default="")
@click.option("--variant", default="sde_fullstack")
def career_jd_analyze(
    raw_text: str, pdf_path: Optional[str], url: str, variant: str
) -> None:
    """Ingest an untrusted JD and output match/gap scores."""
    kind = "pdf" if pdf_path else ("url" if url else "paste")
    analyzer = _open_jd_analyzer()
    master = _open_master()
    try:
        jd = analyzer.ingest_jd(
            source_kind=kind, raw_text=raw_text, url=url, pdf_path=pdf_path
        )
        report = analyzer.analyze_match_gap(jd, master, base_variant=variant)
        payload = {"jd": jd.to_dict(), "report": report.to_dict()}
        click.echo(json.dumps(payload, indent=2))
    except (FileNotFoundError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        analyzer.close()
        master.close()


@career.command("tailor")
@click.argument("jd_id")
@click.option("--variant", default="sde_fullstack")
@click.option("--opp-id", default="")
def career_tailor(jd_id: str, variant: str, opp_id: str) -> None:
    """Create a truthful tailored resume draft anchored to verified master items."""
    analyzer = _open_jd_analyzer()
    master = _open_master()
    engine = _open_tailoring()
    try:
        jd = analyzer.get_jd(jd_id)
        if jd is None:
            raise click.ClickException(f"JD not found: {jd_id}")
        draft = engine.create_tailored_draft(
            master, jd, base_variant=variant, opportunity_id=opp_id
        )
        click.echo(json.dumps(draft.to_dict(), indent=2))
    except (SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        analyzer.close()
        master.close()
        engine.close()


@career.command("export")
@click.argument("draft_id")
@click.option("--out-dir", required=True)
@click.option("--opp-id", default="")
@click.option("--format", "formats", multiple=True, default=("docx", "pdf"))
def career_export(
    draft_id: str, out_dir: str, opp_id: str, formats: tuple[str, ...]
) -> None:
    """Export ATS single-column 1-page DOCX/PDF after N3 faithfulness check."""
    engine = _open_tailoring()
    master = _open_master()
    exporter = _open_exporter()
    try:
        draft = engine.get_draft(draft_id)
        if draft is None:
            raise click.ClickException(f"Draft not found: {draft_id}")
        res = exporter.export_resume(
            draft,
            master,
            out_dir,
            formats=formats or ("docx", "pdf"),
            opportunity_id=opp_id,
        )
        click.echo(json.dumps(res.to_dict(), indent=2))
    except (
        FaithfulnessViolationError,
        PageLimitExceededError,
        SecurityBlockError,
        ValueError,
    ) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        engine.close()
        master.close()
        exporter.close()


@career.command("versions")
@click.option("--opp-id", default=None)
def career_versions(opp_id: Optional[str]) -> None:
    """List immutable exported resume versions and SHA-256 hashes."""
    exporter = _open_exporter()
    try:
        vers = exporter.list_versions(opportunity_id=opp_id)
        click.echo(json.dumps([v.to_dict() for v in vers], indent=2))
    finally:
        exporter.close()


@career.command("defense-start")
@click.argument("subject_type")
@click.argument("subject_id")
@click.option("--label", default="")
def career_defense_start(subject_type: str, subject_id: str, label: str) -> None:
    """Start an explain-it defense session with follow-up probes."""
    store = _open_defense()
    master = _open_master()
    try:
        chk = store.start_check(
            subject_type,
            subject_id,
            subject_label=label,
            master_store=master,
        )
        click.echo(json.dumps(chk.to_dict(), indent=2))
    except (SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()
        master.close()


@career.command("defense-submit")
@click.argument("check_id")
@click.option("--explanation", required=True)
@click.option("--why", "ans_why", default="")
@click.option("--breaks", "ans_breaks", default="")
@click.option("--scale", "ans_scale", default="")
def career_defense_submit(
    check_id: str,
    explanation: str,
    ans_why: str,
    ans_breaks: str,
    ans_scale: str,
) -> None:
    """Submit user explanation and follow-up answers for a defense check."""
    store = _open_defense()
    try:
        followups: Dict[str, str] = {}
        if ans_why:
            followups["q_design_why"] = ans_why
        if ans_breaks:
            followups["q_failure_mode"] = ans_breaks
        if ans_scale:
            followups["q_scaling"] = ans_scale
        chk = store.submit_explanation(
            check_id,
            explanation=explanation,
            follow_up_answers=followups,
        )
        click.echo(json.dumps(chk.to_dict(), indent=2))
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("defense-grade")
@click.argument("check_id")
@click.option("--pass/--fail", "passed", required=True)
@click.option("--feedback", default="")
def career_defense_grade(check_id: str, passed: bool, feedback: str) -> None:
    """Grade an explain-it check as explicit user pass/fail."""
    store = _open_defense()
    try:
        chk = store.grade_check(
            check_id,
            passed=passed,
            actor="user",
            user_confirmed=True,
            feedback=feedback,
        )
        click.echo(json.dumps(chk.to_dict(), indent=2))
    except (DefenseRequiredError, KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("defense-ready")
@click.argument("subject_type")
@click.argument("subject_id")
def career_defense_ready(subject_type: str, subject_id: str) -> None:
    """Mark a defended project or skill interview-ready (N8 gated)."""
    store = _open_defense()
    try:
        chk = store.mark_interview_ready(
            subject_type, subject_id, actor="user", user_confirmed=True
        )
        click.echo(json.dumps(chk.to_dict(), indent=2))
    except (DefenseRequiredError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("defense-status")
@click.option("--status", default=None)
def career_defense_status(status: Optional[str]) -> None:
    """List defense check records and resume readiness flags."""
    store = _open_defense()
    try:
        items = store.list_checks(status=status)
        click.echo(json.dumps([c.to_dict() for c in items], indent=2))
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("prep-kit")
@click.argument("company")
@click.option("--opp-id", default="")
@click.option("--round-id", default="")
@click.option("--format", "test_format", default="")
@click.option("--minutes", "timing_minutes", default=90, type=int)
@click.option("--notes", "checklist_notes", default="")
def career_prep_kit(
    company: str,
    opp_id: str,
    round_id: str,
    test_format: str,
    timing_minutes: int,
    checklist_notes: str,
) -> None:
    """Generate/save a 1-page assessment prep kit reusing TestRound & DSA."""
    kits = _open_prep_kits()
    tracker = _open_tracker()
    dsa = _open_dsa()
    try:
        kit = kits.build_kit(
            company,
            opportunity_id=opp_id,
            round_id=round_id,
            tracker=tracker,
            dsa_engine=dsa,
            test_format=test_format,
            timing_minutes=timing_minutes,
            checklist_notes=checklist_notes,
        )
        click.echo(json.dumps(kit.to_dict(), indent=2))
    except (SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        kits.close()
        tracker.close()
        dsa.close()


@career.command("prep-link")
@click.argument("kit_id")
@click.argument("url")
def career_prep_link(kit_id: str, url: str) -> None:
    """Attach a past-question or syllabus URL to a company prep kit."""
    kits = _open_prep_kits()
    try:
        kit = kits.add_past_question_link(kit_id, url)
        click.echo(json.dumps(kit.to_dict(), indent=2))
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        kits.close()


@career.command("prep-show")
@click.argument("kit_id")
def career_prep_show(kit_id: str) -> None:
    """Print the formatted one-page markdown company prep kit."""
    kits = _open_prep_kits()
    try:
        kit = kits.get_kit(kit_id)
        if kit is None:
            raise click.ClickException(f"PrepKit not found: {kit_id}")
        click.echo(render_one_page_markdown(kit))
    finally:
        kits.close()


@career.command("program-add")
@click.argument("name")
@click.option("--provider", default="")
@click.option("--category", default="program")
@click.option("--status", default="active")
@click.option("--deadline", "deadline_at", default=None)
@click.option("--next-step", default="")
@click.option("--link", default="")
def career_program_add(
    name: str,
    provider: str,
    category: str,
    status: str,
    deadline_at: Optional[str],
    next_step: str,
    link: str,
) -> None:
    """Track a skilling program, fellowship, or hackathon."""
    store = _open_programs()
    try:
        prog = store.add_program(
            name,
            provider=provider,
            category=category,
            status=status,
            deadline_at=deadline_at,
            next_step=next_step,
            link=link,
        )
        click.echo(json.dumps(prog.to_dict(), indent=2))
    except (SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("program-list")
@click.option("--status", default=None)
def career_program_list(status: Optional[str]) -> None:
    """List tracked programs."""
    store = _open_programs()
    try:
        progs = store.list_programs(status=status)
        click.echo(json.dumps([p.to_dict() for p in progs], indent=2))
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("program-pause")
@click.argument("prog_id")
@click.option("--reason", "pause_reason", required=True)
@click.option("--resume-at", required=True)
def career_program_pause(prog_id: str, pause_reason: str, resume_at: str) -> None:
    """Pause a program with mandatory reason and scheduled resume reminder."""
    store = _open_programs()
    try:
        prog = store.pause_program(
            prog_id, pause_reason=pause_reason, resume_at=resume_at
        )
        click.echo(json.dumps(prog.to_dict(), indent=2))
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("program-resume")
@click.argument("prog_id")
@click.option("--next-step", default=None)
def career_program_resume(prog_id: str, next_step: Optional[str]) -> None:
    """Resume a paused program cleanly."""
    store = _open_programs()
    try:
        prog = store.resume_program(prog_id, next_step=next_step)
        click.echo(json.dumps(prog.to_dict(), indent=2))
    except (KeyError, SecurityBlockError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        store.close()


@career.command("weekly-review")
@click.option("--date", "as_of", default=None)
def career_weekly_review(as_of: Optional[str]) -> None:
    """Print grounded weekly career, DSA, defense, and programs review."""
    tracker = _open_tracker()
    dsa = _open_dsa()
    defense = _open_defense()
    progs = _open_programs()
    try:
        rev = build_weekly_review(
            as_of=as_of,
            tracker=tracker,
            dsa_engine=dsa,
            defense_store=defense,
            program_store=progs,
        )
        click.echo(json.dumps(rev.to_dict(), indent=2))
    finally:
        tracker.close()
        dsa.close()
        defense.close()
        progs.close()
