"""FastAPI routes for Phase 6 discovery, GitHub, tutor, search & automations."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from openjarvis.career.discovery import DiscoveryStore
from openjarvis.connectors.github_assistant import GitHubAssistant
from openjarvis.connectors.semantic_search import PartitionedSemanticSearch
from openjarvis.learning.tutor import LearningTutorStore
from openjarvis.scheduler.automations import AutomationManager
from openjarvis.security.boundary import SecurityBlockError
from openjarvis.security.kill_switch import KillSwitchEngagedError
from openjarvis.tools._stubs import ApprovalError

phase6_router = APIRouter(tags=["phase6"])


class SourceRegisterRequest(BaseModel):
    source_id: str
    name: str
    base_url: str
    source_type: str = "rss"
    terms_acknowledged: bool = False
    enabled: bool = True
    robots_txt: str = ""
    rules_notes: str = ""


class DiscoveryIngestRequest(BaseModel):
    source_id: str
    url: Optional[str] = None
    items: List[Dict[str, Any]] = Field(default_factory=list)


class PromoteDiscoveryRequest(BaseModel):
    status: str = "Discovered"
    actor: str = "user"
    user_confirmed: bool = False


class GitHubSummarizeRequest(BaseModel):
    default_repo: str = ""
    items: List[Dict[str, Any]] = Field(default_factory=list)


class GitHubDraftRequest(BaseModel):
    repo: str
    target_number: int
    body: str
    target_type: str = "issue"


class GitHubExecuteRequest(BaseModel):
    approval_id: str
    body_override: Optional[str] = None
    actor: str = "user"


class TutorStartRequest(BaseModel):
    topic: str
    difficulty: str = "medium"
    prompt: str = ""
    key_concepts: List[str] = Field(default_factory=list)
    hints: List[str] = Field(default_factory=list)


class TutorAnswerRequest(BaseModel):
    answer: str


class SemanticIndexRequest(BaseModel):
    doc_id: Optional[str] = None
    title: str = ""
    content: str
    data_class: str = "local_only"
    source: str = "manual"
    tags: List[str] = Field(default_factory=list)


class SemanticSearchRequest(BaseModel):
    query: str
    top_k: int = 5
    allowed_classes: Optional[List[str]] = None
    cloud_egress: bool = False
    allow_redacted_restricted: bool = False


class AutomationCreateRequest(BaseModel):
    name: str
    action_type: str
    trigger_spec: str = "daily"
    payload: Dict[str, Any] = Field(default_factory=dict)
    requires_approval: Optional[bool] = None
    enabled: bool = True


class AutomationRunRequest(BaseModel):
    approval_id: Optional[str] = None
    payload_override: Optional[Dict[str, Any]] = None
    actor: str = "user"


def _ensure_not_killed(request: Request) -> None:
    from openjarvis.security.kill_switch import get_kill_switch

    ks = getattr(request.app.state, "kill_switch", None) or get_kill_switch()
    if ks.is_engaged():
        raise HTTPException(
            status_code=423,
            detail="Kill switch is active; operation blocked.",
        )


def _handle_exc(exc: Exception) -> HTTPException:
    if isinstance(exc, KillSwitchEngagedError):
        return HTTPException(status_code=423, detail=str(exc))
    if isinstance(exc, (SecurityBlockError, ApprovalError)):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, (KeyError, FileNotFoundError)):
        return HTTPException(status_code=404, detail=str(exc))
    return HTTPException(status_code=400, detail=str(exc))


@phase6_router.post("/v1/discovery/sources")
async def register_discovery_source(
    body: SourceRegisterRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = DiscoveryStore()
    try:
        src = store.register_source(
            body.source_id,
            body.name,
            body.base_url,
            source_type=body.source_type,
            terms_acknowledged=body.terms_acknowledged,
            enabled=body.enabled,
            robots_txt=body.robots_txt,
            rules_notes=body.rules_notes,
        )
        return {"source": src.to_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        store.close()


@phase6_router.get("/v1/discovery/sources")
async def list_discovery_sources(request: Request) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = DiscoveryStore()
    try:
        return {"sources": [s.to_dict() for s in store.list_sources()]}
    finally:
        store.close()


@phase6_router.post("/v1/discovery/ingest")
async def ingest_discovery_items(
    body: DiscoveryIngestRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = DiscoveryStore()
    try:
        items = store.fetch_and_ingest(body.source_id, url=body.url, items=body.items)
        return {"ingested": [i.to_dict() for i in items], "count": len(items)}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        store.close()


@phase6_router.get("/v1/discovery/items")
async def list_discoveries(
    request: Request, status: Optional[str] = None, limit: int = 50
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = DiscoveryStore()
    try:
        items = store.list_discoveries(status=status, limit=limit)
        return {"items": [i.to_dict() for i in items]}
    finally:
        store.close()


@phase6_router.post("/v1/discovery/items/{discovery_id}/promote")
async def promote_discovery_item(
    discovery_id: str, body: PromoteDiscoveryRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = DiscoveryStore()
    try:
        disc, opp_id = store.promote_to_tracker(
            discovery_id,
            status=body.status,
            actor=body.actor,
            user_confirmed=body.user_confirmed,
        )
        return {"discovery": disc.to_dict(), "opportunity_id": opp_id}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        store.close()


@phase6_router.post("/v1/github/summarize")
async def summarize_github_items(
    body: GitHubSummarizeRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    gh = GitHubAssistant()
    try:
        items = gh.summarize_items(body.items, default_repo=body.default_repo)
        return {"items": [i.to_dict() for i in items]}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        gh.close()


@phase6_router.post("/v1/github/drafts")
async def create_github_draft(
    body: GitHubDraftRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    gh = GitHubAssistant()
    try:
        draft = gh.create_comment_draft(
            body.repo,
            body.target_number,
            body.body,
            target_type=body.target_type,
        )
        return {"draft": draft.to_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        gh.close()


@phase6_router.post("/v1/github/drafts/{draft_id}/queue")
async def queue_github_draft(draft_id: str, request: Request) -> Dict[str, Any]:
    _ensure_not_killed(request)
    gh = GitHubAssistant()
    try:
        draft, action = gh.queue_comment_approval(draft_id)
        return {"draft": draft.to_dict(), "approval": action.to_screen_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        gh.close()


@phase6_router.post("/v1/github/drafts/{draft_id}/execute")
async def execute_github_draft(
    draft_id: str, body: GitHubExecuteRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    gh = GitHubAssistant()
    try:
        return gh.execute_approved_comment(
            draft_id,
            body.approval_id,
            body_override=body.body_override,
            actor=body.actor,
        )
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        gh.close()


@phase6_router.get("/v1/learning/path")
async def get_learning_path(
    request: Request, limit: int = 8, minutes_per_day: int = 90
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    tutor = LearningTutorStore()
    try:
        return tutor.build_study_path(limit=limit, minutes_per_day=minutes_per_day)
    finally:
        tutor.close()


@phase6_router.post("/v1/learning/sessions")
async def start_tutor_session(
    body: TutorStartRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    tutor = LearningTutorStore()
    try:
        session = tutor.start_drill_session(
            body.topic,
            difficulty=body.difficulty,
            prompt=body.prompt,
            key_concepts=body.key_concepts or None,
            hints=body.hints or None,
        )
        return {"session": session.to_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        tutor.close()


@phase6_router.post("/v1/learning/sessions/{session_id}/hint")
async def get_tutor_hint(session_id: str, request: Request) -> Dict[str, Any]:
    _ensure_not_killed(request)
    tutor = LearningTutorStore()
    try:
        return tutor.request_hint(session_id)
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        tutor.close()


@phase6_router.post("/v1/learning/sessions/{session_id}/answer")
async def submit_tutor_answer(
    session_id: str, body: TutorAnswerRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    tutor = LearningTutorStore()
    try:
        return tutor.submit_answer(session_id, body.answer)
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        tutor.close()


@phase6_router.post("/v1/search/semantic/index")
async def semantic_index_doc(
    body: SemanticIndexRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = PartitionedSemanticSearch()
    try:
        return store.index_document(
            body.content,
            doc_id=body.doc_id,
            title=body.title,
            data_class=body.data_class,
            source=body.source,
            tags=body.tags,
        )
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        store.close()


@phase6_router.post("/v1/search/semantic")
async def semantic_search_docs(
    body: SemanticSearchRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    store = PartitionedSemanticSearch()
    try:
        hits = store.search(
            body.query,
            top_k=body.top_k,
            allowed_classes=body.allowed_classes,
            cloud_egress=body.cloud_egress,
            allow_redacted_restricted=body.allow_redacted_restricted,
        )
        return {"hits": [h.to_dict() for h in hits], "count": len(hits)}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        store.close()


@phase6_router.post("/v1/automations")
async def create_automation(
    body: AutomationCreateRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    mgr = AutomationManager()
    try:
        rule = mgr.create_rule(
            body.name,
            body.action_type,
            trigger_spec=body.trigger_spec,
            payload=body.payload,
            requires_approval=body.requires_approval,
            enabled=body.enabled,
        )
        return {"rule": rule.to_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        mgr.close()


@phase6_router.get("/v1/automations")
async def list_automations(request: Request) -> Dict[str, Any]:
    _ensure_not_killed(request)
    mgr = AutomationManager()
    try:
        return {"rules": [r.to_dict() for r in mgr.list_rules()]}
    finally:
        mgr.close()


@phase6_router.post("/v1/automations/{rule_id}/queue")
async def queue_automation(rule_id: str, request: Request) -> Dict[str, Any]:
    _ensure_not_killed(request)
    mgr = AutomationManager()
    try:
        action = mgr.queue_rule_approval(rule_id)
        return {"approval": action.to_screen_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        mgr.close()


@phase6_router.post("/v1/automations/{rule_id}/run")
async def run_automation(
    rule_id: str, body: AutomationRunRequest, request: Request
) -> Dict[str, Any]:
    _ensure_not_killed(request)
    mgr = AutomationManager()
    try:
        run = mgr.run_rule(
            rule_id,
            approval_id=body.approval_id,
            payload_override=body.payload_override,
            actor=body.actor,
        )
        return {"run": run.to_dict()}
    except Exception as exc:
        raise _handle_exc(exc) from exc
    finally:
        mgr.close()
