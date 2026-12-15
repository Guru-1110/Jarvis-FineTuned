"""Built-in Phase 6 tools: sanctioned job discovery & partitioned semantic search."""

from __future__ import annotations

import json
from typing import Any, Optional

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.tools._stubs import BaseTool, ToolSpec


@ToolRegistry.register("job_discover")
class JobDiscoverTool(BaseTool):
    """List sanctioned sources or ingest pre-fetched items from allowlisted feeds."""

    tool_id = "job_discover"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="job_discover",
            description=(
                "List allowlisted job discovery sources or ingest untrusted feed "
                "items into quarantine (SSRF + robots.txt + N2 taint gated)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list_sources", "list_pending", "ingest"],
                        "default": "list_pending",
                    },
                    "source_id": {"type": "string"},
                    "url": {"type": "string"},
                    "items": {"type": "array", "items": {"type": "object"}},
                },
            },
            category="career",
            required_capabilities=["memory:read", "memory:write", "network:fetch"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        from openjarvis.career.discovery import DiscoveryStore

        store = DiscoveryStore(db_path=self._db_path)
        action = str(params.get("action") or "list_pending").strip().lower()
        try:
            if action == "list_sources":
                sources = [s.to_dict() for s in store.list_sources()]
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps({"sources": sources}),
                    success=True,
                )
            if action == "ingest":
                source_id = str(params.get("source_id") or "").strip()
                items = params.get("items") or []
                ingested = store.fetch_and_ingest(
                    source_id,
                    url=params.get("url"),
                    items=items,
                )
                return ToolResult(
                    tool_name=self.spec.name,
                    content=json.dumps({"ingested": [i.to_dict() for i in ingested]}),
                    success=True,
                    metadata={
                        "_external": True,
                        "_taint_source": f"discovery:{source_id}",
                    },
                )
            pending = [
                d.to_dict() for d in store.list_discoveries(status="pending_review")
            ]
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps({"pending": pending}),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Job discovery failed: {exc}",
                success=False,
            )
        finally:
            store.close()


@ToolRegistry.register("semantic_search_local")
class SemanticSearchLocalTool(BaseTool):
    """Hybrid FTS5 + vector search enforcing N6/N7 classification boundaries."""

    tool_id = "semantic_search_local"
    _db_path: Optional[str] = None

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="semantic_search_local",
            description=(
                "Run hybrid FTS5 + cosine semantic search across classified "
                "documents while enforcing N6 local_only/restricted boundaries."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "top_k": {"type": "integer", "default": 5},
                    "cloud_egress": {"type": "boolean", "default": False},
                    "allow_redacted_restricted": {"type": "boolean", "default": False},
                    "allowed_classes": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["query"],
            },
            category="memory",
            required_capabilities=["memory:read"],
        )

    def execute(self, **params: Any) -> ToolResult:
        if blocked := self._kill_switch_blocked():
            return blocked
        query = str(params.get("query") or "").strip()
        if not query:
            return ToolResult(
                tool_name=self.spec.name,
                content="Query must not be empty.",
                success=False,
            )
        from openjarvis.connectors.semantic_search import PartitionedSemanticSearch

        store = PartitionedSemanticSearch(db_path=self._db_path)
        try:
            hits = store.search(
                query,
                top_k=max(1, int(params.get("top_k", 5))),
                allowed_classes=params.get("allowed_classes"),
                cloud_egress=bool(params.get("cloud_egress", False)),
                allow_redacted_restricted=bool(
                    params.get("allow_redacted_restricted", False)
                ),
            )
            return ToolResult(
                tool_name=self.spec.name,
                content=json.dumps({"hits": [h.to_dict() for h in hits]}),
                success=True,
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                content=f"Semantic search failed: {exc}",
                success=False,
            )
        finally:
            store.close()


__all__ = ["JobDiscoverTool", "SemanticSearchLocalTool"]
