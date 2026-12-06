"""Manage persistent agent memory (MEMORY.md)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from openjarvis.core.paths import get_config_dir
from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.tools._stubs import BaseTool, ToolSpec


@ToolRegistry.register("memory_manage")
class MemoryManageTool(BaseTool):
    """Manage persistent agent memory (MEMORY.md)."""

    def __init__(
        self,
        memory_path: Path | str | None = None,
        *,
        pending_store: Any = None,
    ) -> None:
        if memory_path is None:
            memory_path = get_config_dir() / "MEMORY.md"
        self._memory_path = Path(memory_path).expanduser()
        self._pending_store = pending_store

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="memory_manage",
            description=(
                "Read, suggest, add, update, or remove entries in "
                "persistent agent memory."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["read", "suggest", "add", "update", "remove"],
                        "description": "Action to perform on memory.",
                    },
                    "entry": {
                        "type": "string",
                        "description": (
                            "The memory entry content (for suggest/add/update/remove)."
                        ),
                    },
                    "new_entry": {
                        "type": "string",
                        "description": (
                            "Replacement content (for update action only)."
                        ),
                    },
                    "source": {
                        "type": "string",
                        "description": "Origin/provenance source label.",
                    },
                    "confidence": {
                        "type": "number",
                        "description": "Confidence score in [0.0, 1.0].",
                    },
                    "expires_at": {
                        "type": "string",
                        "description": "Optional expiry timestamp (ISO-8601 or epoch).",
                    },
                },
                "required": ["action"],
            },
            category="memory",
        )

    def execute(self, **params: Any) -> ToolResult:
        action = params.get("action", "read")
        entry = params.get("entry", "")
        new_entry = params.get("new_entry", "")
        from openjarvis.security.taint import check_direct_memory_write_taint

        if n4_err := check_direct_memory_write_taint(self.spec.name, params):
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=n4_err,
            )
        if action == "read":
            return self._read()
        elif action == "suggest":
            return self._suggest(
                entry,
                source=str(params.get("source", "") or "agent"),
                confidence=params.get("confidence", 0.85),
                expires_at=params.get("expires_at"),
            )
        elif action == "add":
            return self._add(entry)
        elif action == "update":
            return self._update(entry, new_entry)
        elif action == "remove":
            return self._remove(entry)
        return ToolResult(
            tool_name=self.spec.name,
            success=False,
            content=f"Unknown action: {action}",
        )

    def _suggest(
        self,
        entry: str,
        *,
        source: str = "agent",
        confidence: Any = 0.85,
        expires_at: Any = None,
    ) -> ToolResult:
        clean = str(entry or "").strip()
        if not clean:
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content="Entry cannot be empty.",
            )
        from openjarvis.memory.pending import PendingMemoryStore

        store = (
            self._pending_store
            if self._pending_store is not None
            else PendingMemoryStore()
        )
        close_after = self._pending_store is None
        try:
            item = store.stage(
                clean,
                source=source,
                source_type="external",
                confidence=float(confidence if confidence is not None else 0.85),
                expires_at=expires_at,
                target_kind="memory_md",
                metadata={"memory_path": str(self._memory_path)},
            )
            return ToolResult(
                tool_name=self.spec.name,
                success=True,
                content=f"Staged pending memory suggestion {item.id} for user review.",
                metadata={"suggestion_id": item.id, "status": item.status},
            )
        except Exception as exc:
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Failed to stage suggestion: {exc}",
            )
        finally:
            if close_after:
                store.close()

    def _read(self) -> ToolResult:
        content = ""
        if self._memory_path.exists():
            content = self._memory_path.read_text()
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=content or "(empty)",
        )

    def _add(self, entry: str) -> ToolResult:
        if not entry:
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content="Entry cannot be empty.",
            )
        from openjarvis.security.file_policy import protected_path_reason

        if reason := protected_path_reason(self._memory_path):
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Access denied (N5): cannot modify {reason}.",
            )
        self._memory_path.parent.mkdir(parents=True, exist_ok=True)
        existing = self._memory_path.read_text() if self._memory_path.exists() else ""
        self._memory_path.write_text(existing.rstrip() + f"\n- {entry}\n")
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=f"Added: {entry}",
        )

    def _update(self, old: str, new: str) -> ToolResult:
        from openjarvis.security.file_policy import protected_path_reason

        if reason := protected_path_reason(self._memory_path):
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Access denied (N5): cannot modify {reason}.",
            )
        if not self._memory_path.exists():
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content="Memory file does not exist.",
            )
        text = self._memory_path.read_text()
        if old not in text:
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Entry not found: {old}",
            )
        self._memory_path.write_text(text.replace(old, new, 1))
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=f"Updated: {old} -> {new}",
        )

    def _remove(self, entry: str) -> ToolResult:
        from openjarvis.security.file_policy import protected_path_reason

        if reason := protected_path_reason(self._memory_path):
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Access denied (N5): cannot modify {reason}.",
            )
        if not self._memory_path.exists():
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content="Memory file does not exist.",
            )
        text = self._memory_path.read_text()
        lines = text.split("\n")
        new_lines = [ln for ln in lines if entry not in ln]
        if len(new_lines) == len(lines):
            return ToolResult(
                tool_name=self.spec.name,
                success=False,
                content=f"Entry not found: {entry}",
            )
        self._memory_path.write_text("\n".join(new_lines))
        return ToolResult(
            tool_name=self.spec.name,
            success=True,
            content=f"Removed: {entry}",
        )
