"""Native persistent long-term memory for OpenJarvis.

This package provides the automatic memory service that extracts durable facts
from conversations in the background and persists them across sessions. It is
started and stopped as part of the ``jarvis serve`` / ``jarvis chat`` lifecycle
and configured via the ``[memory]`` section of ``config.toml``.
"""

from __future__ import annotations

from openjarvis.memory.extractor import ExtractedFact, FactExtractor
from openjarvis.memory.pending import PendingMemoryItem, PendingMemoryStore
from openjarvis.memory.service import (
    MemoryService,
    build_memory_service,
    publish_completed_exchange,
)
from openjarvis.memory.store import (
    SOURCE_TYPE_EXTERNAL,
    SOURCE_TYPE_MANUAL_REVIEW,
    SOURCE_TYPE_SESSION_EXTRACT,
    SOURCE_TYPE_USER_EXPLICIT,
    TRUST_AUTO,
    TRUST_TRUSTED,
    TRUST_UNTRUSTED,
    Fact,
    FactStore,
    LocalFactStore,
    create_fact_store,
    load_configured_facts,
)

__all__ = [
    "ExtractedFact",
    "Fact",
    "FactStore",
    "FactExtractor",
    "LocalFactStore",
    "MemoryService",
    "PendingMemoryItem",
    "PendingMemoryStore",
    "SOURCE_TYPE_EXTERNAL",
    "SOURCE_TYPE_MANUAL_REVIEW",
    "SOURCE_TYPE_SESSION_EXTRACT",
    "SOURCE_TYPE_USER_EXPLICIT",
    "TRUST_AUTO",
    "TRUST_TRUSTED",
    "TRUST_UNTRUSTED",
    "build_memory_service",
    "create_fact_store",
    "load_configured_facts",
    "publish_completed_exchange",
]
