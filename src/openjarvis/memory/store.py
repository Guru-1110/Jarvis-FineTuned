"""Persistent stores for automatically extracted long-term memory facts.

A *fact* is a short, durable statement worth remembering about the user
(e.g. ``"Prefers concise answers"``).  Facts are produced by the memory
service's background extractor and persisted here so they survive across
sessions.  The store is intentionally small and self-contained: it dedupes,
caps the total number of facts, and is safe to call from multiple threads.
"""

from __future__ import annotations

import errno
import json
import os
import random
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, List, Optional

from openjarvis.core.paths import get_config_dir
from openjarvis.core.registry import FactStoreRegistry

if sys.platform != "win32":
    import fcntl


_WINDOWS_LOCK_RETRY_SECONDS = 0.01
_WINDOWS_LOCK_RETRY_ERRNOS = {errno.EACCES, errno.EAGAIN, errno.EDEADLK}
_WINDOWS_LOCK_RETRY_WINERRORS = {33}  # ERROR_LOCK_VIOLATION

_WINDOWS_REPLACE_MAX_ATTEMPTS = 10
_WINDOWS_REPLACE_BASE_DELAY_SECONDS = 0.005
_WINDOWS_REPLACE_MAX_DELAY_SECONDS = 0.1
_WINDOWS_REPLACE_RETRY_ERRNOS = {errno.EACCES}
# ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32)
_WINDOWS_REPLACE_RETRY_WINERRORS = {5, 32}
_JITTER_RNG = random.SystemRandom()


def _is_windows_platform() -> bool:
    return sys.platform == "win32"


def _is_transient_windows_replace_error(exc: OSError) -> bool:
    """Return True for transient Windows replace denials (WinError 5/32, EACCES)."""
    if not _is_windows_platform():
        return False
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in _WINDOWS_REPLACE_RETRY_WINERRORS
    if exc.errno is not None:
        return exc.errno in _WINDOWS_REPLACE_RETRY_ERRNOS
    return isinstance(exc, PermissionError)


def _replace_with_retry(
    src: str | Path,
    dst: str | Path,
    *,
    max_attempts: int = _WINDOWS_REPLACE_MAX_ATTEMPTS,
    base_delay: float = _WINDOWS_REPLACE_BASE_DELAY_SECONDS,
    max_delay: float = _WINDOWS_REPLACE_MAX_DELAY_SECONDS,
) -> None:
    """Atomically replace *dst* with *src*, retrying transient Windows denials.

    On Windows, unguarded readers (``LocalFactStore.__init__``, ``list``,
    ``count``) or AV/search-indexer handles can briefly hold either the
    destination file or the newly closed temp file without
    ``FILE_SHARE_DELETE``, causing ``os.replace`` to raise a transient
    ``PermissionError`` (``WinError 5`` / ``EACCES``).
    """
    attempts = max(1, int(max_attempts))
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if attempt + 1 >= attempts or not _is_transient_windows_replace_error(exc):
                raise
            delay = min(max_delay, base_delay * (2**attempt))
            sleep_for = delay * _JITTER_RNG.uniform(0.5, 1.0)
            if sleep_for > 0:
                time.sleep(sleep_for)


def _lock_windows_blocking(
    file_obj: Any,
    *,
    locking_api: Any | None = None,
    retry_interval: float = _WINDOWS_LOCK_RETRY_SECONDS,
) -> None:
    """Acquire the first-byte Windows lock, retrying until it is available.

    ``msvcrt.LK_LOCK`` only retries a fixed number of times before raising.
    Use the non-blocking operation in our own retry loop so contention never
    turns an otherwise valid store operation into a spurious failure.
    """
    if locking_api is None:
        import msvcrt as locking_api

    while True:
        file_obj.seek(0)
        try:
            locking_api.locking(file_obj.fileno(), locking_api.LK_NBLCK, 1)
            return
        except OSError as exc:
            if (
                exc.errno not in _WINDOWS_LOCK_RETRY_ERRNOS
                and getattr(exc, "winerror", None) not in _WINDOWS_LOCK_RETRY_WINERRORS
            ):
                raise
            time.sleep(retry_interval)


def _unlock_windows(file_obj: Any, *, locking_api: Any | None = None) -> None:
    if locking_api is None:
        import msvcrt as locking_api

    file_obj.seek(0)
    locking_api.locking(file_obj.fileno(), locking_api.LK_UNLCK, 1)


def _default_fact_path() -> Path:
    """Return the env-aware default JSONL path for automatic memory facts."""
    return get_config_dir() / "memory_facts.jsonl"


# Provenance tiers, recorded on every fact.
TRUST_AUTO = "auto"  # auto-extracted and scanner-clean → recallable
TRUST_TRUSTED = "trusted"  # explicitly vouched for by the user
TRUST_UNTRUSTED = "untrusted"  # scanner flagged or external → quarantined

# Provenance source-type vocabulary (F15).
SOURCE_TYPE_USER_EXPLICIT = "user_explicit"
SOURCE_TYPE_SESSION_EXTRACT = "session_extract"
SOURCE_TYPE_EXTERNAL = "external"
SOURCE_TYPE_MANUAL_REVIEW = "manual_review"
VALID_SOURCE_TYPES = frozenset(
    {
        "",
        SOURCE_TYPE_USER_EXPLICIT,
        SOURCE_TYPE_SESSION_EXTRACT,
        SOURCE_TYPE_EXTERNAL,
        SOURCE_TYPE_MANUAL_REVIEW,
    }
)

_UNSET = object()


def parse_expires_at(
    value: float | int | str | None,
    *,
    fail_closed_invalid: bool = False,
) -> Optional[float]:
    """Normalize epoch seconds or ISO-8601 timestamp strings into UTC epoch float."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        if fail_closed_invalid:
            return 0.0
        raise ValueError("expires_at cannot be a bool")
    if isinstance(value, (int, float)):
        num = float(value)
        if num != num or num in (float("inf"), float("-inf")):
            if fail_closed_invalid:
                return 0.0
            raise ValueError("expires_at must be finite")
        return num
    raw = str(value).strip()
    if not raw:
        return None
    try:
        num = float(raw)
        if num != num or num in (float("inf"), float("-inf")):
            raise ValueError("non-finite")
        return num
    except ValueError:
        pass
    iso = f"{raw[:-1]}+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError as exc:
        if fail_closed_invalid:
            return 0.0
        raise ValueError(f"Invalid expires_at timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _infer_source_type(
    source: str,
    trust: str,
    explicit_source_type: str,
    confirmed_by: str,
) -> str:
    clean = str(explicit_source_type or "").strip().lower()
    if clean:
        return clean
    from openjarvis.security.taint import is_external_memory_source

    if trust == TRUST_UNTRUSTED or is_external_memory_source(source):
        return SOURCE_TYPE_EXTERNAL
    if confirmed_by:
        return SOURCE_TYPE_USER_EXPLICIT
    if (source or "").strip().lower() == "auto":
        return SOURCE_TYPE_SESSION_EXTRACT
    return ""


# "" is the legacy on-disk value, written before provenance existed. It stays
# recallable so upgrading does not silently erase a user's existing memory.
# Exported because the same tier vocabulary gates document recall in
# tools.storage.context — a second, drifting copy of this set would be a
# security bug waiting to happen.
RECALLABLE_TRUST_TIERS = frozenset({"", TRUST_AUTO, TRUST_TRUSTED})
_RECALLABLE_TIERS = RECALLABLE_TRUST_TIERS  # internal alias


@contextmanager
def _cross_process_lock(lock_path: Path) -> Iterator[None]:
    """Hold an exclusive, blocking OS-level lock on *lock_path*.

    ``threading.Lock`` only serializes within one process, so it cannot
    protect the load -> modify -> flush cycle when two separate
    ``LocalFactStore`` instances (e.g. in different processes) touch the
    same file (#755). This blocks until the lock is free rather than
    failing fast, since callers want to wait their turn, not error out.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(lock_path, "a+b")
    try:
        if sys.platform == "win32":
            # msvcrt locks a byte range; the file needs at least one byte
            # for the region at offset 0 to be lockable.
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                f.write(b"\0")
                f.flush()
            _lock_windows_blocking(f)
        else:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if sys.platform == "win32":
                _unlock_windows(f)
            else:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    finally:
        f.close()


@dataclass(slots=True)
class Fact:
    """A single durable memory entry with F15 provenance metadata."""

    text: str
    source: str = ""
    created_at: float = 0.0
    # Provenance tier: one of the TRUST_* constants above ("" for legacy rows).
    trust: str = ""
    source_type: str = ""
    confidence: float = 1.0
    expires_at: Optional[float] = None
    confirmed_by: str = ""

    def is_expired(self, *, now: Optional[float] = None) -> bool:
        """Return True if *expires_at* is set and has elapsed."""
        if self.expires_at is None:
            return False
        current = time.time() if now is None else float(now)
        return current >= float(self.expires_at)

    @property
    def trusted_for_recall(self) -> bool:
        """Whether this fact may be placed in model-facing context."""
        if (self.trust or "").strip().lower() not in _RECALLABLE_TIERS:
            return False
        return not self.is_expired()


class FactStore(ABC):
    """Abstract persistent store for extracted memory facts."""

    @abstractmethod
    def add(self, text: str, source: str = "") -> bool:
        """Store *text* as a fact. Returns True if a new fact was stored."""

    def set_trust(self, index: int, trust: str) -> bool:
        """Set the provenance tier of the *index*-th fact (0-based) as returned
        by :meth:`list`. Returns True if a fact was updated."""
        raise NotImplementedError

    def add_many(self, texts: Iterable[str], source: str = "") -> int:
        """Store several facts, returning the count of newly stored ones."""
        added = 0
        for text in texts:
            if self.add(text, source=source):
                added += 1
        return added

    def add_with_trust(
        self,
        text: str,
        source: str = "",
        trust: str = "",
        *,
        source_type: str = "",
        confidence: float = 1.0,
        expires_at: float | int | str | None = None,
        confirmed_by: str = "",
    ) -> bool:
        """Store a provenance-aware fact without breaking legacy backends."""
        del source_type, confidence, confirmed_by
        exp_ts = parse_expires_at(expires_at, fail_closed_invalid=True)
        if exp_ts is not None and time.time() >= exp_ts:
            return False
        if (trust or "").strip().lower() not in _RECALLABLE_TIERS:
            return False
        return self.add(text, source=source)

    def add_many_with_trust(
        self,
        texts: Iterable[str],
        source: str = "",
        trust: str = "",
        *,
        source_type: str = "",
        confidence: float = 1.0,
        expires_at: float | int | str | None = None,
        confirmed_by: str = "",
    ) -> int:
        """Store several provenance-aware facts."""
        return sum(
            bool(
                self.add_with_trust(
                    text,
                    source=source,
                    trust=trust,
                    source_type=source_type,
                    confidence=confidence,
                    expires_at=expires_at,
                    confirmed_by=confirmed_by,
                )
            )
            for text in texts
        )

    def promote_reviewed(
        self,
        index: int,
        expected_text: str,
        *,
        confirmed_by: str = "user",
        new_text: Optional[str] = None,
        expires_at: Any = _UNSET,
    ) -> bool:
        """Promote the reviewed fact at *index* when it still matches."""
        del expected_text, confirmed_by, new_text, expires_at
        return self.set_trust(index, TRUST_TRUSTED)

    def reject_fact(self, index: int, expected_text: str) -> bool:
        """Remove a rejected fact when *index* and *expected_text* match."""
        del index, expected_text
        return False

    def prune_expired(self, *, now: Optional[float] = None) -> int:
        """Remove facts past *expires_at*. Returns number removed."""
        del now
        return 0

    @abstractmethod
    def list(self) -> List[Fact]:
        """Return all stored facts, oldest first."""

    @abstractmethod
    def clear(self) -> int:
        """Remove all stored facts, returning the number removed."""

    @abstractmethod
    def count(self) -> int:
        """Return the number of stored facts."""


@FactStoreRegistry.register("local")
class LocalFactStore(FactStore):
    """Append-only JSONL fact store on the local filesystem.

    Facts are kept human-readable (one JSON object per line) so they can be
    inspected or edited by hand.  Writes are atomic (temp file + rename) and
    guarded by a lock, so concurrent ``add`` calls from the extraction worker
    and ``list``/``clear`` from the CLI never corrupt the file.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_facts: int = 1000,
    ) -> None:
        max_facts = int(max_facts)
        if max_facts <= 0:
            raise ValueError(f"max_facts must be a positive integer, got {max_facts}")
        self._path = (
            Path(path).expanduser() if path is not None else _default_fact_path()
        )
        self._max_facts = max_facts
        self._lock = threading.Lock()
        self._facts: List[Fact] = self._load()

    # -- persistence --------------------------------------------------------

    def _load(self) -> List[Fact]:
        if not self._path.exists():
            return []
        facts: List[Fact] = []
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError:
            return []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue  # skip malformed lines rather than crashing
            fact_text = str(obj.get("text", "")).strip()
            if not fact_text:
                continue
            try:
                conf = float(obj.get("confidence", 1.0))
            except (TypeError, ValueError):
                conf = 1.0
            conf = max(0.0, min(1.0, conf))
            exp_val = parse_expires_at(obj.get("expires_at"), fail_closed_invalid=True)
            facts.append(
                Fact(
                    text=fact_text,
                    source=str(obj.get("source", "")),
                    created_at=float(obj.get("created_at", 0.0) or 0.0),
                    trust=str(obj.get("trust", "")),
                    source_type=str(obj.get("source_type", "")),
                    confidence=conf,
                    expires_at=exp_val,
                    confirmed_by=str(obj.get("confirmed_by", "")),
                )
            )
        return facts

    def _flush(self) -> None:
        """Atomically rewrite the JSONL file from the in-memory list."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = "".join(
            json.dumps(asdict(f), ensure_ascii=False) + "\n" for f in self._facts
        )
        # A fixed temp filename lets two concurrent writers interleave into
        # the same temp file before either os.replace() runs (#755); a
        # unique name per flush avoids that collision entirely.
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self._path.parent),
            prefix=self._path.name + ".",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
                tmp_f.write(payload)
            _replace_with_retry(tmp_name, self._path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _lock_path(self) -> Path:
        return self._path.with_suffix(self._path.suffix + ".lock")

    def _sync_from_disk_locked(self) -> None:
        """Refresh in-memory facts from disk while holding ``self._lock``."""
        self._facts = self._load()

    # -- FactStore API ------------------------------------------------------

    def add(
        self,
        text: str,
        source: str = "",
        trust: str = "",
        *,
        source_type: str = "",
        confidence: float = 1.0,
        expires_at: float | int | str | None = None,
        confirmed_by: str = "",
    ) -> bool:
        text = (text or "").strip()
        if not text:
            return False
        trust = (trust or "").strip().lower()
        clean_confirmed = str(confirmed_by or "").strip()
        resolved_type = _infer_source_type(source, trust, source_type, clean_confirmed)
        if resolved_type == SOURCE_TYPE_EXTERNAL and not clean_confirmed:
            # Fail closed (N4): external origin never becomes auto-recallable.
            trust = TRUST_UNTRUSTED
        exp_ts = parse_expires_at(expires_at)
        conf = max(0.0, min(1.0, float(confidence)))
        with self._lock, _cross_process_lock(self._lock_path()):
            self._sync_from_disk_locked()
            lowered = text.lower()
            duplicate = next(
                (fact for fact in self._facts if fact.text.lower() == lowered),
                None,
            )
            if duplicate is not None:
                # A later hostile derivation must be able to quarantine an
                # older recallable copy. Never auto-promote in the opposite
                # direction; promotion requires explicit human review.
                if trust not in _RECALLABLE_TIERS and duplicate.trusted_for_recall:
                    duplicate.trust = trust or TRUST_UNTRUSTED
                    if resolved_type:
                        duplicate.source_type = resolved_type
                    self._flush()
                return False  # dedupe
            self._facts.append(
                Fact(
                    text=text,
                    source=source,
                    created_at=time.time(),
                    trust=trust,
                    source_type=resolved_type,
                    confidence=conf,
                    expires_at=exp_ts,
                    confirmed_by=clean_confirmed,
                )
            )
            # Enforce the cap by evicting the oldest entries. max_facts is
            # always positive (validated in __init__), so this slice can't
            # hit Python's `list[-0:]` footgun, which returns the whole
            # list instead of emptying it.
            if len(self._facts) > self._max_facts:
                self._facts = self._facts[-self._max_facts :]
            self._flush()
        return True

    def add_with_trust(
        self,
        text: str,
        source: str = "",
        trust: str = "",
        *,
        source_type: str = "",
        confidence: float = 1.0,
        expires_at: float | int | str | None = None,
        confirmed_by: str = "",
    ) -> bool:
        return self.add(
            text,
            source=source,
            trust=trust,
            source_type=source_type,
            confidence=confidence,
            expires_at=expires_at,
            confirmed_by=confirmed_by,
        )

    def set_trust(
        self,
        index: int,
        trust: str,
        *,
        confirmed_by: str = "",
    ) -> bool:
        trust = (trust or "").strip().lower()
        if trust not in {TRUST_AUTO, TRUST_TRUSTED, TRUST_UNTRUSTED}:
            raise ValueError(f"Unknown fact trust tier: {trust!r}")
        with self._lock, _cross_process_lock(self._lock_path()):
            self._sync_from_disk_locked()
            if not 0 <= index < len(self._facts):
                return False
            self._facts[index].trust = trust
            if confirmed_by:
                self._facts[index].confirmed_by = str(confirmed_by).strip()
            self._flush()
        return True

    def promote_reviewed(
        self,
        index: int,
        expected_text: str,
        *,
        confirmed_by: str = "user",
        new_text: Optional[str] = None,
        expires_at: Any = _UNSET,
    ) -> bool:
        """Atomically promote/edit exactly the fact a user reviewed."""
        actor = str(confirmed_by or "user").strip() or "user"
        with self._lock, _cross_process_lock(self._lock_path()):
            self._sync_from_disk_locked()
            if not 0 <= index < len(self._facts):
                return False
            fact = self._facts[index]
            if fact.text != expected_text:
                return False
            if new_text is None and fact.trusted_for_recall:
                return False
            if new_text is not None:
                clean_new = new_text.strip()
                if not clean_new:
                    return False
                fact.text = clean_new
                fact.source_type = SOURCE_TYPE_MANUAL_REVIEW
            elif fact.source_type in ("", SOURCE_TYPE_EXTERNAL):
                fact.source_type = SOURCE_TYPE_MANUAL_REVIEW
            if expires_at is not _UNSET:
                fact.expires_at = parse_expires_at(expires_at)
            fact.trust = TRUST_TRUSTED
            fact.confirmed_by = actor
            self._flush()
        return True

    def reject_fact(self, index: int, expected_text: str) -> bool:
        """Atomically remove *index* when it still matches *expected_text*."""
        with self._lock, _cross_process_lock(self._lock_path()):
            self._sync_from_disk_locked()
            if not 0 <= index < len(self._facts):
                return False
            if self._facts[index].text != expected_text:
                return False
            del self._facts[index]
            self._flush()
        return True

    def prune_expired(self, *, now: Optional[float] = None) -> int:
        """Remove all facts whose *expires_at* has elapsed."""
        cutoff = time.time() if now is None else float(now)
        with self._lock, _cross_process_lock(self._lock_path()):
            self._sync_from_disk_locked()
            kept = [f for f in self._facts if not f.is_expired(now=cutoff)]
            removed = len(self._facts) - len(kept)
            if removed:
                self._facts = kept
                self._flush()
        return removed

    def list(self) -> List[Fact]:
        with self._lock:
            self._sync_from_disk_locked()
            return list(self._facts)

    def clear(self) -> int:
        with self._lock, _cross_process_lock(self._lock_path()):
            self._sync_from_disk_locked()
            removed = len(self._facts)
            self._facts = []
            if self._path.exists():
                try:
                    self._path.unlink()
                except OSError:
                    self._flush()
        return removed

    def count(self) -> int:
        with self._lock:
            self._sync_from_disk_locked()
            return len(self._facts)

    @property
    def path(self) -> Path:
        """Filesystem location of the JSONL store."""
        return self._path


def _ensure_fact_store_backends_registered() -> None:
    """Restore built-in fact-store registrations if a test cleared registries."""
    if not FactStoreRegistry.contains("local"):
        FactStoreRegistry.register_value("local", LocalFactStore)


def create_fact_store(
    backend: str = "local",
    *,
    path: str | Path | None = None,
    max_facts: int = 1000,
) -> FactStore:
    """Construct a fact store for the configured *backend*.

    Only the ``"local"`` (on-disk JSONL) backend is supported today; the
    registry-backed constructor exists so additional backends can be added
    without changing the service or CLI wiring.
    """
    _ensure_fact_store_backends_registered()
    key = (backend or "local").strip().lower()
    if not FactStoreRegistry.contains(key):
        supported = ", ".join(FactStoreRegistry.keys())
        raise ValueError(
            f"Unknown memory backend '{backend}'. Supported backends: {supported}"
        )
    return FactStoreRegistry.create(key, path, max_facts=max_facts)


def load_configured_facts(config: Any) -> List[Fact]:
    """Load automatic-memory facts from *config* when the service is enabled.

    Context injection is also used by short-lived commands such as
    ``jarvis ask``, where no :class:`MemoryService` instance exists.  This
    helper gives those callers the same configured fact-store view without
    coupling them to the service lifecycle.
    """
    memory = getattr(config, "memory", None)
    if memory is None or not getattr(memory, "enabled", False):
        return []

    store = create_fact_store(
        getattr(memory, "backend", "local"),
        path=getattr(memory, "facts_path", None),
        max_facts=getattr(memory, "max_facts", 1000),
    )
    # This helper feeds short-lived model paths (ask, SDK, system
    # orchestrator). Keep the full list available through FactStore.list() for
    # auditing/CLI use, but never return quarantined facts for model recall.
    return [fact for fact in store.list() if fact.trusted_for_recall]


__all__ = [
    "RECALLABLE_TRUST_TIERS",
    "SOURCE_TYPE_EXTERNAL",
    "SOURCE_TYPE_MANUAL_REVIEW",
    "SOURCE_TYPE_SESSION_EXTRACT",
    "SOURCE_TYPE_USER_EXPLICIT",
    "TRUST_AUTO",
    "TRUST_TRUSTED",
    "TRUST_UNTRUSTED",
    "VALID_SOURCE_TYPES",
    "Fact",
    "FactStore",
    "LocalFactStore",
    "create_fact_store",
    "load_configured_facts",
    "parse_expires_at",
]
