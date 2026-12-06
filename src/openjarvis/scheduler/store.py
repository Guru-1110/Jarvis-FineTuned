"""SQLite-backed persistence for scheduled tasks and run logs."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

_CREATE_TASKS_TABLE = """\
CREATE TABLE IF NOT EXISTS scheduled_tasks (
    id              TEXT PRIMARY KEY,
    prompt          TEXT    NOT NULL,
    schedule_type   TEXT    NOT NULL,
    schedule_value  TEXT    NOT NULL,
    context_mode    TEXT    NOT NULL DEFAULT 'isolated',
    status          TEXT    NOT NULL DEFAULT 'active',
    next_run        TEXT,
    last_run        TEXT,
    agent           TEXT    NOT NULL DEFAULT 'simple',
    tools           TEXT    NOT NULL DEFAULT '',
    metadata        TEXT    NOT NULL DEFAULT '{}'
);
"""

_CREATE_LOGS_TABLE = """\
CREATE TABLE IF NOT EXISTS task_run_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT    NOT NULL,
    started_at  TEXT    NOT NULL,
    finished_at TEXT,
    success     INTEGER NOT NULL DEFAULT 0,
    result      TEXT    NOT NULL DEFAULT '',
    error       TEXT    NOT NULL DEFAULT ''
);
"""

_CREATE_TODO_TASKS_TABLE = """\
CREATE TABLE IF NOT EXISTS todo_tasks (
    id                TEXT PRIMARY KEY,
    title             TEXT    NOT NULL,
    description       TEXT    NOT NULL DEFAULT '',
    deadline_at       TEXT,
    recurrence_spec   TEXT    NOT NULL DEFAULT '',
    source_type       TEXT    NOT NULL DEFAULT 'user',
    source_id         TEXT    NOT NULL DEFAULT '',
    priority          INTEGER NOT NULL DEFAULT 2,
    estimated_minutes INTEGER NOT NULL DEFAULT 30,
    status            TEXT    NOT NULL DEFAULT 'pending',
    urgent            INTEGER NOT NULL DEFAULT 0,
    rollover_count    INTEGER NOT NULL DEFAULT 0,
    parent_task_id    TEXT    NOT NULL DEFAULT '',
    completed_at      TEXT,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL,
    metadata          TEXT    NOT NULL DEFAULT '{}'
);
"""

_CREATE_REMINDERS_TABLE = """\
CREATE TABLE IF NOT EXISTS task_reminders (
    id             TEXT PRIMARY KEY,
    task_id        TEXT    NOT NULL,
    offset_label   TEXT    NOT NULL,
    remind_at      TEXT    NOT NULL,
    deliver_after  TEXT    NOT NULL,
    status         TEXT    NOT NULL DEFAULT 'pending',
    urgent         INTEGER NOT NULL DEFAULT 0,
    message        TEXT    NOT NULL DEFAULT '',
    sent_at        TEXT,
    deferred_until TEXT,
    created_at     TEXT    NOT NULL,
    UNIQUE(task_id, offset_label)
);
"""

_INSERT_TODO_TASK = """\
INSERT OR REPLACE INTO todo_tasks
    (id, title, description, deadline_at, recurrence_spec, source_type,
     source_id, priority, estimated_minutes, status, urgent, rollover_count,
     parent_task_id, completed_at, created_at, updated_at, metadata)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_REMINDER = """\
INSERT OR REPLACE INTO task_reminders
    (id, task_id, offset_label, remind_at, deliver_after, status,
     urgent, message, sent_at, deferred_until, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_TASK = """\
INSERT OR REPLACE INTO scheduled_tasks
    (id, prompt, schedule_type, schedule_value, context_mode,
     status, next_run, last_run, agent, tools, metadata)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_LOG = """\
INSERT INTO task_run_logs
    (task_id, started_at, finished_at, success, result, error)
VALUES (?, ?, ?, ?, ?, ?)
"""


class SchedulerStore:
    """SQLite CRUD store for scheduled tasks and their run logs."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path, check_same_thread=False, timeout=30.0
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(_CREATE_TASKS_TABLE)
        self._conn.execute(_CREATE_LOGS_TABLE)
        self._conn.execute(_CREATE_TODO_TASKS_TABLE)
        self._conn.execute(_CREATE_REMINDERS_TABLE)
        self._conn.commit()

    # -- Task CRUD -----------------------------------------------------------

    def save_task(self, task: Dict[str, Any]) -> None:
        """Insert or replace a scheduled task record."""
        self._conn.execute(
            _INSERT_TASK,
            (
                task["id"],
                task["prompt"],
                task["schedule_type"],
                task["schedule_value"],
                task.get("context_mode", "isolated"),
                task.get("status", "active"),
                task.get("next_run"),
                task.get("last_run"),
                task.get("agent", "simple"),
                task.get("tools", ""),
                json.dumps(task.get("metadata", {})),
            ),
        )
        self._conn.commit()

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single task by ID, or ``None`` if not found."""
        row = self._conn.execute(
            "SELECT * FROM scheduled_tasks WHERE id = ?", (task_id,)
        ).fetchone()
        if row is None:
            return None
        return self._row_to_dict(row)

    def list_tasks(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return all tasks, optionally filtered by *status*."""
        if status is not None:
            rows = self._conn.execute(
                "SELECT * FROM scheduled_tasks WHERE status = ?", (status,)
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM scheduled_tasks").fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_due_tasks(self, now_iso: str) -> List[Dict[str, Any]]:
        """Return active tasks whose ``next_run`` is at or before *now_iso*."""
        rows = self._conn.execute(
            "SELECT * FROM scheduled_tasks WHERE status = 'active' "
            "AND next_run IS NOT NULL AND next_run <= ?",
            (now_iso,),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update_task(self, task: Dict[str, Any]) -> None:
        """Update an existing task (same as save_task — uses INSERT OR REPLACE)."""
        self.save_task(task)

    def delete_task(self, task_id: str) -> None:
        """Delete a task by ID."""
        self._conn.execute("DELETE FROM scheduled_tasks WHERE id = ?", (task_id,))
        self._conn.commit()

    # -- Run logs ------------------------------------------------------------

    def log_run(
        self,
        task_id: str,
        started_at: str,
        finished_at: str,
        success: bool,
        result: str = "",
        error: str = "",
    ) -> None:
        """Record a single execution of a task."""
        self._conn.execute(
            _INSERT_LOG,
            (task_id, started_at, finished_at, int(success), result, error),
        )
        self._conn.commit()

    def get_run_logs(self, task_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Return the most recent run logs for *task_id*."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM task_run_logs WHERE task_id = ? "
                "ORDER BY id DESC LIMIT ?",
                (task_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- F16 Deadline tasks & reminders -------------------------------------

    def save_todo_task(self, task: Dict[str, Any]) -> None:
        """Insert or update an F16 deadline/recurring task."""
        with self._lock:
            self._conn.execute(
                _INSERT_TODO_TASK,
                (
                    task["id"],
                    task["title"],
                    task.get("description", ""),
                    task.get("deadline_at"),
                    task.get("recurrence_spec", ""),
                    task.get("source_type", "user"),
                    task.get("source_id", ""),
                    int(task.get("priority", 2)),
                    int(task.get("estimated_minutes", 30)),
                    task.get("status", "pending"),
                    int(bool(task.get("urgent", False))),
                    int(task.get("rollover_count", 0)),
                    task.get("parent_task_id", ""),
                    task.get("completed_at"),
                    task["created_at"],
                    task["updated_at"],
                    json.dumps(task.get("metadata", {})),
                ),
            )
            self._conn.commit()

    def get_todo_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM todo_tasks WHERE id = ?", (task_id,)
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def list_todo_tasks(
        self,
        *,
        status: Optional[str] = None,
        source_type: Optional[str] = None,
        include_done: bool = True,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        elif not include_done:
            clauses.append("status NOT IN ('done', 'cancelled')")
        if source_type is not None:
            clauses.append("source_type = ?")
            params.append(source_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM todo_tasks {where} "
                "ORDER BY COALESCE(deadline_at, '9999-12-31'), "
                "priority DESC, created_at",
                params,
            ).fetchall()
        results: List[Dict[str, Any]] = []
        for row in rows:
            d = self._row_to_dict(row)
            d["urgent"] = bool(d.get("urgent", 0))
            results.append(d)
        return results

    def delete_todo_task(self, task_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM task_reminders WHERE task_id = ?", (task_id,)
            )
            self._conn.execute("DELETE FROM todo_tasks WHERE id = ?", (task_id,))
            self._conn.commit()

    def save_reminder(self, reminder: Dict[str, Any]) -> None:
        """Persist a reminder (deduped on (task_id, offset_label))."""
        with self._lock:
            self._conn.execute(
                _INSERT_REMINDER,
                (
                    reminder["id"],
                    reminder["task_id"],
                    reminder["offset_label"],
                    reminder["remind_at"],
                    reminder["deliver_after"],
                    reminder.get("status", "pending"),
                    int(bool(reminder.get("urgent", False))),
                    reminder.get("message", ""),
                    reminder.get("sent_at"),
                    reminder.get("deferred_until"),
                    reminder["created_at"],
                ),
            )
            self._conn.commit()

    def get_reminder(self, reminder_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM task_reminders WHERE id = ?", (reminder_id,)
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["urgent"] = bool(d.get("urgent", 0))
        return d

    def list_reminders(
        self,
        *,
        task_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if task_id is not None:
            clauses.append("task_id = ?")
            params.append(task_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM task_reminders {where} ORDER BY remind_at ASC",
                params,
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["urgent"] = bool(d.get("urgent", 0))
            out.append(d)
        return out

    def get_due_reminders(self, now_iso: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM task_reminders "
                "WHERE status IN ('pending', 'deferred') AND deliver_after <= ? "
                "ORDER BY deliver_after ASC",
                (now_iso,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["urgent"] = bool(d.get("urgent", 0))
            out.append(d)
        return out

    def update_reminder_status(
        self,
        reminder_id: str,
        status: str,
        *,
        deliver_after: Optional[str] = None,
        sent_at: Optional[str] = None,
        deferred_until: Optional[str] = None,
    ) -> None:
        with self._lock:
            if deliver_after is not None:
                self._conn.execute(
                    "UPDATE task_reminders SET status = ?, deliver_after = ?, "
                    "sent_at = ?, deferred_until = ? WHERE id = ?",
                    (status, deliver_after, sent_at, deferred_until, reminder_id),
                )
            else:
                self._conn.execute(
                    "UPDATE task_reminders SET status = ?, sent_at = ?, "
                    "deferred_until = ? WHERE id = ?",
                    (status, sent_at, deferred_until, reminder_id),
                )
            self._conn.commit()

    def cancel_reminders_for_task(self, task_id: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE task_reminders SET status = 'cancelled' "
                "WHERE task_id = ? AND status IN ('pending', 'deferred')",
                (task_id,),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    # -- Lifecycle -----------------------------------------------------------

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    # -- Helpers -------------------------------------------------------------

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        if "urgent" in d:
            d["urgent"] = bool(d["urgent"])
        if "metadata" in d and isinstance(d["metadata"], str):
            try:
                d["metadata"] = json.loads(d["metadata"])
            except (json.JSONDecodeError, TypeError):
                d["metadata"] = {}
        return d


__all__ = ["SchedulerStore"]
