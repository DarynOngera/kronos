"""Persistent sessions, messages and bounded task state."""

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def transaction(db):
    try:
        with db:
            yield db
    finally:
        db.close()


class SessionStore:
    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with transaction(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS sessions(
                  session_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL,
                  objective TEXT NOT NULL, target TEXT, role TEXT NOT NULL,
                  status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS messages(
                  message_id INTEGER PRIMARY KEY AUTOINCREMENT,
                  session_id TEXT NOT NULL REFERENCES sessions(session_id),
                  role TEXT NOT NULL, content TEXT NOT NULL, metadata_json TEXT NOT NULL,
                  created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS tasks(
                  task_id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                  status TEXT NOT NULL, step_count INTEGER NOT NULL DEFAULT 0,
                  max_steps INTEGER NOT NULL, state_json TEXT NOT NULL,
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            """)

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def create(self, assessment_id, objective, *, target=None, role="general"):
        session_id, timestamp = str(uuid.uuid4()), now()
        with transaction(self._connect()) as db:
            db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?)",
                       (session_id, assessment_id, objective, target, role, "active", timestamp, timestamp))
        return self.get(session_id)

    def get(self, session_id):
        with transaction(self._connect()) as db:
            row = db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown KRONOS session: {session_id}")
        return dict(row)

    def append_message(self, session_id, role, content, metadata=None):
        timestamp = now()
        with transaction(self._connect()) as db:
            if not db.execute("SELECT 1 FROM sessions WHERE session_id=?", (session_id,)).fetchone():
                raise KeyError(f"Unknown KRONOS session: {session_id}")
            db.execute("INSERT INTO messages(session_id,role,content,metadata_json,created_at) VALUES(?,?,?,?,?)",
                       (session_id, role, content, json.dumps(metadata or {}, ensure_ascii=False), timestamp))
            db.execute("UPDATE sessions SET updated_at=? WHERE session_id=?", (timestamp, session_id))

    def messages(self, session_id, *, limit=100):
        with transaction(self._connect()) as db:
            rows = db.execute("SELECT role,content,metadata_json,created_at FROM messages "
                              "WHERE session_id=? ORDER BY message_id DESC LIMIT ?", (session_id, limit)).fetchall()
        return [{"role": row[0], "content": row[1], "metadata": json.loads(row[2]), "created_at": row[3]}
                for row in reversed(rows)]

    def set_status(self, session_id, status):
        if status not in {"active", "completed", "cancelled", "failed"}:
            raise ValueError(f"Invalid session status: {status}")
        with transaction(self._connect()) as db:
            updated = db.execute("UPDATE sessions SET status=?,updated_at=? WHERE session_id=?",
                                 (status, now(), session_id)).rowcount
            if not updated:
                raise KeyError(f"Unknown KRONOS session: {session_id}")

    def create_task(self, session_id, *, max_steps=8, state=None):
        if not 1 <= max_steps <= 32:
            raise ValueError("Task max_steps must be between 1 and 32")
        task_id, timestamp = str(uuid.uuid4()), now()
        with transaction(self._connect()) as db:
            if not db.execute("SELECT 1 FROM sessions WHERE session_id=?", (session_id,)).fetchone():
                raise KeyError(f"Unknown KRONOS session: {session_id}")
            db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?)",
                       (task_id, session_id, "pending", 0, max_steps,
                        json.dumps(state or {}, ensure_ascii=False), timestamp, timestamp))
        return self.get_task(task_id)

    def get_task(self, task_id):
        with transaction(self._connect()) as db:
            row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(f"Unknown KRONOS task: {task_id}")
        item = dict(row)
        item["state"] = json.loads(item.pop("state_json"))
        return item

    def advance_task(self, task_id, *, status="running", state=None):
        task = self.get_task(task_id)
        steps = task["step_count"] + 1
        if steps > task["max_steps"]:
            raise RuntimeError("Task step limit reached")
        with transaction(self._connect()) as db:
            db.execute("UPDATE tasks SET status=?,step_count=?,state_json=?,updated_at=? WHERE task_id=?",
                       (status, steps, json.dumps(task["state"] if state is None else state), now(), task_id))
        return self.get_task(task_id)
