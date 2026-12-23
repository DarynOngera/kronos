"""Approval records bound to one assessment action."""

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


@contextmanager
def _connection(path):
    db = sqlite3.connect(path, timeout=10)
    try:
        with db:
            yield db
    finally:
        db.close()


def request_digest(tool_name, target, arguments):
    payload = json.dumps({"tool": tool_name, "target": target, "arguments": arguments},
                         sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class ApprovalManager:
    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with _connection(self.db_path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS approvals(approval_id TEXT PRIMARY KEY, "
                       "assessment_id TEXT NOT NULL, tool_name TEXT NOT NULL, target TEXT NOT NULL, "
                       "request_digest TEXT NOT NULL, approved_by TEXT NOT NULL, created_at TEXT NOT NULL, "
                       "consumed INTEGER NOT NULL DEFAULT 0)")

    def approve(self, assessment_id, tool_name, target, arguments, *, approved_by):
        if not all(isinstance(item, str) and item.strip()
                   for item in (assessment_id, tool_name, target, approved_by)):
            raise ValueError("Approval identity fields must be nonempty strings")
        approval_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        with _connection(self.db_path) as db:
            db.execute("INSERT INTO approvals(approval_id,assessment_id,tool_name,target,request_digest,approved_by,created_at) "
                       "VALUES(?,?,?,?,?,?,?)", (approval_id, assessment_id, tool_name, target,
                       request_digest(tool_name, target, arguments), approved_by, timestamp))
        return approval_id

    def consume(self, assessment_id, tool_name, target, arguments):
        digest = request_digest(tool_name, target, arguments)
        with _connection(self.db_path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT approval_id FROM approvals WHERE assessment_id=? AND tool_name=? "
                             "AND target=? AND request_digest=? AND consumed=0 ORDER BY created_at LIMIT 1",
                             (assessment_id, tool_name, target, digest)).fetchone()
            if row is None:
                return False
            db.execute("UPDATE approvals SET consumed=1 WHERE approval_id=?", (row[0],))
            return True

    def available(self, assessment_id, tool_name, target, arguments):
        digest = request_digest(tool_name, target, arguments)
        with _connection(self.db_path) as db:
            row = db.execute("SELECT 1 FROM approvals WHERE assessment_id=? AND tool_name=? "
                             "AND target=? AND request_digest=? AND consumed=0 LIMIT 1",
                             (assessment_id, tool_name, target, digest)).fetchone()
        return row is not None
