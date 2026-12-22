"""Single-concurrency, persistent per-target execution rate limiter."""

from contextlib import contextmanager
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def _connection(path):
    db = sqlite3.connect(path, timeout=10)
    try:
        with db:
            yield db
    finally:
        db.close()


class ExecutionLimitError(PermissionError):
    pass


class ExecutionLimiter:
    def __init__(self, db_path, *, window_seconds=60, lease_seconds=30):
        self.db_path = Path(db_path)
        self.window_seconds = window_seconds
        self.lease_seconds = lease_seconds
        with _connection(self.db_path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS execution_rate(target TEXT NOT NULL, "
                       "timestamp REAL NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS execution_rate_target_time "
                       "ON execution_rate(target,timestamp)")
            db.execute("CREATE TABLE IF NOT EXISTS active_operations(operation_id TEXT PRIMARY KEY, "
                       "target TEXT NOT NULL, started_at REAL NOT NULL)")

    @contextmanager
    def acquire(self, target, *, rate_limit_per_minute=12, max_concurrent=1):
        if not 1 <= max_concurrent <= 16 or rate_limit_per_minute < 1:
            raise ExecutionLimitError("Invalid KRONOS execution limits")
        operation_id = str(uuid.uuid4())
        reserved = False
        try:
            current = time.time()
            with _connection(self.db_path) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM active_operations WHERE started_at<?",
                           (current - self.lease_seconds,))
                active = db.execute("SELECT COUNT(*) FROM active_operations").fetchone()[0]
                if active >= max_concurrent:
                    raise ExecutionLimitError("KRONOS execution concurrency limit reached")
                db.execute("INSERT INTO active_operations VALUES(?,?,?)",
                           (operation_id, target, current))
                reserved = True
                db.execute("DELETE FROM execution_rate WHERE target=? AND timestamp<?",
                           (target, current - self.window_seconds))
                count = db.execute("SELECT COUNT(*) FROM execution_rate WHERE target=?",
                                   (target,)).fetchone()[0]
                if count >= rate_limit_per_minute:
                    raise ExecutionLimitError("Per-target KRONOS request rate limit reached")
                db.execute("INSERT INTO execution_rate VALUES(?,?)", (target, current))
            yield
        finally:
            if reserved:
                with _connection(self.db_path) as db:
                    db.execute("DELETE FROM active_operations WHERE operation_id=?", (operation_id,))
