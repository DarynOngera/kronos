"""Append-only harness event records."""

from datetime import datetime, timezone
import json
import threading
import uuid
from pathlib import Path


class EventStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def emit(self, event_type, *, assessment_id=None, session_id=None,
             task_id=None, actor="kronos", payload=None):
        event = {
            "schema_version": 1,
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "assessment_id": assessment_id,
            "session_id": session_id,
            "task_id": task_id,
            "actor": actor,
            "type": event_type,
            "payload": payload or {},
        }
        with self._lock, self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()
        return event

    def read(self, *, session_id=None):
        if not self.path.exists():
            return []
        events = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line]
        return [event for event in events if session_id is None or event.get("session_id") == session_id]
