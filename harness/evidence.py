"""Content-addressed evidence artifacts."""

import hashlib
import json
from pathlib import Path


class EvidenceStore:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def save(self, payload, *, assessment_id, session_id, kind, source_tool):
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        assessment_key = hashlib.sha256(assessment_id.encode()).hexdigest()[:16]
        session_key = hashlib.sha256(session_id.encode()).hexdigest()[:16]
        path = self.root / assessment_key / session_key / f"{digest}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        envelope = {"assessment_id": assessment_id, "session_id": session_id,
                    "evidence_type": kind, "source_tool": source_tool,
                    "sha256": digest, "payload": payload}
        if path.exists():
            existing = json.loads(path.read_text(encoding="utf-8"))
            if existing.get("sha256") != digest:
                raise RuntimeError("Evidence digest collision")
        else:
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8")
            temporary.replace(path)
        return {"path": str(path), "sha256": digest, "evidence_type": kind}
