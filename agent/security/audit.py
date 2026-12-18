"""Append-only JSONL audit log: every proposal, policy decision, human decision and result."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | None):
        self.path = Path(path) if path else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, run_id: str, event: str, **data) -> None:
        if not self.path:
            return
        rec = {"ts": datetime.now(timezone.utc).isoformat(), "run_id": run_id, "event": event, **data}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")