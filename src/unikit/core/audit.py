"""Structured JSONL audit logger for system-modifying operations."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from unikit.core.config import get_xdg_paths


@dataclass(slots=True)
class AuditEntry:
    action: str
    target: str
    status: str
    dry_run: bool = False
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )


class AuditLogger:
    """Appends immutable audit records to an XDG-compliant JSONL file."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path or get_xdg_paths().audit_log_file

    def record(self, entry: AuditEntry) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False, default=str) + "\n")

    def read_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines[-limit:]]
