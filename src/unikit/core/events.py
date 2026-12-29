"""Async event streaming and cancellation primitives for UniKit Core."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class JobStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass(slots=True)
class ProgressEvent:
    """Event emitted by Core jobs and consumed by GUI, CLI, and TUI."""

    job_id: str
    message: str
    percent: float | None = None
    status: JobStatus = JobStatus.RUNNING
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )


class CancellationToken:
    """Cooperative cancellation token passed into long-running Core jobs."""

    def __init__(self) -> None:
        self._cancelled = False

    @property
    def is_cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True
