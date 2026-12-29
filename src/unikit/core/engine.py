"""Async job orchestrator shared by GUI, CLI, and TUI."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from pathlib import Path

from unikit.core.audit import AuditEntry, AuditLogger
from unikit.core.config import (
    ConfigFormat,
    ConfigManager,
    UniKitConfig,
    resolve_config_path,
    validate_config,
)
from unikit.core.events import CancellationToken, JobStatus, ProgressEvent

JobCoroutine = Callable[[str, CancellationToken], AsyncIterator[ProgressEvent]]


class UniKitEngine:
    """Single execution engine ensuring consistent progress, cancellation, and audit logging."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        config: UniKitConfig | None = None,
        config_manager: ConfigManager | None = None,
    ) -> None:
        self.config_manager = config_manager or ConfigManager()
        self.config = validate_config(config) if config is not None else UniKitConfig()
        self.audit = audit_logger or AuditLogger(
            log_path=self.config_manager.paths.audit_log_file
        )

    async def run_job(
        self,
        action: str,
        target: str,
        worker: JobCoroutine,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        job_id = str(uuid.uuid4())
        cancel_token = token or CancellationToken()
        effective_dry_run = self.config.default_dry_run if dry_run is None else dry_run

        yield ProgressEvent(
            job_id=job_id,
            message=f"Starting {action} on {target}",
            percent=0.0,
            status=JobStatus.RUNNING,
            payload={"dry_run": effective_dry_run},
        )

        def record_cancelled() -> ProgressEvent:
            self.audit.record(
                AuditEntry(
                    action=action,
                    target=target,
                    status=JobStatus.CANCELLED.value,
                    dry_run=effective_dry_run,
                )
            )
            return ProgressEvent(
                job_id=job_id,
                message="Operation cancelled by user.",
                status=JobStatus.CANCELLED,
            )

        if cancel_token.is_cancelled:
            yield record_cancelled()
            return

        try:
            async for event in worker(job_id, cancel_token):
                yield event
                if cancel_token.is_cancelled:
                    yield record_cancelled()
                    return

            if cancel_token.is_cancelled:
                yield record_cancelled()
                return

            self.audit.record(
                AuditEntry(
                    action=action,
                    target=target,
                    status=JobStatus.COMPLETED.value,
                    dry_run=effective_dry_run,
                )
            )
            yield ProgressEvent(
                job_id=job_id,
                message=f"Completed: {action}",
                percent=100.0,
                status=JobStatus.COMPLETED,
            )
        except asyncio.CancelledError:
            yield record_cancelled()
            return
        except Exception as exc:
            self.audit.record(
                AuditEntry(
                    action=action,
                    target=target,
                    status=JobStatus.FAILED.value,
                    dry_run=effective_dry_run,
                    details={"error": str(exc)},
                )
            )
            yield ProgressEvent(
                job_id=job_id,
                message=f"Failed: {exc}",
                status=JobStatus.FAILED,
                payload={"error": str(exc)},
            )
            raise

    def load_config_job(
        self,
        path: Path | None = None,
        *,
        strict: bool = True,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Load and validate configuration asynchronously through the engine."""
        target, fmt = resolve_config_path(path, paths=self.config_manager.paths)

        async def worker(
            job_id: str, cancel_token: CancellationToken
        ) -> AsyncIterator[ProgressEvent]:
            self.config = await self.config_manager.load(
                path, strict=strict, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message="Configuration loaded.",
                percent=90.0,
                payload={"path": str(target), "format": fmt.value},
            )

        return self.run_job("config.load", str(target), worker, dry_run=False, token=token)

    def _write_config_job(
        self,
        action: str,
        config: UniKitConfig,
        path: Path | None,
        *,
        fmt: ConfigFormat | None,
        dry_run: bool | None,
        token: CancellationToken | None,
        success_message: str,
        dry_run_message: str,
    ) -> AsyncIterator[ProgressEvent]:
        target, effective_fmt = self.config_manager.resolve_target(path, fmt=fmt)
        effective_dry_run = self.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str, cancel_token: CancellationToken
        ) -> AsyncIterator[ProgressEvent]:
            validated = validate_config(config)
            saved_path = await self.config_manager.save(
                validated,
                target,
                fmt=effective_fmt,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            if not effective_dry_run:
                self.config = validated
            yield ProgressEvent(
                job_id=job_id,
                message=dry_run_message if effective_dry_run else success_message,
                percent=90.0,
                payload={
                    "path": str(saved_path),
                    "format": effective_fmt.value,
                    "dry_run": effective_dry_run,
                },
            )

        return self.run_job(
            action, str(target), worker, dry_run=effective_dry_run, token=token
        )

    def save_config_job(
        self,
        config: UniKitConfig,
        path: Path | None = None,
        *,
        fmt: ConfigFormat | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Validate and save configuration asynchronously with audit logging."""
        return self._write_config_job(
            "config.save",
            config,
            path,
            fmt=fmt,
            dry_run=dry_run,
            token=token,
            success_message="Configuration saved.",
            dry_run_message="Dry run: configuration validated; no files were modified.",
        )

    def reset_config_job(
        self,
        path: Path | None = None,
        *,
        fmt: ConfigFormat | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Reset configuration to defaults asynchronously with audit logging."""
        return self._write_config_job(
            "config.reset",
            UniKitConfig(),
            path,
            fmt=fmt,
            dry_run=dry_run,
            token=token,
            success_message="Configuration reset to defaults.",
            dry_run_message="Dry run: default configuration validated; no files were modified.",
        )
