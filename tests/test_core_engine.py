"""Starter unit tests for UniKit Core, daemon validation, Lenovo power, and DNS drop-in."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from unikit.backends.base import ChargingMode, NvidiaDriverFlavor
from unikit.backends.media_accel import SUPPORTED_BROWSERS
from unikit.backends.network_dns import render_resolved_dropin
from unikit.backends.power_lenovo import resolve_ideapad_sysfs_states
from unikit.core.audit import AuditLogger
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, JobStatus, ProgressEvent
from unikit.daemon.service import validate_package_name


def test_engine_completes_and_writes_audit_log(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    engine = UniKitEngine(audit_logger=audit)

    async def sample_worker(job_id: str, token: CancellationToken):
        yield ProgressEvent(job_id=job_id, message="Step 1", percent=50.0)

    async def run():
        return [
            ev
            async for ev in engine.run_job(
                action="clean.scan",
                target="apt-cache",
                worker=sample_worker,
                dry_run=True,
            )
        ]

    events = asyncio.run(run())
    assert events[0].status == JobStatus.RUNNING
    assert events[-1].status == JobStatus.COMPLETED
    assert events[-1].percent == 100.0

    records = audit.read_recent()
    assert len(records) == 1
    assert records[0]["action"] == "clean.scan"
    assert records[0]["dry_run"] is True


def test_engine_supports_cancellation(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    engine = UniKitEngine(audit_logger=audit)
    token = CancellationToken()

    async def cancellable_worker(job_id: str, cancel_token: CancellationToken):
        cancel_token.cancel()
        yield ProgressEvent(job_id=job_id, message="Cancelled mid-run", percent=25.0)

    async def run():
        return [
            ev
            async for ev in engine.run_job(
                action="apps.uninstall",
                target="vlc",
                worker=cancellable_worker,
                token=token,
            )
        ]

    events = asyncio.run(run())
    assert events[-1].status == JobStatus.CANCELLED
    assert audit.read_recent()[-1]["status"] == "cancelled"


def test_validate_package_name_blocks_shell_injection() -> None:
    assert validate_package_name("firefox-esr") == "firefox-esr"
    with pytest.raises(ValueError):
        validate_package_name("vlc; rm -rf /")


def test_lenovo_charging_modes_are_mutually_exclusive() -> None:
    assert resolve_ideapad_sysfs_states(ChargingMode.CONSERVATION) == {
        "conservation_mode": 1,
        "rapid_charge": 0,
    }
    assert resolve_ideapad_sysfs_states(ChargingMode.RAPID) == {
        "conservation_mode": 0,
        "rapid_charge": 1,
    }
    assert resolve_ideapad_sysfs_states(ChargingMode.NORMAL) == {
        "conservation_mode": 0,
        "rapid_charge": 0,
    }


def test_nvidia_driver_flavors_and_supported_browsers() -> None:
    assert {f.value for f in NvidiaDriverFlavor} == {
        "nouveau",
        "nvidia-open",
        "nvidia-proprietary",
    }
    assert {"firefox", "google-chrome", "chromium"}.issubset(set(SUPPORTED_BROWSERS))


def test_dns_dropin_renderer() -> None:
    conf = render_resolved_dropin("cloudflare")
    assert "[Resolve]" in conf
    assert "1.1.1.1#cloudflare-dns.com" in conf
    assert "DNSOverTLS=yes" in conf
    with pytest.raises(ValueError):
        render_resolved_dropin("unknown-provider")
