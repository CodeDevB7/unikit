"""Laptop power profile and Lenovo battery charging manager (Task 5.4)."""

from __future__ import annotations

from collections.abc import AsyncIterator

from unikit.backends.base import ChargingMode, PerformanceProfile
from unikit.backends.power_lenovo import (
    LenovoPowerBackend,
    PowerBackendError,
    PowerStatus,
    PowerValidationError,
)
from unikit.backends.zram import ZramBackend, ZramStatus
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent


def _coerce_profile(profile: PerformanceProfile | str) -> PerformanceProfile:
    if isinstance(profile, PerformanceProfile):
        return profile
    if isinstance(profile, str):
        for item in PerformanceProfile:
            if item.value == profile:
                return item
    allowed = ", ".join(item.value for item in PerformanceProfile)
    raise PowerValidationError(
        f"Invalid performance profile {profile!r}. Expected one of: {allowed}."
    )


def _coerce_charging_mode(mode: ChargingMode | str) -> ChargingMode:
    if isinstance(mode, ChargingMode):
        return mode
    if isinstance(mode, str):
        for item in ChargingMode:
            if item.value == mode:
                return item
    allowed = ", ".join(item.value for item in ChargingMode)
    raise PowerValidationError(
        f"Invalid charging mode {mode!r}. Expected one of: {allowed}."
    )


class PowerManager:
    """Async Core manager delegating power and battery writes to org.unikit.Daemon."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        backend: LenovoPowerBackend | None = None,
        zram_backend: ZramBackend | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
    ) -> None:
        self.engine = engine or UniKitEngine()
        self.backend = backend or LenovoPowerBackend()
        self.zram_backend = zram_backend or ZramBackend()
        self._daemon_client = daemon_client

    async def get_status(self, *, token: CancellationToken | None = None) -> PowerStatus:
        """Read current thermal profile and Lenovo battery charging capabilities."""
        return await self.backend.read_status(token=token)

    async def get_zram_status(self, *, token: CancellationToken | None = None) -> ZramStatus:
        """Read current ZRAM memory compression, RAM total, and swap status."""
        return await self.zram_backend.inspect_status(token=token)

    def set_performance_profile_job(
        self,
        profile: PerformanceProfile | str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Switch system performance profile via org.unikit.Daemon."""
        selected = _coerce_profile(profile)
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: performance profile '{selected.value}' validated.",
                    percent=95.0,
                    payload={"profile": selected.value, "dry_run": True},
                )
                return

            if self._daemon_client is not None:
                response = await self._daemon_client.set_power_profile(
                    selected.value, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.set_power_profile(
                        selected.value, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={"profile": selected.value, "dry_run": False, "ok": response.ok},
            )

        return self.engine.run_job(
            action="power.set_profile",
            target=selected.value,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def set_charging_mode_job(
        self,
        mode: ChargingMode | str,
        *,
        persist: bool | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Apply a mutually exclusive Lenovo battery charging mode via org.unikit.Daemon."""
        selected = _coerce_charging_mode(mode)
        effective_persist = (
            self.engine.config.persist_battery_charging_mode if persist is None else persist
        )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            status = await self.backend.read_status(token=cancel_token)
            if not status.battery_controls_supported:
                raise PowerBackendError(
                    "Lenovo battery charging controls are not supported on this hardware."
                )
            if selected not in status.supported_charging_modes:
                raise PowerBackendError(
                    f"Charging mode '{selected.value}' is not exposed by this laptop's firmware."
                )

            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: charging mode '{selected.value}' validated "
                        f"(persist={effective_persist})."
                    ),
                    percent=95.0,
                    payload={
                        "mode": selected.value,
                        "persist": effective_persist,
                        "dry_run": True,
                    },
                )
                return

            if self._daemon_client is not None:
                response = await self._daemon_client.set_battery_charging_mode(
                    selected.value, persist=effective_persist, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.set_battery_charging_mode(
                        selected.value, persist=effective_persist, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "mode": selected.value,
                    "persist": effective_persist,
                    "dry_run": False,
                    "ok": response.ok,
                },
            )

        return self.engine.run_job(
            action="power.set_charging_mode",
            target=selected.value,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def set_zram_enabled_job(
        self,
        enabled: bool,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Enable or disable ZRAM memory compression (systemd-zram-generator) via daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        repair_action = "zram-enable" if enabled else "zram-disable"

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                status = await self.zram_backend.inspect_status(token=cancel_token)
                if enabled and status.legacy_zram_config_installed:
                    msg = (
                        "Blocked: legacy 'zram-config' is installed. Remove 'zram-config' first "
                        "to prevent conflicting ZRAM services."
                    )
                    yield ProgressEvent(
                        job_id=job_id,
                        message=msg,
                        percent=95.0,
                        payload={
                            "ok": False,
                            "dry_run": True,
                            "action": repair_action,
                            "message": msg,
                        },
                    )
                    return
                msg = (
                    "Dry run: would install systemd-zram-generator (if missing), write "
                    "/etc/systemd/zram-generator.conf.d/99-unikit-zram.conf (zstd, min(ram/2, 8 GiB)), "
                    "and start zram0 without touching disk swap."
                    if enabled
                    else "Dry run: would stop zram0 and remove /etc/systemd/zram-generator.conf.d/99-unikit-zram.conf."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={"ok": True, "dry_run": True, "action": repair_action, "message": msg},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Enabling ZRAM memory compression (awaiting PolicyKit)..."
                    if enabled
                    else "Disabling ZRAM memory compression (awaiting PolicyKit)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    repair_action, dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        repair_action, dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "ok": response.ok,
                    "dry_run": False,
                    "action": repair_action,
                    "message": response.message,
                    **response.details,
                },
            )

        return self.engine.run_job(
            action="power.zram_enable" if enabled else "power.zram_disable",
            target="zram0",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
