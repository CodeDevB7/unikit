"""Orchestrator for GPU driver switching, Wayland offload, and media/browser acceleration."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from unikit.backends.audio_mic import (
    ALLOWED_MIC_CHANNELS,
    DEFAULT_HW_GAIN_PERCENT,
    AudioMicBackend,
    AudioMicError,
    AudioMicValidationError,
    CleanMicStatus,
)
from unikit.backends.base import NvidiaDriverFlavor
from unikit.backends.gpu_hw import GpuHardwareBackend, GpuValidationError
from unikit.backends.media_accel import (
    ALLOWED_MEDIA_PRESETS,
    MediaAccelBackend,
    MediaValidationError,
)
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent


def _coerce_driver_flavor(flavor: NvidiaDriverFlavor | str) -> NvidiaDriverFlavor:
    if isinstance(flavor, NvidiaDriverFlavor):
        return flavor
    if isinstance(flavor, str):
        for item in NvidiaDriverFlavor:
            if item.value == flavor:
                return item
    allowed = ", ".join(item.value for item in NvidiaDriverFlavor)
    raise GpuValidationError(f"Invalid GPU driver flavor {flavor!r}. Expected one of: {allowed}.")


class GpuMediaManager:
    """Async Core manager for GPU driver switching, offload, VA-API, and browser acceleration."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        gpu_backend: GpuHardwareBackend | None = None,
        media_backend: MediaAccelBackend | None = None,
        audio_backend: AudioMicBackend | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
    ) -> None:
        self.engine = engine or UniKitEngine()
        self.gpu_backend = gpu_backend or GpuHardwareBackend()
        self.media_backend = media_backend or MediaAccelBackend(gpu_backend=self.gpu_backend)
        self.audio_backend = audio_backend or AudioMicBackend()
        self._daemon_client = daemon_client

    async def get_overview(self, *, token: CancellationToken | None = None) -> dict[str, Any]:
        """Collect read-only GPU, Secure Boot, offload tool, driver, VA-API, and mic diagnostics."""
        gpus = await self.gpu_backend.detect_gpus(token=token)
        active_nvidia = await self.gpu_backend.detect_active_nvidia_driver(
            gpus=gpus, token=token
        )
        secure_boot = await self.gpu_backend.check_secure_boot(token=token)
        offload_tools = await self.gpu_backend.detect_offload_tools(token=token)
        recommendation = await self.gpu_backend.inspect_driver_options(token=token)
        media_status = await self.media_backend.inspect_status(token=token)
        browser_statuses = await self.media_backend.inspect_browsers(
            vainfo_ok=media_status.vainfo_ok, token=token
        )
        mic_status = await self.audio_backend.inspect_status(token=token)
        return {
            "gpus": gpus,
            "active_nvidia_driver": active_nvidia,
            "secure_boot": secure_boot,
            "offload_tools": offload_tools,
            "driver_recommendation": recommendation,
            "media_status": media_status,
            "browser_statuses": browser_statuses,
            "mic_status": mic_status,
        }

    def switch_driver_job(
        self,
        flavor: NvidiaDriverFlavor | str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Switch GPU driver via org.unikit.Daemon with Secure Boot MOK & reboot notice."""
        selected = _coerce_driver_flavor(flavor)
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            sb = await self.gpu_backend.check_secure_boot(token=cancel_token)
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: validated switch to '{selected.value}'. "
                        "A reboot will be required after applying."
                    ),
                    percent=90.0,
                    payload={
                        "flavor": selected.value,
                        "dry_run": True,
                        "reboot_required": True,
                        "secure_boot_enabled": sb.enabled,
                        "mok_notice": sb.mok_notice,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Switching GPU driver to '{selected.value}' "
                    "(awaiting PolicyKit authorization and APT)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.set_gpu_driver(
                    selected.value, dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.set_gpu_driver(
                        selected.value, dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=f"{response.message} Reboot required to activate the new driver.",
                percent=95.0,
                payload={
                    "flavor": selected.value,
                    "dry_run": False,
                    "reboot_required": True,
                    "secure_boot_enabled": sb.enabled,
                    "mok_notice": sb.mok_notice,
                },
            )

        return self.engine.run_job(
            action="gpu.switch_driver",
            target=selected.value,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def apply_app_offload_job(
        self,
        desktop_id: str,
        *,
        use_nvidia_env: bool = False,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Enable Wayland per-app GPU offload via local `.desktop` override with backup."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            res = await self.gpu_backend.enable_app_offload(
                desktop_id,
                use_nvidia_env=use_nvidia_env,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Dry run: offload override prepared for {res.desktop_id}."
                    if effective_dry_run
                    else f"Enabled discrete GPU offload for {res.desktop_id}."
                ),
                percent=95.0,
                payload={
                    "desktop_id": res.desktop_id,
                    "target_path": str(res.target_path),
                    "backup_path": str(res.backup_path) if res.backup_path else None,
                    "dry_run": res.dry_run,
                },
            )

        return self.engine.run_job(
            action="gpu.app_offload",
            target=desktop_id,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def reset_app_offload_job(
        self,
        desktop_id: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Reset per-app GPU offload by restoring backup or moving override to Trash."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            res = await self.gpu_backend.reset_app_offload(
                desktop_id,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Dry run: ready to reset GPU offload for {res.desktop_id}."
                    if effective_dry_run
                    else f"Reset GPU offload for {res.desktop_id}."
                ),
                percent=95.0,
                payload={
                    "desktop_id": res.desktop_id,
                    "target_path": str(res.target_path),
                    "dry_run": res.dry_run,
                },
            )

        return self.engine.run_job(
            action="gpu.app_offload_reset",
            target=desktop_id,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_media_preset_job(
        self,
        preset: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install a whitelisted media/VA-API preset via org.unikit.Daemon."""
        if not isinstance(preset, str) or preset not in ALLOWED_MEDIA_PRESETS:
            allowed = ", ".join(sorted(ALLOWED_MEDIA_PRESETS))
            raise MediaValidationError(
                f"Invalid media preset {preset!r}. Expected one of: {allowed}."
            )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: media preset '{preset}' validated.",
                    percent=95.0,
                    payload={"preset": preset, "dry_run": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Installing '{preset}' via privileged daemon "
                    "(awaiting PolicyKit authorization and APT)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.install_media_preset(
                    preset, dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.install_media_preset(
                        preset, dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={"preset": preset, "dry_run": False, "ok": response.ok},
            )

        return self.engine.run_job(
            action="media.install_preset",
            target=preset,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def configure_browser_accel_job(
        self,
        browser: str,
        *,
        firefox_profile_dir: Path | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Configure browser hardware acceleration with automatic backup."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            res = await self.media_backend.configure_browser(
                browser,
                firefox_profile_dir=firefox_profile_dir,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=res.message,
                percent=95.0,
                payload={
                    "browser": res.browser,
                    "target_path": str(res.target_path),
                    "backup_path": str(res.backup_path) if res.backup_path else None,
                    "dry_run": res.dry_run,
                },
            )

        return self.engine.run_job(
            action="media.browser_accel",
            target=browser,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def reset_browser_accel_job(
        self,
        browser: str,
        *,
        firefox_profile_dir: Path | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Reset browser hardware acceleration to default via backup restore or Trash."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            res = await self.media_backend.reset_browser(
                browser,
                firefox_profile_dir=firefox_profile_dir,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=res.message,
                percent=95.0,
                payload={
                    "browser": res.browser,
                    "target_path": str(res.target_path),
                    "dry_run": res.dry_run,
                    "reset": True,
                },
            )

        return self.engine.run_job(
            action="media.browser_accel_reset",
            target=browser,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def enable_clean_mic_job(
        self,
        *,
        source_name: str | None = None,
        channel_mode: str = "fl",
        hw_gain_percent: int | None = DEFAULT_HW_GAIN_PERCENT,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Enable user-space PipeWire WebRTC Clean Mic DSP (phase-inversion, AEC, NS, AGC)."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if not effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message="Applying PipeWire WebRTC Clean Mic DSP and restarting PipeWire...",
                    percent=None,
                )
            res = await self.audio_backend.enable_clean_mic(
                source_name=source_name,
                channel_mode=channel_mode,
                hw_gain_percent=hw_gain_percent,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=res["message"],
                percent=95.0,
                payload=res,
            )

        return self.engine.run_job(
            action="audio.clean_mic_enable",
            target=source_name or "auto",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def disable_clean_mic_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Disable PipeWire WebRTC Clean Mic DSP (Trash-first revert + PipeWire restart)."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if not effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message="Reverting PipeWire Clean Mic DSP (moving config to Trash)...",
                    percent=None,
                )
            res = await self.audio_backend.disable_clean_mic(
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=res["message"],
                percent=95.0,
                payload=res,
            )

        return self.engine.run_job(
            action="audio.clean_mic_disable",
            target="clean_mic_source",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )


__all__ = [
    "ALLOWED_MIC_CHANNELS",
    "DEFAULT_HW_GAIN_PERCENT",
    "AudioMicBackend",
    "AudioMicError",
    "AudioMicValidationError",
    "CleanMicStatus",
    "GpuMediaManager",
]
