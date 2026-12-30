"""Headless-testable controller, wizard state, and Ubuntu GNOME tool launcher for UniKit GUI."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends.autostart import StartupAppEntry
from unikit.backends.base import CleanCandidate, InstalledApp
from unikit.backends.network_dns import DnsStatus
from unikit.backends.power_lenovo import PowerStatus
from unikit.backends.zram import ZramStatus
from unikit.core.config import UniKitConfig
from unikit.core.events import CancellationToken, ProgressEvent
from unikit.core.support_summary import build_safe_system_summary
from unikit.core.updater import (
    UpdateCheckResult,
    get_installed_version,
    validate_github_url,
)
from unikit.interfaces.cli.commands import CliServices, build_default_services
from unikit.modules.apps import (
    AppFilter,
    DeepCleanPreview,
    PackageSourcesStatus,
    SandboxPermissionState,
    UninstallPreview,
)
from unikit.modules.backup import SnapshotReadiness, SnapshotToolStatus
from unikit.modules.cleaner import CleanerPreview
from unikit.modules.gaming import GamingStatus
from unikit.modules.integrations import (
    ProtonVpnStatus,
    VirtManagerStatus,
    WaydroidStatus,
    ZeroTierNetwork,
)

EventCallback = Callable[[ProgressEvent], None]


@dataclass(frozen=True, slots=True)
class SidebarItem:
    """Navigation item displayed in the main Ubuntu GNOME sidebar."""

    id: str
    title: str
    icon_name: str
    available: bool = True
    phase_note: str = ""


SIDEBAR_PAGES: tuple[SidebarItem, ...] = (
    SidebarItem("dashboard", "Dashboard", "utilities-system-monitor-symbolic", True),
    SidebarItem("apps", "Applications", "system-software-install-symbolic", True),
    SidebarItem("cleaner", "Cleaner", "edit-clear-all-symbolic", True),
    SidebarItem("gpu", "GPU, Media & Audio", "video-display-symbolic", True),
    SidebarItem("gaming", "Gaming", "input-gaming-symbolic", True),
    SidebarItem("power", "Power & Battery", "battery-good-symbolic", True),
    SidebarItem("integrations", "Integrations & DNS", "network-workgroup-symbolic", True),
    SidebarItem("backup", "Backup & Restore", "drive-harddisk-symbolic", True),
    SidebarItem("settings", "Settings", "emblem-system-symbolic", True),
    SidebarItem("updates", "Updates & About", "software-update-available-symbolic", True),
)

SOURCE_BADGES: dict[str, str] = {
    "apt": "APT",
    "flatpak": "Flatpak",
    "snap": "Snap",
    "appimage": "AppImage",
}

GNOME_TOOL_COMMANDS: dict[str, tuple[str, ...]] = {
    "system-monitor": ("gnome-system-monitor",),
    "software": ("gnome-software",),
    "app-center": ("snap-store",),
    "network-settings": ("gnome-control-center", "network"),
    "power-settings": ("gnome-control-center", "power"),
    "privacy-settings": ("gnome-control-center", "privacy"),
    "applications-settings": ("gnome-control-center", "applications"),
    "firewall-settings": ("gufw",),
    "timeshift": ("timeshift-launcher",),
    "btrfs-assistant": ("btrfs-assistant",),
    "virt-manager": ("virt-manager",),
}


class GnomeToolLauncher:
    """Launches whitelisted native Ubuntu GNOME tools without using a shell."""

    def __init__(
        self,
        *,
        which_fn: Callable[[str], str | None] = shutil.which,
        spawn_fn: Callable[[tuple[str, ...]], Any] | None = None,
    ) -> None:
        self._which = which_fn
        self._spawn = spawn_fn or self._default_spawn

    @staticmethod
    def _default_spawn(argv: tuple[str, ...]) -> Any:
        return subprocess.Popen(argv, start_new_session=True)

    def _find_binary(self, binary: str) -> str | None:
        resolved = self._which(binary)
        if resolved is not None:
            return resolved
        # Snap apps (e.g., snap-store) may reside under /snap/bin even when a desktop
        # session PATH omits /snap/bin. Only probe host /snap/bin with default shutil.which.
        if self._which is shutil.which and "/" not in binary:
            snap_candidate = Path("/snap/bin") / binary
            if snap_candidate.is_file() and os.access(snap_candidate, os.X_OK):
                return str(snap_candidate)
        return None

    def _resolve_command(self, tool_id: str) -> tuple[str, ...]:
        if tool_id not in GNOME_TOOL_COMMANDS:
            raise ValueError(f"Unknown Ubuntu GNOME tool identifier: {tool_id!r}")
        argv = GNOME_TOOL_COMMANDS[tool_id]
        primary_bin = self._find_binary(argv[0])
        if primary_bin is not None:
            return (primary_bin, *argv[1:]) if primary_bin.startswith("/snap/bin/") else argv
        # Ubuntu 26.04 LTS replaced gnome-system-monitor with Resources (`resources`).
        if tool_id == "system-monitor":
            res_bin = self._find_binary("resources")
            if res_bin is not None:
                return (res_bin,) if res_bin.startswith("/snap/bin/") else ("resources",)
        # Seamless fallback across GNOME Software, Ubuntu App Center (snap-store), & ubuntu-software.
        if tool_id == "software":
            for candidate in ("snap-store", "ubuntu-software"):
                found = self._find_binary(candidate)
                if found is not None:
                    return (found,) if found.startswith("/snap/bin/") else (candidate,)
        if tool_id == "app-center":
            for candidate in ("gnome-software", "ubuntu-software"):
                found = self._find_binary(candidate)
                if found is not None:
                    return (found,) if found.startswith("/snap/bin/") else (candidate,)
        return argv

    def is_available(self, tool_id: str) -> bool:
        """Return True if the whitelisted Ubuntu GNOME tool binary exists on PATH."""
        if tool_id not in GNOME_TOOL_COMMANDS:
            return False
        argv = self._resolve_command(tool_id)
        return self._find_binary(argv[0]) is not None

    def launch(self, tool_id: str) -> tuple[str, ...]:
        """Validate and launch a whitelisted native Ubuntu GNOME tool."""
        argv = self._resolve_command(tool_id)
        if self._find_binary(argv[0]) is None:
            raise FileNotFoundError(
                f"Ubuntu tool '{argv[0]}' is not installed or not available on PATH."
            )
        self._spawn(argv)
        return argv


@dataclass(slots=True)
class CleanerWizardState:
    """Tracks the 3-stage Safe Cleaner wizard state (1=Scan, 2=Preview, 3=Execute)."""

    stage: int = 1
    candidates: list[CleanCandidate] | None = None
    selected_ids: list[str] | None = None
    preview: CleanerPreview | None = None
    dry_run: bool = True
    include_browser_cache: bool = False

    def __post_init__(self) -> None:
        if self.candidates is None:
            self.candidates = []
        if self.selected_ids is None:
            self.selected_ids = []

    def set_scan_results(self, candidates: Sequence[CleanCandidate]) -> None:
        """Store Stage 1 scan results and advance to Stage 2 (Preview)."""
        self.candidates = list(candidates)
        self.selected_ids = [item.id for item in candidates]
        self.preview = None
        self.stage = 2

    def build_preview(
        self,
        cleaner: Any,
        selected_ids: Sequence[str],
    ) -> CleanerPreview:
        """Build Stage 2 preview summary for selected candidate IDs."""
        self.selected_ids = list(selected_ids)
        preview: CleanerPreview = cleaner.preview(self.candidates or [], selected_ids=self.selected_ids)
        self.preview = preview
        self.stage = 3
        return preview

    def reset(self) -> None:
        """Reset wizard state back to Stage 1 (Scan)."""
        self.stage = 1
        self.candidates = []
        self.selected_ids = []
        self.preview = None


class GuiController:
    """Thin GUI controller forwarding user intent to UniKit Async Core."""

    def __init__(
        self,
        services: CliServices | None = None,
        *,
        launcher: GnomeToolLauncher | None = None,
    ) -> None:
        self.services = services or build_default_services()
        self.launcher = launcher or GnomeToolLauncher()
        self.cleaner_state = CleanerWizardState(
            dry_run=self.services.engine.config.default_dry_run,
            include_browser_cache=self.services.engine.config.enable_browser_cache_clean,
        )

    @staticmethod
    async def _consume(
        stream: AsyncIterator[ProgressEvent],
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        events: list[ProgressEvent] = []
        async for event in stream:
            events.append(event)
            if on_event is not None:
                on_event(event)
        return events

    async def load_dashboard(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> dict[str, Any]:
        """Fetch Doctor health checks and native Ubuntu GNOME tool availability."""
        report = await self.services.doctor.run_checks(token=token)
        tools = {tool_id: self.launcher.is_available(tool_id) for tool_id in GNOME_TOOL_COMMANDS}
        return {"report": report, "tools": tools}

    async def apply_quick_fix(
        self,
        fix_action: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Apply a whitelisted Quick Fix via SystemDoctor and UniKitEngine."""
        stream = self.services.doctor.apply_fix_job(fix_action, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    def launch_gnome_tool(self, tool_id: str) -> tuple[str, ...]:
        """Open a whitelisted native Ubuntu GNOME tool."""
        return self.launcher.launch(tool_id)

    async def list_apps(
        self,
        *,
        query: str = "",
        source: str | None = None,
        manual_only: bool = False,
        hide_system_libraries: bool = False,
        token: CancellationToken | None = None,
    ) -> list[InstalledApp]:
        """List installed applications across APT, Flatpak, Snap, and AppImage."""
        sources = frozenset({source}) if source else None
        return await self.services.apps.list_apps(
            app_filter=AppFilter(
                query=query,
                sources=sources,
                hide_system_libraries=hide_system_libraries,
            ),
            manually_installed_only=manual_only,
            token=token,
        )

    async def preview_deep_clean(
        self,
        app_id: str,
        *,
        token: CancellationToken | None = None,
    ) -> DeepCleanPreview:
        """Load curated Safe Deep-Clean preview checklist for an application."""
        return await self.services.apps.preview_deep_clean(app_id, token=token)

    async def run_deep_clean(
        self,
        app_id: str,
        *,
        selected_paths: Sequence[Path] | None = None,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Move selected leftover paths to Trash via AppManager."""
        stream = self.services.apps.execute_deep_clean_job(
            app_id,
            selected_paths=selected_paths,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def preview_uninstall(
        self,
        source: str,
        app_id: str,
        *,
        purge: bool = False,
        token: CancellationToken | None = None,
    ) -> UninstallPreview:
        """Build a read-only uninstall preview for an APT, Flatpak, Snap, or AppImage app."""
        return await self.services.apps.preview_uninstall(
            source, app_id, purge=purge, token=token
        )

    async def uninstall_app(
        self,
        source: str,
        app_id: str,
        *,
        purge: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Preview or safely uninstall an application through AppManager."""
        stream = self.services.apps.uninstall_app_job(
            source,
            app_id,
            purge=purge,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def scan_cleaner(
        self,
        *,
        include_browser_cache: bool | None = None,
        token: CancellationToken | None = None,
    ) -> list[CleanCandidate]:
        """Execute Stage 1 of the Safe Cleaner wizard."""
        use_browser = (
            self.cleaner_state.include_browser_cache
            if include_browser_cache is None
            else include_browser_cache
        )
        self.cleaner_state.include_browser_cache = use_browser
        candidates = await self.services.cleaner.scan(
            include_browser_cache=use_browser,
            token=token,
        )
        self.cleaner_state.set_scan_results(candidates)
        return candidates

    def preview_cleaner(self, selected_ids: Sequence[str]) -> CleanerPreview:
        """Execute Stage 2 of the Safe Cleaner wizard."""
        return self.cleaner_state.build_preview(self.services.cleaner, selected_ids)

    async def execute_cleaner(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Execute Stage 3 of the Safe Cleaner wizard."""
        effective_dry_run = self.cleaner_state.dry_run if dry_run is None else dry_run
        stream = self.services.cleaner.execute_job(
            self.cleaner_state.candidates or [],
            self.cleaner_state.selected_ids or [],
            dry_run=effective_dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def detect_snapshots(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[SnapshotToolStatus]:
        """Detect Timeshift and Snapper availability for the Backup page."""
        assert self.services.backup is not None
        return await self.services.backup.detect_snapshot_tools(token=token)

    async def load_snapshot_readiness(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> SnapshotReadiness:
        """Inspect root filesystem (ext4/Btrfs) and Timeshift/Snapper readiness."""
        assert self.services.backup is not None
        return await self.services.backup.inspect_snapshot_readiness(token=token)

    async def install_snapshot_tool(
        self,
        tool: str,
        *,
        allow_non_btrfs: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install Timeshift or Snapper (+ Btrfs Assistant) via privileged daemon."""
        assert self.services.backup is not None
        stream = self.services.backup.install_snapshot_tool_job(
            tool,
            allow_non_btrfs=allow_non_btrfs,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def export_backup(
        self,
        output_path: Path | None = None,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Export installed package lists and dotfile metadata to JSON."""
        assert self.services.backup is not None
        stream = self.services.backup.export_bundle_job(
            output_path,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def inspect_backup(
        self,
        bundle_path: Path,
        *,
        token: CancellationToken | None = None,
    ) -> Any:
        """Load and validate an exported UniKit backup JSON bundle."""
        assert self.services.backup is not None
        return await self.services.backup.inspect_bundle(bundle_path, token=token)

    async def preview_restore_backup(
        self,
        bundle_path: Path,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Compute missing packages from a backup bundle (defaults to safe dry-run)."""
        assert self.services.backup is not None
        stream = self.services.backup.restore_bundle_job(
            bundle_path,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    def get_config(self) -> UniKitConfig:
        """Return the currently loaded UniKitConfig."""
        return self.services.engine.config

    async def save_config(
        self,
        config: UniKitConfig,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Validate and save user settings through UniKitEngine."""
        stream = self.services.engine.save_config_job(config, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def load_gpu_media(self, *, token: CancellationToken | None = None) -> dict[str, Any]:
        """Load read-only GPU hardware, driver, Secure Boot, and VA-API status."""
        assert self.services.gpu is not None
        return await self.services.gpu.get_overview(token=token)

    async def switch_gpu_driver(
        self,
        flavor: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Switch GPU driver flavor via privileged daemon."""
        assert self.services.gpu is not None
        stream = self.services.gpu.switch_driver_job(flavor, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def install_media_preset(
        self,
        preset: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install a whitelisted media acceleration driver preset."""
        assert self.services.gpu is not None
        stream = self.services.gpu.install_media_preset_job(preset, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def configure_browser_accel(
        self,
        browser: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Enable browser hardware acceleration with backup."""
        assert self.services.gpu is not None
        stream = self.services.gpu.configure_browser_accel_job(
            browser, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def reset_browser_accel(
        self,
        browser: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Reset browser hardware acceleration to default."""
        assert self.services.gpu is not None
        stream = self.services.gpu.reset_browser_accel_job(browser, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def apply_app_offload(
        self,
        desktop_id: str,
        *,
        use_nvidia_env: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Enable Wayland per-app discrete GPU offload via local .desktop override."""
        assert self.services.gpu is not None
        stream = self.services.gpu.apply_app_offload_job(
            desktop_id,
            use_nvidia_env=use_nvidia_env,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def reset_app_offload(
        self,
        desktop_id: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Reset per-app GPU offload by restoring backup or moving override to Trash."""
        assert self.services.gpu is not None
        stream = self.services.gpu.reset_app_offload_job(
            desktop_id, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def enable_clean_mic(
        self,
        *,
        source_name: str | None = None,
        channel_mode: str = "fl",
        hw_gain_percent: int | None = 28,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Enable user-space PipeWire WebRTC Clean Mic DSP."""
        assert self.services.gpu is not None
        stream = self.services.gpu.enable_clean_mic_job(
            source_name=source_name,
            channel_mode=channel_mode,
            hw_gain_percent=hw_gain_percent,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def disable_clean_mic(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Revert PipeWire WebRTC Clean Mic DSP via Trash and PipeWire restart."""
        assert self.services.gpu is not None
        stream = self.services.gpu.disable_clean_mic_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def load_power(self, *, token: CancellationToken | None = None) -> PowerStatus:
        """Load laptop thermal profile and Lenovo battery charging state."""
        assert self.services.power is not None
        return await self.services.power.get_status(token=token)

    async def load_gaming_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> GamingStatus:
        """Inspect Ubuntu gaming readiness for Steam, Lutris, Vulkan, and extras."""
        assert self.services.gaming is not None
        return await self.services.gaming.inspect_status(token=token)

    async def install_steam(
        self,
        method: str = "apt",
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install Steam via Native APT or Flatpak (Flathub)."""
        assert self.services.gaming is not None
        stream = self.services.gaming.install_steam_job(
            method=method, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def install_lutris(
        self,
        method: str = "flatpak",
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install Lutris via Flatpak (Flathub) or Native APT (multiverse)."""
        assert self.services.gaming is not None
        stream = self.services.gaming.install_lutris_job(
            method=method, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def install_gaming_extras(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install GameMode (+ 32-bit libs), MangoHud, and vulkan-tools."""
        assert self.services.gaming is not None
        stream = self.services.gaming.install_gaming_extras_job(
            dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def set_steam_hybrid_gpu(
        self,
        mode: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Configure Steam GUI GPU preference on hybrid Intel/AMD + NVIDIA laptops."""
        assert self.services.gaming is not None
        stream = self.services.gaming.set_steam_hybrid_gpu_job(
            mode, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def reset_steam_hybrid_gpu(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Restore Steam's backed-up desktop entry or move override to Trash."""
        assert self.services.gaming is not None
        stream = self.services.gaming.reset_steam_hybrid_gpu_job(
            dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def set_power_profile(
        self,
        profile: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Change system performance profile via privileged daemon."""
        assert self.services.power is not None
        stream = self.services.power.set_performance_profile_job(
            profile, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def set_charging_mode(
        self,
        mode: str,
        *,
        persist: bool = True,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Change Lenovo battery charging mode via privileged daemon."""
        assert self.services.power is not None
        stream = self.services.power.set_charging_mode_job(
            mode, persist=persist, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def list_sandbox_permissions(
        self,
        source: str,
        app_id: str,
        *,
        token: CancellationToken | None = None,
    ) -> list[SandboxPermissionState]:
        """List curated sandbox permissions for a Flatpak or Snap app."""
        assert self.services.sandbox is not None
        return await self.services.sandbox.list_permissions(source, app_id, token=token)

    async def toggle_sandbox_permission(
        self,
        source: str,
        app_id: str,
        permission_id: str,
        *,
        enabled: bool,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Toggle a Flatpak/Snap sandbox permission."""
        assert self.services.sandbox is not None
        stream = self.services.sandbox.toggle_permission_job(
            source, app_id, permission_id, enabled=enabled, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def load_package_sources(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> PackageSourcesStatus:
        """Inspect Flatpak/Flathub readiness and Snap preflight state."""
        assert self.services.sources is not None
        return await self.services.sources.inspect_status(token=token)

    async def setup_flatpak(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install Flatpak, GNOME Software Flatpak plugin, and Flathub remote."""
        assert self.services.sources is not None
        stream = self.services.sources.setup_flatpak_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def remove_snap(
        self,
        *,
        allow_no_browser: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Run guided safe Snap removal with APT pin (reversible via restore_snap)."""
        assert self.services.sources is not None
        stream = self.services.sources.remove_snap_job(
            allow_no_browser=allow_no_browser, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def restore_snap(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Re-enable Snap by removing the nosnap APT pin and reinstalling snapd."""
        assert self.services.sources is not None
        stream = self.services.sources.restore_snap_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def load_browsers_install_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> dict[str, Any]:
        """Inspect installed browsers and Flathub readiness for the Web Browsers tab."""
        assert self.services.sources is not None
        browsers = await self.services.sources.inspect_browsers(token=token)
        sources = await self.services.sources.inspect_status(token=token)
        return {"browsers": browsers, "flathub_configured": sources.flatpak.flathub_configured}

    async def install_browser(
        self,
        browser: str,
        method: str = "apt",
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install or reinstall Firefox, Google Chrome, Brave, or Chromium."""
        assert self.services.sources is not None
        stream = self.services.sources.install_browser_job(
            browser, method=method, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def load_dns_status(self, *, token: CancellationToken | None = None) -> DnsStatus:
        """Inspect Global Private DNS drop-in and active VPN DNS links."""
        assert self.services.dns is not None
        return await self.services.dns.get_status(token=token)

    async def apply_dns_preset(
        self,
        preset_id: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Apply or reset Global Private DNS preset via privileged daemon."""
        assert self.services.dns is not None
        stream = self.services.dns.apply_preset_job(preset_id, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def flush_dns_cache(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Flush systemd-resolved DNS cache via privileged daemon."""
        assert self.services.dns is not None
        stream = self.services.dns.flush_cache_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def load_waydroid_status(
        self, *, token: CancellationToken | None = None
    ) -> WaydroidStatus:
        """Inspect Waydroid status and Wayland compatibility."""
        assert self.services.waydroid is not None
        return await self.services.waydroid.get_status(token=token)

    async def control_waydroid(
        self,
        action: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Start, stop, or restart Waydroid session."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.control_session_job(action, dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def open_waydroid_ui(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Launch the Waydroid full Android UI window detached."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.show_full_ui_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def fix_waydroid_network(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Apply UFW waydroid0 network fix via privileged daemon."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.fix_network_ufw_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def set_waydroid_multi_window(
        self,
        enabled: bool,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Toggle Waydroid multi-window desktop integration mode."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.set_multi_window_job(
            enabled, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def install_waydroid_apk(
        self,
        apk_path: Path,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Validate and install an Android APK file into Waydroid."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.install_apk_job(
            apk_path, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def setup_waydroid(
        self,
        variant: str = "gapps",
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install Waydroid from official repo.waydro.id and initialize Android 13 image."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.setup_waydroid_job(
            variant=variant, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def install_waydroid_arm(
        self,
        layer: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install SHA-256 verified libhoudini or libndk ARM64+ARM32 overlay via daemon."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.install_arm_translation_job(
            layer, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def remove_waydroid_arm(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Remove Waydroid ARM translation overlay and restore native x86_64 properties."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.remove_arm_translation_job(
            dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def set_waydroid_gpu_mode(
        self,
        mode: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Configure which GPU (iGPU, dGPU, auto, or SwiftShader software) Waydroid uses."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.set_gpu_mode_job(
            mode, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    def inspect_waydroid_storage(self) -> dict[str, Any]:
        """Inspect Waydroid Android internal storage existence and host read/write access."""
        assert self.services.waydroid is not None
        return self.services.waydroid.inspect_storage_access()

    def open_waydroid_storage(self, *, use_fallback: bool = False) -> Path:
        """Open Waydroid Android internal storage (or user root fallback) in Files."""
        assert self.services.waydroid is not None
        return self.services.waydroid.open_storage_folder(use_fallback=use_fallback)

    async def grant_waydroid_storage_access(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Grant safe POSIX ACL access to Waydroid internal storage via privileged daemon."""
        assert self.services.waydroid is not None
        stream = self.services.waydroid.grant_storage_access_job(
            dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def list_zerotier_networks(
        self, *, token: CancellationToken | None = None
    ) -> list[ZeroTierNetwork]:
        """List joined ZeroTier networks enriched with friendly aliases."""
        assert self.services.zerotier is not None
        return await self.services.zerotier.list_networks(token=token)

    def set_zerotier_alias(self, network_id: str, alias: str) -> dict[str, str]:
        """Store or remove a friendly alias for a ZeroTier network ID."""
        assert self.services.zerotier is not None
        return self.services.zerotier.set_alias(network_id, alias)

    async def join_zerotier_network(
        self,
        network_id: str,
        *,
        alias: str | None = None,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Join a validated ZeroTier network ID with optional alias."""
        assert self.services.zerotier is not None
        stream = self.services.zerotier.join_network_job(
            network_id, alias=alias, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def leave_zerotier_network(
        self,
        network_id: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Leave a validated ZeroTier network ID."""
        assert self.services.zerotier is not None
        stream = self.services.zerotier.leave_network_job(
            network_id, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def set_zerotier_setting(
        self,
        network_id: str,
        setting: str,
        *,
        enabled: bool,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Toggle allowDefault, allowDNS, or allowManaged on a ZeroTier network."""
        assert self.services.zerotier is not None
        stream = self.services.zerotier.set_network_setting_job(
            network_id, setting, enabled, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def load_protonvpn_status(
        self, *, token: CancellationToken | None = None
    ) -> ProtonVpnStatus:
        """Inspect Proton VPN app, WireGuard profiles, and stuck kill-switches."""
        assert self.services.protonvpn is not None
        return await self.services.protonvpn.get_status(token=token)

    async def import_proton_wireguard(
        self,
        conf_path: Path,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Import a WireGuard `.conf` file into NetworkManager."""
        assert self.services.protonvpn is not None
        stream = self.services.protonvpn.import_wireguard_job(
            conf_path, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def fix_proton_killswitch(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Remove stuck Proton VPN kill-switch interfaces via privileged daemon."""
        assert self.services.protonvpn is not None
        stream = self.services.protonvpn.fix_killswitch_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def load_virtmanager_status(
        self, *, token: CancellationToken | None = None
    ) -> VirtManagerStatus:
        """Inspect Ubuntu QEMU/KVM, libvirtd, default NAT network, and Virt-Manager readiness."""
        assert self.services.virtmanager is not None
        return await self.services.virtmanager.inspect_status(token=token)

    async def setup_virtmanager(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install & configure Virt-Manager, QEMU/KVM, libvirt, OVMF, and swtpm via daemon."""
        assert self.services.virtmanager is not None
        stream = self.services.virtmanager.setup_stack_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def fix_virtmanager_network(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Enable libvirtd, activate/autostart default NAT network, and allow virbr0 in UFW."""
        assert self.services.virtmanager is not None
        stream = self.services.virtmanager.fix_network_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    async def fix_virtmanager_groups(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Add calling desktop user to libvirt and kvm groups via privileged daemon."""
        assert self.services.virtmanager is not None
        stream = self.services.virtmanager.fix_user_groups_job(dry_run=dry_run, token=token)
        return await self._consume(stream, on_event=on_event)

    def get_installed_version(self) -> str:
        """Return the installed UniKit semantic version string."""
        if self.services.updater is not None:
            return self.services.updater.current_version
        return get_installed_version()

    async def check_app_updates(
        self,
        *,
        force: bool = False,
        allow_network: bool = True,
        token: CancellationToken | None = None,
    ) -> UpdateCheckResult:
        """Check GitHub Releases for updates matching the current Ubuntu LTS major series."""
        assert self.services.updater is not None
        return await self.services.updater.check_for_updates(
            force=force,
            allow_network=allow_network,
            token=token,
        )

    async def install_app_update(
        self,
        version: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Download, SHA-256 verify, LTS-check, install, and clean up a UniKit update via daemon."""
        assert self.services.updater is not None
        stream = self.services.updater.install_update_job(
            self.services.engine,
            version,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, on_event=on_event)

    async def set_auto_check_updates(
        self,
        enabled: bool,
        *,
        token: CancellationToken | None = None,
    ) -> list[ProgressEvent]:
        """Persist the auto_check_updates preference atomically to XDG config."""
        current = self.get_config()
        updated = UniKitConfig(
            schema_version=current.schema_version,
            trash_first_deep_clean=current.trash_first_deep_clean,
            enable_browser_cache_clean=current.enable_browser_cache_clean,
            auto_backup_before_major_ops=current.auto_backup_before_major_ops,
            persist_battery_charging_mode=current.persist_battery_charging_mode,
            default_dry_run=current.default_dry_run,
            auto_check_updates=bool(enabled),
            audit_log_retention_limit=current.audit_log_retention_limit,
            default_output_format=current.default_output_format,
            preferred_charging_mode=current.preferred_charging_mode,
            preferred_performance_profile=current.preferred_performance_profile,
            custom_backup_dir=current.custom_backup_dir,
        )
        return await self.save_config(updated, token=token)

    def open_external_url(self, url: str) -> str:
        """Open a strictly validated UniKit GitHub HTTPS URL in the user's browser."""
        safe_url = validate_github_url(url)
        opener = shutil.which("xdg-open") or shutil.which("gio")
        if opener is None:
            raise FileNotFoundError(
                "Neither 'xdg-open' nor 'gio' was found to open the browser."
            )
        argv = [opener, "open", safe_url] if Path(opener).name == "gio" else [opener, safe_url]
        subprocess.Popen(argv, start_new_session=True)
        return safe_url

    def launch_fresh_gui(self) -> tuple[str, ...]:
        """Spawn a detached fresh UniKit GUI process after a verified self-update."""
        import sys

        gui_bin = shutil.which("unikit-gui")
        argv: tuple[str, ...] = (
            (gui_bin,) if gui_bin else (sys.executable, "-m", "unikit.interfaces.gui")
        )
        subprocess.Popen(argv, start_new_session=True)
        return argv

    async def load_zram_status(self, *, token: CancellationToken | None = None) -> ZramStatus:
        """Inspect ZRAM memory compression, RAM total, and disk swap status."""
        assert self.services.power is not None
        return await self.services.power.get_zram_status(token=token)

    async def set_zram_enabled(
        self,
        enabled: bool,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Enable or disable ZRAM memory compression (systemd-zram-generator) via daemon."""
        assert self.services.power is not None
        stream = self.services.power.set_zram_enabled_job(
            enabled, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def install_office_fonts(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install open-source Office-compatible fonts (Carlito, Caladea, Liberation2) via daemon."""
        assert self.services.sources is not None
        stream = self.services.sources.install_office_fonts_job(
            dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def is_appimage_fuse2_installed(
        self, *, token: CancellationToken | None = None
    ) -> bool:
        """Check whether libfuse2t64/libfuse2 is installed for AppImage execution."""
        return await self.services.apps.is_appimage_fuse2_installed(token=token)

    async def register_appimage(
        self,
        source_path: Path,
        *,
        display_name: str | None = None,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Copy an .AppImage into ~/Applications (chmod +x) and add an Application Menu shortcut."""
        stream = self.services.apps.register_appimage_job(
            source_path, display_name=display_name, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def install_appimage_fuse2(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Install libfuse2t64 cleanly via daemon (safe alongside fuse3 & Ubuntu GNOME)."""
        stream = self.services.apps.install_appimage_fuse2_job(
            dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def load_startup_apps(
        self, *, token: CancellationToken | None = None
    ) -> list[StartupAppEntry]:
        """List non-essential user and system FreeDesktop startup applications."""
        return await self.services.apps.list_startup_apps(token=token)

    async def set_startup_app_enabled(
        self,
        desktop_id: str,
        enabled: bool,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Enable or disable a startup application safely in ~/.config/autostart/."""
        stream = self.services.apps.set_startup_app_enabled_job(
            desktop_id, enabled, dry_run=dry_run, token=token
        )
        return await self._consume(stream, on_event=on_event)

    async def build_safe_system_summary(
        self, *, token: CancellationToken | None = None
    ) -> str:
        """Build a privacy-sanitized Markdown system summary for GitHub bug reports."""
        report = await self.services.doctor.run_checks(token=token)
        gpu_overview = (
            await self.services.gpu.get_overview(token=token)
            if self.services.gpu is not None
            else None
        )
        zram_st = (
            await self.services.power.get_zram_status(token=token)
            if self.services.power is not None
            else None
        )
        return build_safe_system_summary(
            app_version=self.get_installed_version(),
            gpu_overview=gpu_overview,
            zram_status=zram_st,
            doctor_report=report,
        )
