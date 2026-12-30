"""Thin English CLI interface backed by UniKit Async Core (Phases 2-5)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import AsyncIterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from unikit import __version__
from unikit.backends.media_accel import ALLOWED_MEDIA_PRESETS, SUPPORTED_BROWSERS
from unikit.backends.network_dns import ALLOWED_DNS_PRESET_IDS
from unikit.core.config import load_config
from unikit.core.engine import UniKitEngine
from unikit.core.events import ProgressEvent
from unikit.core.support_summary import build_safe_system_summary
from unikit.core.updater import UpdateChecker
from unikit.modules.apps import (
    AppFilter,
    AppManager,
    PackageSourceManager,
    SandboxPermissionManager,
)
from unikit.modules.backup import BackupManager
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.gaming import GamingManager
from unikit.modules.gpu import GpuMediaManager
from unikit.modules.integrations import (
    ZEROTIER_ALLOWED_SETTINGS,
    DnsManager,
    ProtonVpnManager,
    VirtManagerController,
    WaydroidManager,
    ZeroTierManager,
)
from unikit.modules.power import PowerManager
from unikit.modules.troubleshooter import ALLOWED_FIX_ACTIONS, SystemDoctor


@dataclass(slots=True)
class CliServices:
    """Dependency container injected into the thin CLI, TUI, and GUI runners."""

    engine: UniKitEngine
    apps: AppManager
    cleaner: SafeCleaner
    doctor: SystemDoctor
    backup: BackupManager | None = None
    gpu: GpuMediaManager | None = None
    gaming: GamingManager | None = None
    power: PowerManager | None = None
    sandbox: SandboxPermissionManager | None = None
    sources: PackageSourceManager | None = None
    dns: DnsManager | None = None
    waydroid: WaydroidManager | None = None
    zerotier: ZeroTierManager | None = None
    protonvpn: ProtonVpnManager | None = None
    virtmanager: VirtManagerController | None = None
    updater: UpdateChecker | None = None

    def __post_init__(self) -> None:
        if self.backup is None:
            self.backup = BackupManager(engine=self.engine, apps=self.apps)
        if self.gpu is None:
            self.gpu = GpuMediaManager(engine=self.engine)
        if self.gaming is None:
            self.gaming = GamingManager(engine=self.engine)
        if self.power is None:
            self.power = PowerManager(engine=self.engine)
        if self.sandbox is None:
            self.sandbox = SandboxPermissionManager(engine=self.engine)
        if self.sources is None:
            self.sources = PackageSourceManager(engine=self.engine)
        if self.dns is None:
            self.dns = DnsManager(engine=self.engine)
        if self.waydroid is None:
            self.waydroid = WaydroidManager(engine=self.engine)
        if self.zerotier is None:
            self.zerotier = ZeroTierManager(engine=self.engine)
        if self.protonvpn is None:
            self.protonvpn = ProtonVpnManager(engine=self.engine)
        if self.virtmanager is None:
            self.virtmanager = VirtManagerController(engine=self.engine)
        if self.updater is None:
            self.updater = UpdateChecker()


def build_default_services() -> CliServices:
    """Construct default Core services loaded with the user's XDG configuration."""
    config = load_config()
    engine = UniKitEngine(config=config)
    apps = AppManager(engine=engine)
    return CliServices(
        engine=engine,
        apps=apps,
        cleaner=SafeCleaner(engine=engine),
        doctor=SystemDoctor(engine=engine),
        backup=BackupManager(engine=engine, apps=apps),
        gpu=GpuMediaManager(engine=engine),
        gaming=GamingManager(engine=engine),
        power=PowerManager(engine=engine),
        sandbox=SandboxPermissionManager(engine=engine),
        sources=PackageSourceManager(engine=engine),
        dns=DnsManager(engine=engine),
        waydroid=WaydroidManager(engine=engine),
        zerotier=ZeroTierManager(engine=engine),
        protonvpn=ProtonVpnManager(engine=engine),
    )


def format_bytes(num_bytes: int) -> str:
    """Format integer bytes into a beginner-friendly SI size string."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1000.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1000.0
    return f"{int(num_bytes)} B"


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _print_error(message: str, *, as_json: bool) -> int:
    if as_json:
        _print_json({"ok": False, "error": message})
    else:
        print(f"Error: {message}", file=sys.stderr)
    return 1


async def _collect_job_events(stream: AsyncIterator[ProgressEvent]) -> list[ProgressEvent]:
    return [event async for event in stream]


def _last_payload(events: list[ProgressEvent]) -> dict[str, Any]:
    for event in reversed(events):
        if event.payload:
            return dict(event.payload)
    return {}


def build_parser() -> argparse.ArgumentParser:
    """Build the UniKit CLI argument parser (English-only UX)."""
    parser = argparse.ArgumentParser(
        prog="unikit",
        description="UniKit — Native Ubuntu (GNOME / GTK 4) System Management Suite",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"unikit {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    # --- apps ---
    apps_parser = subparsers.add_parser(
        "apps",
        help="List, filter, manage permissions, or deep-clean installed applications",
    )
    apps_sub = apps_parser.add_subparsers(dest="apps_command")

    apps_list = apps_sub.add_parser(
        "list",
        help="List installed applications across APT, Flatpak, Snap, and AppImage",
    )
    apps_list.add_argument(
        "--source",
        action="append",
        choices=("apt", "flatpak", "snap", "appimage"),
        help="Filter by package source (can be specified multiple times)",
    )
    apps_list.add_argument("--search", default="", help="Search by ID, name, or summary")
    apps_list.add_argument(
        "--manual-only",
        action="store_true",
        help="Show only manually installed APT packages (hide automatic libraries)",
    )
    apps_list.add_argument(
        "--sort",
        choices=("name", "size", "source"),
        default="name",
        help="Sort order for listed applications",
    )
    apps_list.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_deep = apps_sub.add_parser(
        "deep-clean",
        help="Move curated user leftover data for an app to Trash",
    )
    apps_deep.add_argument("app_id", help="Application ID or key (e.g. firefox, vlc)")
    apps_deep.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview files and sizes without moving anything to Trash",
    )
    apps_deep.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_uninstall = apps_sub.add_parser(
        "uninstall",
        help="Preview or safely uninstall an APT, Flatpak, Snap, or AppImage application",
    )
    apps_uninstall.add_argument(
        "source",
        choices=("apt", "flatpak", "snap", "appimage"),
        help="Package source",
    )
    apps_uninstall.add_argument("app_id", help="Package name, Flatpak ID, Snap name, or AppImage ID")
    apps_uninstall.add_argument(
        "--purge",
        action="store_true",
        help="Purge config files (APT/Snap) or delete app user data (Flatpak)",
    )
    apps_uninstall.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview removal plan and warnings without uninstalling",
    )
    apps_uninstall.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_perms = apps_sub.add_parser(
        "permissions",
        help="Inspect or toggle simplified Flatpak/Snap sandbox permissions",
    )
    apps_perms.add_argument("source", choices=("flatpak", "snap"), help="Sandbox source")
    apps_perms.add_argument("app_id", help="Flatpak app ID or Snap name")
    perm_group = apps_perms.add_mutually_exclusive_group()
    perm_group.add_argument("--grant", help="Grant a curated permission ID")
    perm_group.add_argument("--revoke", help="Revoke a curated permission ID")
    apps_perms.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview permission changes without modifying overrides",
    )
    apps_perms.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_sources = apps_sub.add_parser(
        "sources",
        help="Inspect or configure Flatpak/Flathub and reversible Snap removal",
    )
    sources_sub = apps_sources.add_subparsers(dest="sources_command")

    src_status = sources_sub.add_parser("status", help="Inspect Flatpak and Snap source status")
    src_status.add_argument("--json", action="store_true", help="Output structured JSON")

    src_fp = sources_sub.add_parser(
        "setup-flatpak",
        help="Install Flatpak, GNOME Software Flatpak plugin, and Flathub remote",
    )
    src_fp.add_argument("--dry-run", action="store_true", help="Preview without installing")
    src_fp.add_argument("--json", action="store_true", help="Output structured JSON")

    src_rm_snap = sources_sub.add_parser(
        "remove-snap",
        help="Safely remove Snap in order and pin APT against automatic re-install (reversible)",
    )
    src_rm_snap.add_argument(
        "--allow-no-browser",
        action="store_true",
        help="Allow removal even if Firefox Snap is the only detected web browser",
    )
    src_rm_snap.add_argument("--dry-run", action="store_true", help="Preview without modifying")
    src_rm_snap.add_argument("--json", action="store_true", help="Output structured JSON")

    src_restore_snap = sources_sub.add_parser(
        "restore-snap",
        help="Re-enable Snap by removing 99-unikit-nosnap.pref and reinstalling snapd",
    )
    src_restore_snap.add_argument("--dry-run", action="store_true", help="Preview without modifying")
    src_restore_snap.add_argument("--json", action="store_true", help="Output structured JSON")

    src_fonts = sources_sub.add_parser(
        "install-office-fonts",
        help="Install open-source Office-compatible fonts (Carlito/Calibri, Caladea/Cambria, Liberation2)",
    )
    src_fonts.add_argument("--dry-run", action="store_true", help="Preview without installing")
    src_fonts.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_add_ai = apps_sub.add_parser(
        "add-appimage",
        help="Copy a local .AppImage into ~/Applications (chmod +x) and add an Application Menu shortcut",
    )
    apps_add_ai.add_argument("appimage_path", type=Path, help="Path to the .AppImage file")
    apps_add_ai.add_argument(
        "--name", default=None, help="Optional display name for Application Menu"
    )
    apps_add_ai.add_argument("--dry-run", action="store_true", help="Preview without copying")
    apps_add_ai.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_fuse2 = apps_sub.add_parser(
        "install-fuse2",
        help="Install libfuse2t64 for AppImage compatibility (safe alongside fuse3 & Ubuntu GNOME)",
    )
    apps_fuse2.add_argument("--dry-run", action="store_true", help="Preview without installing")
    apps_fuse2.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_startup = apps_sub.add_parser(
        "startup",
        help="List or safely toggle non-essential FreeDesktop startup applications (user-space)",
    )
    apps_startup.add_argument(
        "action",
        nargs="?",
        choices=("list", "enable", "disable"),
        default="list",
        help="Action to run (default: list)",
    )
    apps_startup.add_argument(
        "desktop_id",
        nargs="?",
        default=None,
        help="Startup entry filename (e.g. discord.desktop) for enable/disable",
    )
    apps_startup.add_argument("--dry-run", action="store_true", help="Preview without modifying")
    apps_startup.add_argument("--json", action="store_true", help="Output structured JSON")

    apps_browsers = apps_sub.add_parser(
        "browsers",
        help="Inspect or install/reinstall Firefox, Google Chrome, Brave, and Chromium",
    )
    browsers_sub = apps_browsers.add_subparsers(dest="browsers_command")

    br_status = browsers_sub.add_parser("status", help="Show installed browsers and packaging format")
    br_status.add_argument("--json", action="store_true", help="Output structured JSON")

    br_install = browsers_sub.add_parser(
        "install",
        help="Install or reinstall Firefox, Google Chrome, Brave, or Chromium (official APT/Flatpak)",
    )
    br_install.add_argument(
        "browser",
        choices=("firefox", "google-chrome", "brave", "chromium"),
        help="Browser to install or reinstall",
    )
    br_install.add_argument(
        "--method",
        choices=("apt", "flatpak"),
        default=None,
        help="Install method (default: flatpak for chromium, apt for firefox/chrome/brave)",
    )
    br_install.add_argument("--dry-run", action="store_true", help="Preview without installing")
    br_install.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- clean ---
    clean_parser = subparsers.add_parser(
        "clean",
        help="Run the 3-stage Safe Cleaner (scan, preview, execute)",
    )
    clean_sub = clean_parser.add_subparsers(dest="clean_command")

    clean_scan = clean_sub.add_parser("scan", help="Scan cleanable items without modifying anything")
    clean_scan.add_argument(
        "--browser-cache",
        action="store_true",
        help="Include opt-in browser caches in the scan",
    )
    clean_scan.add_argument("--json", action="store_true", help="Output structured JSON")

    clean_run = clean_sub.add_parser("run", help="Preview and clean selected items")
    clean_run.add_argument(
        "--id",
        dest="ids",
        action="append",
        default=[],
        help="Cleanup candidate ID to clean (repeatable)",
    )
    clean_run.add_argument("--all", action="store_true", help="Select all scanned cleanup items")
    clean_run.add_argument(
        "--browser-cache",
        action="store_true",
        help="Include opt-in browser caches when scanning",
    )
    clean_run.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview reclaimed space without cleaning anything",
    )
    clean_run.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- doctor ---
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Run quick system health and media acceleration checks",
    )
    doctor_parser.add_argument(
        "--fix",
        choices=sorted(ALLOWED_FIX_ACTIONS),
        help="Run a specific approved Quick Fix via the privileged daemon",
    )
    doctor_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate the selected Quick Fix without modifying the system",
    )
    doctor_parser.add_argument(
        "--summary",
        action="store_true",
        help="Print a privacy-sanitized Markdown system summary ready for bug reports",
    )
    doctor_parser.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- gpu & media ---
    gpu_parser = subparsers.add_parser(
        "gpu",
        help="Manage GPU drivers, Wayland offload, VA-API codecs, and browser acceleration",
    )
    gpu_parser.add_argument("--json", action="store_true", help="Output structured JSON")
    gpu_sub = gpu_parser.add_subparsers(dest="gpu_command")

    gpu_status = gpu_sub.add_parser("status", help="Inspect GPUs, Secure Boot MOK, and VA-API")
    gpu_status.add_argument("--json", action="store_true", help="Output structured JSON")

    gpu_driver = gpu_sub.add_parser("driver", help="Switch NVIDIA GPU driver flavor")
    gpu_driver.add_argument("flavor", choices=("nouveau", "nvidia-open", "nvidia-proprietary"))
    gpu_driver.add_argument("--dry-run", action="store_true", help="Validate without switching")
    gpu_driver.add_argument("--json", action="store_true", help="Output structured JSON")

    gpu_offload = gpu_sub.add_parser(
        "offload",
        help="Enable or reset Wayland per-app GPU offload (.desktop override)",
    )
    gpu_offload.add_argument("desktop_id", help="Desktop entry ID (e.g. blender.desktop)")
    gpu_offload.add_argument("--nvidia-env", action="store_true", help="Include NVIDIA offload env")
    gpu_offload.add_argument("--reset", action="store_true", help="Reset override to default")
    gpu_offload.add_argument("--dry-run", action="store_true", help="Preview without writing")
    gpu_offload.add_argument("--json", action="store_true", help="Output structured JSON")

    gpu_media = gpu_sub.add_parser("media", help="Install a media/VA-API driver preset")
    gpu_media.add_argument("preset", choices=sorted(ALLOWED_MEDIA_PRESETS))
    gpu_media.add_argument("--dry-run", action="store_true", help="Validate preset only")
    gpu_media.add_argument("--json", action="store_true", help="Output structured JSON")

    gpu_browser = gpu_sub.add_parser(
        "browser",
        help="Enable or reset hardware video decoding for Firefox/Chrome/Chromium/Brave",
    )
    gpu_browser.add_argument("browser", choices=SUPPORTED_BROWSERS)
    gpu_browser.add_argument("--reset", action="store_true", help="Reset browser settings to default")
    gpu_browser.add_argument("--dry-run", action="store_true", help="Preview without writing")
    gpu_browser.add_argument("--json", action="store_true", help="Output structured JSON")

    gpu_mic = gpu_sub.add_parser(
        "mic",
        help="Configure user-space PipeWire WebRTC Clean Mic DSP (phase inversion, AEC, NS, AGC)",
    )
    gpu_mic.add_argument(
        "action",
        choices=("status", "enable", "disable"),
        default="status",
        nargs="?",
        help="Inspect, enable, or revert PipeWire WebRTC Clean Mic DSP",
    )
    gpu_mic.add_argument(
        "--source",
        default=None,
        help="Specific ALSA PipeWire source name (alsa_input.*); defaults to auto-detected mic",
    )
    gpu_mic.add_argument(
        "--channel",
        choices=("fl", "fr", "auto"),
        default="fl",
        help="Capture channel mode: fl (fix phase inversion), fr, or auto (default: fl)",
    )
    gpu_mic.add_argument(
        "--hw-gain",
        default="28",
        help="Raw ALSA mic gain percentage (10-100) or 'keep' to leave unchanged (default: 28)",
    )
    gpu_mic.add_argument("--dry-run", action="store_true", help="Preview without modifying PipeWire")
    gpu_mic.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- gaming ---
    gaming_parser = subparsers.add_parser(
        "gaming",
        help="Inspect gaming readiness and install Steam, Lutris, GameMode, and MangoHud",
    )
    gaming_parser.add_argument("--json", action="store_true", help="Output structured JSON")
    gaming_sub = gaming_parser.add_subparsers(dest="gaming_command")

    gaming_status = gaming_sub.add_parser(
        "status", help="Inspect i386, multiverse, Vulkan 32-bit, Steam, and Lutris readiness"
    )
    gaming_status.add_argument("--json", action="store_true", help="Output structured JSON")

    gaming_steam = gaming_sub.add_parser(
        "install-steam", help="Install Steam (Native APT with 32-bit Vulkan or Flatpak)"
    )
    gaming_steam.add_argument(
        "--method",
        choices=("apt", "flatpak"),
        default="apt",
        help="Installation method (default: apt)",
    )
    gaming_steam.add_argument("--dry-run", action="store_true", help="Preview without installing")
    gaming_steam.add_argument("--json", action="store_true", help="Output structured JSON")

    gaming_lutris = gaming_sub.add_parser(
        "install-lutris", help="Install Lutris (Flatpak from Flathub or Native APT with Wine 32-bit)"
    )
    gaming_lutris.add_argument(
        "--method",
        choices=("apt", "flatpak"),
        default="flatpak",
        help="Installation method (default: flatpak)",
    )
    gaming_lutris.add_argument("--dry-run", action="store_true", help="Preview without installing")
    gaming_lutris.add_argument("--json", action="store_true", help="Output structured JSON")

    gaming_extras = gaming_sub.add_parser(
        "install-extras", help="Install GameMode (+ 32-bit libs), MangoHud, and vulkan-tools"
    )
    gaming_extras.add_argument("--dry-run", action="store_true", help="Preview without installing")
    gaming_extras.add_argument("--json", action="store_true", help="Output structured JSON")

    gaming_steam_gpu = gaming_sub.add_parser(
        "steam-gpu",
        help="Configure Steam GUI GPU on hybrid laptops (igpu, nvidia, or reset)",
    )
    gaming_steam_gpu.add_argument(
        "mode",
        choices=("igpu", "nvidia", "reset"),
        help="Run Steam GUI on Intel/AMD iGPU (save battery), NVIDIA dGPU, or reset to default",
    )
    gaming_steam_gpu.add_argument(
        "--dry-run", action="store_true", help="Preview without modifying desktop entries"
    )
    gaming_steam_gpu.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- power ---
    power_parser = subparsers.add_parser(
        "power",
        help="Manage laptop performance profile and Lenovo battery charging mode",
    )
    power_parser.add_argument("--json", action="store_true", help="Output structured JSON")
    power_sub = power_parser.add_subparsers(dest="power_command")

    power_status = power_sub.add_parser("status", help="Show thermal profile and battery controls")
    power_status.add_argument("--json", action="store_true", help="Output structured JSON")

    power_profile = power_sub.add_parser("profile", help="Set system performance profile")
    power_profile.add_argument("profile", choices=("low-power", "balanced", "performance"))
    power_profile.add_argument("--dry-run", action="store_true", help="Validate profile only")
    power_profile.add_argument("--json", action="store_true", help="Output structured JSON")

    power_charging = power_sub.add_parser(
        "charging",
        help="Set Lenovo battery charging mode (Normal / Conservation / Rapid)",
    )
    power_charging.add_argument("mode", choices=("normal", "conservation", "rapid"))
    power_charging.add_argument(
        "--no-persist",
        action="store_true",
        help="Do not persist charging mode across reboots",
    )
    power_charging.add_argument("--dry-run", action="store_true", help="Validate mode only")
    power_charging.add_argument("--json", action="store_true", help="Output structured JSON")

    power_zram = power_sub.add_parser(
        "zram",
        help="Inspect, enable, or disable ZRAM memory compression (systemd-zram-generator)",
    )
    power_zram.add_argument(
        "action",
        nargs="?",
        choices=("status", "enable", "disable"),
        default="status",
        help="Action to run (default: status)",
    )
    power_zram.add_argument("--dry-run", action="store_true", help="Preview without modifying")
    power_zram.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- backup ---
    backup_parser = subparsers.add_parser(
        "backup",
        help="Export/inspect package & dotfile backups and detect Timeshift/Snapper",
    )
    backup_parser.add_argument("--json", action="store_true", help="Output structured JSON")
    backup_sub = backup_parser.add_subparsers(dest="backup_command")

    backup_export = backup_sub.add_parser(
        "export",
        help="Export installed packages (APT/Flatpak/Snap) and dotfile metadata to JSON",
    )
    backup_export.add_argument("--output", type=Path, default=None, help="Output JSON path")
    backup_export.add_argument("--dry-run", action="store_true", help="Preview without writing")
    backup_export.add_argument("--json", action="store_true", help="Output structured JSON")

    backup_inspect = backup_sub.add_parser("inspect", help="Inspect a backup JSON bundle")
    backup_inspect.add_argument("bundle_path", type=Path, help="Path to the backup JSON file")
    backup_inspect.add_argument("--json", action="store_true", help="Output structured JSON")

    backup_snapshots = backup_sub.add_parser(
        "snapshots",
        help="Check root filesystem (ext4/Btrfs) and availability of Timeshift and Snapper",
    )
    backup_snapshots.add_argument("--json", action="store_true", help="Output structured JSON")

    backup_install_snap = backup_sub.add_parser(
        "install-snapshot",
        help="Install Timeshift (ext4 RSYNC / Btrfs @) or Snapper + Btrfs Assistant (Btrfs only)",
    )
    backup_install_snap.add_argument(
        "tool",
        choices=("timeshift", "snapper"),
        help="Snapshot tool to install",
    )
    backup_install_snap.add_argument(
        "--allow-non-btrfs",
        action="store_true",
        help="Allow installing Snapper even when root filesystem is not Btrfs",
    )
    backup_install_snap.add_argument(
        "--dry-run", action="store_true", help="Preview without installing"
    )
    backup_install_snap.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- dns ---
    dns_parser = subparsers.add_parser(
        "dns",
        help="Configure Global Private DNS (DoT) via systemd-resolved",
    )
    dns_parser.add_argument("--json", action="store_true", help="Output structured JSON")
    dns_sub = dns_parser.add_subparsers(dest="dns_command")

    dns_status = dns_sub.add_parser("status", help="Show active DNS preset and VPN link status")
    dns_status.add_argument("--json", action="store_true", help="Output structured JSON")

    dns_set = dns_sub.add_parser("set", help="Apply a DNS preset (or 'automatic' to reset)")
    dns_set.add_argument("preset", choices=sorted(ALLOWED_DNS_PRESET_IDS))
    dns_set.add_argument("--dry-run", action="store_true", help="Validate preset only")
    dns_set.add_argument("--json", action="store_true", help="Output structured JSON")

    dns_flush = dns_sub.add_parser("flush", help="Flush the systemd-resolved DNS cache")
    dns_flush.add_argument("--dry-run", action="store_true", help="Validate flush only")
    dns_flush.add_argument("--json", action="store_true", help="Output structured JSON")

    # --- integrations ---
    integ_parser = subparsers.add_parser(
        "integrations",
        help="Manage Waydroid, ZeroTier, Proton VPN, and Virt-Manager (KVM) integrations",
    )
    integ_parser.add_argument("--json", action="store_true", help="Output structured JSON")
    integ_sub = integ_parser.add_subparsers(dest="integration_target")

    wd_parser = integ_sub.add_parser("waydroid", help="Control Waydroid on Ubuntu GNOME Wayland")
    wd_sub = wd_parser.add_subparsers(dest="waydroid_command")
    wd_status = wd_sub.add_parser("status", help="Show Waydroid session and container status")
    wd_status.add_argument("--json", action="store_true", help="Output structured JSON")
    for wd_act in ("start", "stop", "restart"):
        wd_p = wd_sub.add_parser(wd_act, help=f"{wd_act.title()} Waydroid session")
        wd_p.add_argument("--dry-run", action="store_true")
        wd_p.add_argument("--json", action="store_true")
    wd_mw = wd_sub.add_parser("multi-window", help="Toggle Waydroid multi-window mode")
    wd_mw.add_argument("state", choices=("on", "off"))
    wd_mw.add_argument("--dry-run", action="store_true")
    wd_mw.add_argument("--json", action="store_true")
    wd_apk = wd_sub.add_parser("install-apk", help="Install an Android APK file into Waydroid")
    wd_apk.add_argument("apk_path", type=Path)
    wd_apk.add_argument("--dry-run", action="store_true")
    wd_apk.add_argument("--json", action="store_true")
    wd_fix = wd_sub.add_parser("fix-network", help="Apply UFW waydroid0 network quick fix")
    wd_fix.add_argument("--dry-run", action="store_true")
    wd_fix.add_argument("--json", action="store_true")
    wd_setup = wd_sub.add_parser(
        "setup",
        help="Install Waydroid from official repo.waydro.id and initialize Android 13 image",
    )
    wd_setup.add_argument(
        "--variant",
        choices=("gapps", "vanilla"),
        default="gapps",
        help="Android image variant (default: gapps)",
    )
    wd_setup.add_argument("--dry-run", action="store_true")
    wd_setup.add_argument("--json", action="store_true")
    wd_arm = wd_sub.add_parser(
        "arm-install",
        help="Install SHA-256 verified ARM64 + ARM32 APK translation layer (libhoudini or libndk)",
    )
    wd_arm.add_argument(
        "layer",
        choices=("libhoudini", "libndk"),
        help="Translation library: libhoudini (Intel recommended) or libndk (AMD recommended)",
    )
    wd_arm.add_argument("--dry-run", action="store_true")
    wd_arm.add_argument("--json", action="store_true")
    wd_arm_rm = wd_sub.add_parser(
        "arm-remove",
        help="Remove Waydroid ARM translation overlay and restore native x86_64 properties",
    )
    wd_arm_rm.add_argument("--dry-run", action="store_true")
    wd_arm_rm.add_argument("--json", action="store_true")
    wd_gpu = wd_sub.add_parser(
        "gpu",
        help="Select GPU for Waydroid hardware acceleration (auto, igpu, dgpu, or software)",
    )
    wd_gpu.add_argument(
        "mode",
        choices=("auto", "igpu", "dgpu", "software"),
        help=(
            "Target GPU mode: igpu (Intel/AMD integrated GPU), dgpu (AMD/Intel/Nouveau "
            "discrete GPU), auto (Waydroid default), or software (SwiftShader fallback)"
        ),
    )
    wd_gpu.add_argument("--dry-run", action="store_true")
    wd_gpu.add_argument("--json", action="store_true")
    wd_open_storage = wd_sub.add_parser(
        "open-storage",
        help="Open Waydroid Android internal storage (~/.local/share/waydroid/data/media/0)",
    )
    wd_open_storage.add_argument("--json", action="store_true")
    wd_grant_storage = wd_sub.add_parser(
        "grant-storage",
        help="Grant safe POSIX ACL file-manager access to Waydroid internal storage",
    )
    wd_grant_storage.add_argument("--dry-run", action="store_true")
    wd_grant_storage.add_argument("--json", action="store_true")

    zt_parser = integ_sub.add_parser("zerotier", help="Manage ZeroTier virtual networks")
    zt_sub = zt_parser.add_subparsers(dest="zerotier_command")
    zt_list = zt_sub.add_parser("list", help="List joined ZeroTier networks and aliases")
    zt_list.add_argument("--json", action="store_true")
    zt_alias = zt_sub.add_parser("alias", help="Assign a friendly alias to a ZeroTier network")
    zt_alias.add_argument("network_id")
    zt_alias.add_argument("alias")
    zt_alias.add_argument("--json", action="store_true")
    zt_join = zt_sub.add_parser("join", help="Join a ZeroTier network")
    zt_join.add_argument("network_id")
    zt_join.add_argument("--alias", default=None)
    zt_join.add_argument("--dry-run", action="store_true")
    zt_join.add_argument("--json", action="store_true")
    zt_leave = zt_sub.add_parser("leave", help="Leave a ZeroTier network")
    zt_leave.add_argument("network_id")
    zt_leave.add_argument("--dry-run", action="store_true")
    zt_leave.add_argument("--json", action="store_true")
    zt_set = zt_sub.add_parser("setting", help="Toggle ZeroTier route/DNS/managed options")
    zt_set.add_argument("network_id")
    zt_set.add_argument("setting", choices=sorted(ZEROTIER_ALLOWED_SETTINGS))
    zt_set.add_argument("state", choices=("on", "off"))
    zt_set.add_argument("--dry-run", action="store_true")
    zt_set.add_argument("--json", action="store_true")

    pv_parser = integ_sub.add_parser("protonvpn", help="Proton VPN WireGuard and kill-switch helper")
    pv_sub = pv_parser.add_subparsers(dest="protonvpn_command")
    pv_status = pv_sub.add_parser("status", help="Show Proton VPN and WireGuard status")
    pv_status.add_argument("--json", action="store_true")
    pv_imp = pv_sub.add_parser("import-wg", help="Import a WireGuard .conf into NetworkManager")
    pv_imp.add_argument("conf_path", type=Path)
    pv_imp.add_argument("--dry-run", action="store_true")
    pv_imp.add_argument("--json", action="store_true")
    pv_fix = pv_sub.add_parser("fix-killswitch", help="Clear stuck pvpn-killswitch interfaces")
    pv_fix.add_argument("--dry-run", action="store_true")
    pv_fix.add_argument("--json", action="store_true")

    vm_parser = integ_sub.add_parser(
        "virt-manager", help="Set up and diagnose Virt-Manager (QEMU/KVM + libvirt) on Ubuntu"
    )
    vm_sub = vm_parser.add_subparsers(dest="virtmanager_command")
    vm_status = vm_sub.add_parser(
        "status", help="Inspect VT-x/AMD-V, /dev/kvm, libvirtd, default network, and VM list"
    )
    vm_status.add_argument("--json", action="store_true")
    vm_setup = vm_sub.add_parser(
        "setup", help="Install & configure Virt-Manager, QEMU/KVM, libvirt, OVMF, and swtpm"
    )
    vm_setup.add_argument("--dry-run", action="store_true")
    vm_setup.add_argument("--json", action="store_true")
    vm_net = vm_sub.add_parser(
        "fix-network", help="Enable libvirtd, start/autostart 'default' NAT network, and allow UFW"
    )
    vm_net.add_argument("--dry-run", action="store_true")
    vm_net.add_argument("--json", action="store_true")
    vm_grp = vm_sub.add_parser(
        "fix-groups", help="Add current user to libvirt and kvm groups via PolicyKit daemon"
    )
    vm_grp.add_argument("--dry-run", action="store_true")
    vm_grp.add_argument("--json", action="store_true")

    # --- updates ---
    upd_parser = subparsers.add_parser(
        "update",
        help="Check GitHub Releases or run SHA-256 verified self-update for the host Ubuntu LTS",
    )
    upd_parser.add_argument(
        "--force",
        action="store_true",
        help="Bypass the 24-hour local cache and query GitHub Releases immediately",
    )
    upd_parser.add_argument(
        "--install",
        action="store_true",
        help="Download, verify SHA-256, install via PolicyKit APT daemon, and delete temp files",
    )
    upd_parser.add_argument(
        "--version",
        default=None,
        help="Explicit UniKit release version to install with --install (e.g. 1.2.1)",
    )
    upd_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --install without downloading or modifying packages",
    )
    upd_parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON",
    )

    # --- interactive ---
    subparsers.add_parser("tui", help="Launch the interactive terminal interface (Textual)")

    return parser


def _handle_apps(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    if args.apps_command == "list":
        sources = frozenset(args.source) if args.source else None
        app_filter = AppFilter(
            query=args.search,
            sources=sources,
            sort_by=args.sort,
            descending=(args.sort == "size"),
        )
        apps = asyncio.run(
            services.apps.list_apps(
                app_filter=app_filter,
                manually_installed_only=bool(args.manual_only),
            )
        )
        if as_json:
            _print_json({"ok": True, "count": len(apps), "apps": [asdict(app) for app in apps]})
            return 0
        if not apps:
            print("No matching applications found.")
            return 0
        for app in apps:
            print(
                f"[{app.source:8}] {app.name} ({app.id})  "
                f"v{app.version or 'unknown'}  {format_bytes(app.size_bytes)}"
            )
        print(f"\nTotal: {len(apps)} application(s).")
        return 0

    if args.apps_command == "deep-clean":
        events = asyncio.run(
            _collect_job_events(
                services.apps.execute_deep_clean_job(
                    args.app_id,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        if payload.get("warning"):
            print(f"Warning: {payload['warning']}")
        for item_path in payload.get("trashed_paths") or payload.get("paths") or []:
            print(f"  - {item_path}")
        print(f"Estimated space: {format_bytes(int(payload.get('freed_bytes', 0)))}")
        return 0

    if args.apps_command == "uninstall":
        events = asyncio.run(
            _collect_job_events(
                services.apps.uninstall_app_job(
                    args.source,
                    args.app_id,
                    purge=bool(args.purge),
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        ok = bool(payload.get("ok", True))
        if as_json:
            _print_json({"ok": ok, "status": events[-1].status.value, **payload})
            return 0 if ok else 1
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        for item_name in payload.get("items_to_remove") or []:
            print(f"  - {item_name}")
        for warn in payload.get("warnings") or []:
            print(f"Warning: {warn}")
        print(f"Estimated space freed: {format_bytes(int(payload.get('freed_bytes', 0)))}")
        return 0 if ok else 1

    if args.apps_command == "permissions":
        assert services.sandbox is not None
        if args.grant or args.revoke:
            perm_id = args.grant or args.revoke
            enabled = bool(args.grant)
            events = asyncio.run(
                _collect_job_events(
                    services.sandbox.toggle_permission_job(
                        args.source,
                        args.app_id,
                        perm_id,
                        enabled=enabled,
                        dry_run=True if args.dry_run else None,
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0

        perms = asyncio.run(services.sandbox.list_permissions(args.source, args.app_id))
        if as_json:
            _print_json({"ok": True, "permissions": [asdict(p) for p in perms]})
            return 0
        for perm in perms:
            state = "ON " if perm.enabled else "OFF"
            print(f"[{state}] {perm.id:15} {perm.label} — {perm.description}")
        return 0

    if args.apps_command == "sources":
        assert services.sources is not None
        if args.sources_command == "setup-flatpak":
            events = asyncio.run(
                _collect_job_events(
                    services.sources.setup_flatpak_job(dry_run=True if args.dry_run else None)
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if args.sources_command == "remove-snap":
            events = asyncio.run(
                _collect_job_events(
                    services.sources.remove_snap_job(
                        allow_no_browser=bool(args.allow_no_browser),
                        dry_run=True if args.dry_run else None,
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if args.sources_command == "restore-snap":
            events = asyncio.run(
                _collect_job_events(
                    services.sources.restore_snap_job(dry_run=True if args.dry_run else None)
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0

        if args.sources_command == "install-office-fonts":
            events = asyncio.run(
                _collect_job_events(
                    services.sources.install_office_fonts_job(
                        dry_run=True if args.dry_run else None,
                    )
                )
            )
            payload = _last_payload(events)
            ok = bool(payload.get("ok", True))
            if as_json:
                _print_json({"ok": ok, "status": events[-1].status.value, **payload})
                return 0 if ok else 1
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0 if ok else 1

        status = asyncio.run(services.sources.inspect_status())
        if as_json:
            _print_json(
                {
                    "ok": True,
                    "flatpak": asdict(status.flatpak),
                    "snap": asdict(status.snap),
                    "office_fonts_installed": status.office_fonts_installed,
                    "missing_office_fonts": list(status.missing_office_fonts),
                }
            )
            return 0
        print(f"Flatpak: {status.flatpak.summary}")
        print(
            f"  flatpak={status.flatpak.flatpak_installed}, "
            f"gnome-software={status.flatpak.gnome_software_installed}, "
            f"gnome-software-flatpak={status.flatpak.gnome_software_flatpak_installed}, "
            f"flathub={status.flatpak.flathub_configured}"
        )
        print(f"Snap: {status.snap.summary}")
        if status.snap.installed_snaps:
            print(f"  installed snaps: {', '.join(status.snap.installed_snaps)}")
        for warn in status.snap.warnings:
            print(f"  ! {warn}")
        fonts_msg = (
            "installed (Carlito/Caladea/Liberation2)"
            if status.office_fonts_installed
            else f"missing: {', '.join(status.missing_office_fonts)}"
        )
        print(f"Office-compatible fonts: {fonts_msg}")
        return 0

    if args.apps_command == "add-appimage":
        events = asyncio.run(
            _collect_job_events(
                services.apps.register_appimage_job(
                    args.appimage_path,
                    display_name=args.name,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.apps_command == "install-fuse2":
        events = asyncio.run(
            _collect_job_events(
                services.apps.install_appimage_fuse2_job(
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        ok = bool(payload.get("ok", True))
        if as_json:
            _print_json({"ok": ok, "status": events[-1].status.value, **payload})
            return 0 if ok else 1
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0 if ok else 1

    if args.apps_command == "startup":
        if args.action == "list":
            entries = asyncio.run(services.apps.list_startup_apps())
            if as_json:
                _print_json(
                    {
                        "ok": True,
                        "count": len(entries),
                        "items": [
                            {
                                **asdict(e),
                                "source_path": str(e.source_path),
                                "user_override_path": (
                                    str(e.user_override_path) if e.user_override_path else None
                                ),
                            }
                            for e in entries
                        ],
                    }
                )
                return 0
            if not entries:
                print("No user-manageable startup applications detected.")
                return 0
            for entry in entries:
                state = "ENABLED " if entry.enabled else "DISABLED"
                print(f"[{state}] {entry.name} ({entry.desktop_id}) [{entry.scope}]")
            return 0

        if not args.desktop_id:
            return _print_error(
                "Specify a startup desktop ID (e.g. 'unikit apps startup disable discord.desktop').",
                as_json=as_json,
            )
        events = asyncio.run(
            _collect_job_events(
                services.apps.set_startup_app_enabled_job(
                    args.desktop_id,
                    enabled=(args.action == "enable"),
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        ok = bool(payload.get("ok", True))
        if as_json:
            _print_json({"ok": ok, "status": events[-1].status.value, **payload})
            return 0 if ok else 1
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0 if ok else 1

    if args.apps_command == "browsers":
        assert services.sources is not None
        if args.browsers_command == "install":
            chosen_method = args.method or ("flatpak" if args.browser == "chromium" else "apt")
            events = asyncio.run(
                _collect_job_events(
                    services.sources.install_browser_job(
                        args.browser,
                        method=chosen_method,
                        dry_run=True if args.dry_run else None,
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0

        browsers = asyncio.run(services.sources.inspect_browsers())
        if as_json:
            _print_json(
                {
                    "ok": True,
                    "browsers": [
                        {
                            **asdict(b),
                            "config_path": str(b.config_path) if b.config_path else None,
                        }
                        for b in browsers
                    ],
                }
            )
            return 0
        for b in browsers:
            pkg = f" ({b.packaging})" if b.installed else ""
            print(f"- {b.browser}{pkg}: {'installed' if b.installed else 'not installed'}")
        return 0

    print("Use 'unikit apps list', 'uninstall', 'deep-clean', 'permissions', 'sources', or 'browsers'.")
    return 0


def _handle_clean(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    if args.clean_command == "scan":
        include_browser = True if args.browser_cache else None
        candidates = asyncio.run(services.cleaner.scan(include_browser_cache=include_browser))
        preview = services.cleaner.preview(candidates)
        if as_json:
            _print_json(
                {
                    "ok": True,
                    "total_bytes": preview.total_bytes,
                    "requires_admin": preview.requires_admin,
                    "category_totals": preview.category_totals,
                    "items": [asdict(item) for item in preview.candidates],
                }
            )
            return 0
        if not preview.candidates:
            print("Your system is already clean. No cleanup items found.")
            return 0
        for item in preview.candidates:
            scope = "admin" if item.requires_admin else "user"
            print(f"[{item.category}] {item.id}  {format_bytes(item.size_bytes)} ({scope})")
            print(f"    {item.impact_note}")
        print(
            f"\nTotal reclaimable: {format_bytes(preview.total_bytes)} "
            f"across {len(preview.candidates)} item(s)."
        )
        return 0

    if args.clean_command == "run":
        if not args.all and not args.ids:
            return _print_error(
                "Specify --all or at least one --id to run cleanup.",
                as_json=as_json,
            )
        include_browser = True if args.browser_cache else None
        candidates = asyncio.run(services.cleaner.scan(include_browser_cache=include_browser))
        selected_ids = [item.id for item in candidates] if args.all else list(args.ids)
        if not selected_ids:
            if as_json:
                _print_json({"ok": True, "cleaned_ids": [], "freed_bytes": 0, "dry_run": True})
            else:
                print("No cleanup items available.")
            return 0

        events = asyncio.run(
            _collect_job_events(
                services.cleaner.execute_job(
                    candidates,
                    selected_ids,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        print(f"Space affected: {format_bytes(int(payload.get('freed_bytes', 0)))}")
        return 0

    print("Use 'unikit clean scan' or 'unikit clean run --all|--id <id>'.")
    return 0


def _handle_doctor(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    if getattr(args, "summary", False):
        report = asyncio.run(services.doctor.run_checks())
        gpu_overview = asyncio.run(services.gpu.get_overview()) if services.gpu else None
        zram_st = asyncio.run(services.power.get_zram_status()) if services.power else None
        ver = services.updater.current_version if services.updater else __version__
        summary_md = build_safe_system_summary(
            app_version=ver,
            gpu_overview=gpu_overview,
            zram_status=zram_st,
            doctor_report=report,
        )
        if as_json:
            _print_json({"ok": True, "summary": summary_md})
            return 0
        print(summary_md, end="")
        return 0

    if args.fix:
        events = asyncio.run(
            _collect_job_events(
                services.doctor.apply_fix_job(
                    args.fix,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    report = asyncio.run(services.doctor.run_checks())
    if as_json:
        _print_json({"ok": True, **report.to_dict()})
        return 0
    for check in report.checks:
        print(f"[{check.severity.value.upper():7}] {check.title}: {check.summary}")
        if check.fix_action:
            print(f"          Suggested fix: unikit doctor --fix {check.fix_action}")
    print(f"\nOverall status: {report.overall_status.value.upper()}")
    return 0


def _handle_gpu(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    assert services.gpu is not None

    if args.gpu_command == "driver":
        events = asyncio.run(
            _collect_job_events(
                services.gpu.switch_driver_job(
                    args.flavor,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gpu_command == "offload":
        stream = (
            services.gpu.reset_app_offload_job(
                args.desktop_id, dry_run=True if args.dry_run else None
            )
            if args.reset
            else services.gpu.apply_app_offload_job(
                args.desktop_id,
                use_nvidia_env=bool(args.nvidia_env),
                dry_run=True if args.dry_run else None,
            )
        )
        events = asyncio.run(_collect_job_events(stream))
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gpu_command == "media":
        events = asyncio.run(
            _collect_job_events(
                services.gpu.install_media_preset_job(
                    args.preset,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gpu_command == "browser":
        stream = (
            services.gpu.reset_browser_accel_job(
                args.browser, dry_run=True if args.dry_run else None
            )
            if args.reset
            else services.gpu.configure_browser_accel_job(
                args.browser, dry_run=True if args.dry_run else None
            )
        )
        events = asyncio.run(_collect_job_events(stream))
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gpu_command == "mic":
        if args.action == "status":
            mic = asyncio.run(services.gpu.audio_backend.inspect_status())
            if as_json:
                _print_json(
                    {
                        "ok": True,
                        **asdict(mic),
                        "config_path": str(mic.config_path) if mic.config_path else None,
                    }
                )
                return 0
            print(f"Clean Mic DSP: {mic.summary}")
            print(f"Default input: {mic.default_source or 'unknown'}")
            for src in mic.available_sources:
                print(f"  - {src.name} ({src.format_spec}, {src.state})")
            return 0
        if args.action == "disable":
            events = asyncio.run(
                _collect_job_events(
                    services.gpu.disable_clean_mic_job(dry_run=True if args.dry_run else None)
                )
            )
        else:
            raw_gain = str(args.hw_gain).strip().lower()
            hw_gain: int | None = None if raw_gain == "keep" else int(raw_gain)
            events = asyncio.run(
                _collect_job_events(
                    services.gpu.enable_clean_mic_job(
                        source_name=args.source,
                        channel_mode=args.channel,
                        hw_gain_percent=hw_gain,
                        dry_run=True if args.dry_run else None,
                    )
                )
            )
        payload = _last_payload(events)
        ok = bool(payload.get("ok", True))
        if as_json:
            _print_json({"ok": ok, "status": events[-1].status.value, **payload})
            return 0 if ok else 1
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0 if ok else 1

    overview = asyncio.run(services.gpu.get_overview())
    rec = overview["driver_recommendation"]
    active_nv = overview["active_nvidia_driver"]
    browser_statuses = overview.get("browser_statuses", [])
    mic_status = overview.get("mic_status")
    if as_json:
        _print_json(
            {
                "ok": True,
                "gpus": [asdict(g) for g in overview["gpus"]],
                "active_nvidia_driver": asdict(active_nv),
                "secure_boot": asdict(overview["secure_boot"]),
                "offload_tools": asdict(overview["offload_tools"]),
                "recommended_driver": rec.recommended_flavor.value,
                "driver_reason": rec.reason,
                "media_status": asdict(overview["media_status"]),
                "browser_statuses": [
                    {
                        **asdict(b),
                        "config_path": str(b.config_path) if b.config_path else None,
                    }
                    for b in browser_statuses
                ],
                "mic_status": (
                    {
                        **asdict(mic_status),
                        "config_path": (
                            str(mic_status.config_path) if mic_status.config_path else None
                        ),
                    }
                    if mic_status is not None
                    else None
                ),
            }
        )
        return 0
    for gpu in overview["gpus"]:
        print(f"GPU [{gpu.pci_slot}] {gpu.model} (driver: {gpu.kernel_driver or 'none'})")
    print(f"Active NVIDIA driver: {active_nv.summary}")
    print(f"Recommended driver: {rec.recommended_flavor.value} — {rec.reason}")
    print(f"Secure Boot: {'enabled' if overview['secure_boot'].enabled else 'disabled'}")
    media = overview["media_status"]
    print(f"Media / VA-API: {media.summary}")
    if media.vaapi_driver_version:
        print(f"Active VA-API driver: {media.vaapi_driver_version}")
    intel_pkgs = ", ".join(media.installed_intel_vaapi_packages) or "none"
    print(
        f"Installed Intel VA-API: {intel_pkgs} "
        f"(recommended: {media.recommended_intel_driver or 'none'})"
    )
    print(
        f"NVIDIA VA-API: {'installed' if media.nvidia_vaapi_installed else 'not installed'} | "
        f"Multimedia Codecs: {'installed' if media.ubuntu_codecs_installed else 'not installed'}"
    )
    if browser_statuses:
        print("Browser GPU Acceleration:")
        for b in browser_statuses:
            pkg = f" ({b.packaging})" if b.installed else ""
            print(f"  - {b.browser}{pkg}: [{b.status.upper()}] {b.details}")
    if mic_status is not None:
        print(f"Built-in Mic Clean DSP (PipeWire): {mic_status.summary}")
    return 0


def _handle_gaming(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    assert services.gaming is not None

    if args.gaming_command == "install-steam":
        events = asyncio.run(
            _collect_job_events(
                services.gaming.install_steam_job(
                    method=args.method,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gaming_command == "install-lutris":
        events = asyncio.run(
            _collect_job_events(
                services.gaming.install_lutris_job(
                    method=args.method,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gaming_command == "install-extras":
        events = asyncio.run(
            _collect_job_events(
                services.gaming.install_gaming_extras_job(
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.gaming_command == "steam-gpu":
        stream = (
            services.gaming.reset_steam_hybrid_gpu_job(
                dry_run=True if args.dry_run else None,
            )
            if args.mode == "reset"
            else services.gaming.set_steam_hybrid_gpu_job(
                args.mode,
                dry_run=True if args.dry_run else None,
            )
        )
        events = asyncio.run(_collect_job_events(stream))
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    status = asyncio.run(services.gaming.inspect_status())
    if as_json:
        _print_json({"ok": True, **asdict(status)})
        return 0
    print(status.summary)
    print(
        f"  i386={status.i386_enabled}, multiverse={status.multiverse_enabled}, "
        f"flathub={status.flathub_configured}"
    )
    nv_32 = (
        "n/a"
        if status.nvidia_driver_series is None
        else f"libnvidia-gl-{status.nvidia_driver_series}:i386="
        f"{'installed' if status.nvidia_32bit_gl_installed else 'missing'}"
    )
    print(
        f"  Vulkan 64-bit={status.vulkan_64_installed}, 32-bit={status.vulkan_32_installed}, "
        f"libgl1:i386={status.libgl_32_installed}, NVIDIA 32-bit={nv_32}"
    )
    print(
        f"  Steam: APT={status.steam_apt_installed}, Flatpak={status.steam_flatpak_installed}, "
        f"Snap={status.steam_snap_installed}, steam-devices={status.steam_devices_installed}"
    )
    print(
        f"  Lutris: APT={status.lutris_apt_installed}, Flatpak={status.lutris_flatpak_installed}, "
        f"Wine={status.wine_installed}, wine32={status.wine32_installed}"
    )
    print(
        f"  Extras: GameMode={status.gamemode_installed}, MangoHud={status.mangohud_installed}, "
        f"vulkan-tools={status.vulkan_tools_installed}"
    )
    if status.hybrid_gpu is not None and status.hybrid_gpu.is_hybrid_laptop:
        hg = status.hybrid_gpu
        prefers = (
            "unset"
            if hg.steam_prefers_non_default_gpu is None
            else str(hg.steam_prefers_non_default_gpu).lower()
        )
        print(
            f"  Hybrid GPU (PRIME={hg.prime_mode}): "
            f"iGPU={hg.igpu_model} ({hg.igpu_driver or 'none'}) | "
            f"dGPU={hg.dgpu_model} ({hg.dgpu_driver or 'none'})"
        )
        print(
            f"  Steam Desktop ({hg.steam_desktop_id or 'not found'}): "
            f"PrefersNonDefaultGPU={prefers}, gui_mode={hg.steam_gui_mode}, "
            f"switcherooctl={'available' if hg.switcheroo_available else 'missing'}"
        )
        print(f"  Steam OpenGL NVIDIA Launch Option: {hg.launch_option}")
    for warn in status.warnings:
        print(f"  ! {warn}")
    return 0


def _handle_power(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    assert services.power is not None

    if args.power_command == "zram":
        if args.action == "status":
            zram_st = asyncio.run(services.power.get_zram_status())
            if as_json:
                _print_json(
                    {
                        "ok": True,
                        **asdict(zram_st),
                        "compression_ratio": zram_st.compression_ratio,
                    }
                )
                return 0
            print(f"ZRAM Memory Compression: {zram_st.summary}")
            print(f"  Disk swap: {format_bytes(zram_st.disk_swap_bytes)}")
            return 0
        events = asyncio.run(
            _collect_job_events(
                services.power.set_zram_enabled_job(
                    enabled=(args.action == "enable"),
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        ok = bool(payload.get("ok", True))
        if as_json:
            _print_json({"ok": ok, "status": events[-1].status.value, **payload})
            return 0 if ok else 1
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0 if ok else 1

    if args.power_command == "profile":
        events = asyncio.run(
            _collect_job_events(
                services.power.set_performance_profile_job(
                    args.profile,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.power_command == "charging":
        events = asyncio.run(
            _collect_job_events(
                services.power.set_charging_mode_job(
                    args.mode,
                    persist=(not args.no_persist),
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    status = asyncio.run(services.power.get_status())
    if as_json:
        _print_json(
            {
                "ok": True,
                "vendor_family": status.vendor_family,
                "battery_controls_supported": status.battery_controls_supported,
                "current_profile": status.current_profile.value if status.current_profile else None,
                "available_profiles": [p.value for p in status.available_profiles],
                "current_charging_mode": (
                    status.current_charging_mode.value if status.current_charging_mode else None
                ),
                "supported_charging_modes": [m.value for m in status.supported_charging_modes],
                "thinkpad_thresholds": (
                    asdict(status.thinkpad_thresholds) if status.thinkpad_thresholds else None
                ),
                "battery_telemetry": (
                    asdict(status.battery_telemetry) if status.battery_telemetry else None
                ),
            }
        )
        return 0
    prof = status.current_profile.value if status.current_profile else "unknown"
    print(f"Performance profile: {prof}")
    print(f"Hardware family: {status.vendor_family}")
    if status.battery_controls_supported:
        mode = status.current_charging_mode.value if status.current_charging_mode else "unknown"
        print(f"Battery charging mode: {mode}")
    else:
        print("Battery charging controls: not supported on this hardware.")
    tel = status.battery_telemetry
    if tel is not None:
        pct = f"{tel.percentage:.0f}%" if tel.percentage is not None else "unknown"
        watts = f"{tel.energy_rate_watts:.1f} W" if tel.energy_rate_watts is not None else "n/a"
        print(f"Battery live status: {pct} ({tel.state}) | Power draw: {watts}")
        health_parts: list[str] = []
        if tel.health_percent is not None:
            if tel.energy_full_wh is not None and tel.energy_full_design_wh is not None:
                health_parts.append(
                    f"{tel.health_percent:.1f}% ({tel.energy_full_wh:.1f} / "
                    f"{tel.energy_full_design_wh:.1f} Wh)"
                )
            else:
                health_parts.append(f"{tel.health_percent:.1f}%")
        if tel.charge_cycles is not None:
            health_parts.append(f"cycles: {tel.charge_cycles}")
        if health_parts:
            print(f"Battery health: {' | '.join(health_parts)}")
    return 0


def _handle_backup(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    assert services.backup is not None

    if args.backup_command == "export":
        events = asyncio.run(
            _collect_job_events(
                services.backup.export_bundle_job(
                    args.output,
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        counts = payload.get("package_counts", {})
        print(
            f"Packages: APT={counts.get('apt', 0)}, "
            f"Flatpak={counts.get('flatpak', 0)}, Snap={counts.get('snap', 0)}"
        )
        return 0

    if args.backup_command == "inspect":
        bundle = asyncio.run(services.backup.inspect_bundle(args.bundle_path))
        if as_json:
            _print_json({"ok": True, "bundle": bundle.to_dict()})
            return 0
        print(f"Backup created: {bundle.created_at} (host: {bundle.hostname})")
        for src, pkgs in bundle.packages.items():
            print(f"  {src.upper()}: {len(pkgs)} package(s)")
        print(f"  Dotfiles referenced: {len(bundle.dotfiles)}")
        return 0

    if args.backup_command == "install-snapshot":
        events = asyncio.run(
            _collect_job_events(
                services.backup.install_snapshot_tool_job(
                    args.tool,
                    allow_non_btrfs=bool(args.allow_non_btrfs),
                    dry_run=True if args.dry_run else None,
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    snapshots = asyncio.run(services.backup.detect_snapshot_tools())
    readiness = asyncio.run(services.backup.inspect_snapshot_readiness())
    if as_json:
        _print_json(
            {
                "ok": True,
                "snapshots": [s.to_dict() for s in snapshots],
                "readiness": readiness.to_dict(),
            }
        )
        return 0
    print(readiness.summary)
    for snap in snapshots:
        print(f"[{snap.tool}] {snap.summary}")
    for warn in readiness.warnings:
        print(f"  ! {warn}")
    if args.backup_command is None:
        print("Use 'unikit backup export|inspect|snapshots|install-snapshot' for more options.")
    return 0


def _handle_dns(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    assert services.dns is not None

    if args.dns_command == "set":
        events = asyncio.run(
            _collect_job_events(
                services.dns.apply_preset_job(
                    args.preset, dry_run=True if args.dry_run else None
                )
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    if args.dns_command == "flush":
        events = asyncio.run(
            _collect_job_events(
                services.dns.flush_cache_job(dry_run=True if args.dry_run else None)
            )
        )
        payload = _last_payload(events)
        if as_json:
            _print_json({"ok": True, "status": events[-1].status.value, **payload})
            return 0
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0

    status = asyncio.run(services.dns.get_status())
    if as_json:
        _print_json(
            {
                "ok": True,
                "active_preset": status.active_preset,
                "dropin_exists": status.dropin_exists,
                "dropin_path": str(status.dropin_path),
                "dot_mode": status.dot_mode,
                "servers": list(status.servers),
                "vpn_links_detected": list(status.vpn_links_detected),
                "summary": status.summary,
            }
        )
        return 0
    print(status.summary)
    return 0


def _handle_integrations(args: argparse.Namespace, services: CliServices) -> int:
    as_json = bool(getattr(args, "json", False))
    if args.integration_target == "waydroid":
        assert services.waydroid is not None
        cmd = args.waydroid_command
        if cmd in {"start", "stop", "restart"}:
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.control_session_job(
                        cmd, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "multi-window":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.set_multi_window_job(
                        args.state == "on", dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "install-apk":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.install_apk_job(
                        args.apk_path, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "fix-network":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.fix_network_ufw_job(dry_run=True if args.dry_run else None)
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "setup":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.setup_waydroid_job(
                        variant=args.variant, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            ok = bool(payload.get("ok", True))
            if as_json:
                _print_json({"ok": ok, "status": events[-1].status.value, **payload})
                return 0 if ok else 1
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0 if ok else 1
        if cmd == "arm-install":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.install_arm_translation_job(
                        args.layer, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            ok = bool(payload.get("ok", True))
            if as_json:
                _print_json({"ok": ok, "status": events[-1].status.value, **payload})
                return 0 if ok else 1
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0 if ok else 1
        if cmd == "arm-remove":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.remove_arm_translation_job(
                        dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            ok = bool(payload.get("ok", True))
            if as_json:
                _print_json({"ok": ok, "status": events[-1].status.value, **payload})
                return 0 if ok else 1
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0 if ok else 1
        if cmd == "gpu":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.set_gpu_mode_job(
                        args.mode, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            ok = bool(payload.get("ok", True))
            if as_json:
                _print_json({"ok": ok, "status": events[-1].status.value, **payload})
                return 0 if ok else 1
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0 if ok else 1
        if cmd == "open-storage":
            opened = services.waydroid.open_storage_folder()
            if as_json:
                _print_json({"ok": True, "path": str(opened)})
                return 0
            print(f"Opened Waydroid storage folder: {opened}")
            return 0
        if cmd == "grant-storage":
            events = asyncio.run(
                _collect_job_events(
                    services.waydroid.grant_storage_access_job(
                        dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            ok = bool(payload.get("ok", True))
            if as_json:
                _print_json({"ok": ok, "status": events[-1].status.value, **payload})
                return 0 if ok else 1
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0 if ok else 1
        status = asyncio.run(services.waydroid.get_status())
        if as_json:
            _print_json({"ok": True, **asdict(status)})
            return 0
        print(
            f"Waydroid installed={status.installed}, initialized={status.initialized} "
            f"({status.image_variant}, Android {status.android_version}), "
            f"wayland={status.wayland_session}, session={status.session_status}, "
            f"container={status.container_status}, multi-window={status.multi_window_enabled}"
        )
        print(
            f"ARM64/ARM32 translation: {status.arm_translation} "
            f"(CPU={status.cpu_vendor}, recommended={status.recommended_arm_layer})"
        )
        if status.abi_list:
            print(f"ABIs: {status.abi_list}")
        drm_label = status.drm_device or "automatic"
        print(
            f"GPU acceleration: mode={status.gpu_mode}, drm_device={drm_label}, "
            f"software_rendering={status.software_rendering}, "
            f"recommended={status.recommended_gpu_mode}"
        )
        for gpu in status.available_gpus:
            compat = (
                "HW accel supported" if gpu.waydroid_hw_supported else "unsupported for HW accel"
            )
            print(
                f"  - [{gpu.role.upper()}] {gpu.model} "
                f"(driver={gpu.driver}, node={gpu.render_node}) — {compat}"
            )
        return 0

    if args.integration_target == "zerotier":
        assert services.zerotier is not None
        cmd = args.zerotier_command
        if cmd == "alias":
            aliases = services.zerotier.set_alias(args.network_id, args.alias)
            if as_json:
                _print_json({"ok": True, "aliases": aliases})
                return 0
            print(f"Updated ZeroTier alias for {args.network_id}.")
            return 0
        if cmd == "join":
            events = asyncio.run(
                _collect_job_events(
                    services.zerotier.join_network_job(
                        args.network_id, alias=args.alias, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "leave":
            events = asyncio.run(
                _collect_job_events(
                    services.zerotier.leave_network_job(
                        args.network_id, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "setting":
            events = asyncio.run(
                _collect_job_events(
                    services.zerotier.set_network_setting_job(
                        args.network_id,
                        args.setting,
                        args.state == "on",
                        dry_run=True if args.dry_run else None,
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        networks = asyncio.run(services.zerotier.list_networks())
        if as_json:
            _print_json({"ok": True, "networks": [asdict(n) for n in networks]})
            return 0
        for net in networks:
            label = net.alias or net.name or net.network_id
            print(f"{label} ({net.network_id}) — {net.status}  IPs: {', '.join(net.assigned_ips)}")
        return 0

    if args.integration_target == "protonvpn":
        assert services.protonvpn is not None
        cmd = args.protonvpn_command
        if cmd == "import-wg":
            events = asyncio.run(
                _collect_job_events(
                    services.protonvpn.import_wireguard_job(
                        args.conf_path, dry_run=True if args.dry_run else None
                    )
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        if cmd == "fix-killswitch":
            events = asyncio.run(
                _collect_job_events(
                    services.protonvpn.fix_killswitch_job(dry_run=True if args.dry_run else None)
                )
            )
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0
        status = asyncio.run(services.protonvpn.get_status())
        if as_json:
            _print_json({"ok": True, **asdict(status)})
            return 0
        print(
            f"Proton VPN app={status.official_app_installed}, cli={status.cli_installed}, "
            f"wireguard_profiles={len(status.wireguard_connections)}, "
            f"stuck_killswitch={len(status.killswitch_interfaces)}"
        )
        return 0

    if args.integration_target == "virt-manager":
        assert services.virtmanager is not None
        cmd = args.virtmanager_command
        if cmd in {"setup", "fix-network", "fix-groups"}:
            stream = (
                services.virtmanager.setup_stack_job(dry_run=True if args.dry_run else None)
                if cmd == "setup"
                else (
                    services.virtmanager.fix_network_job(dry_run=True if args.dry_run else None)
                    if cmd == "fix-network"
                    else services.virtmanager.fix_user_groups_job(
                        dry_run=True if args.dry_run else None
                    )
                )
            )
            events = asyncio.run(_collect_job_events(stream))
            payload = _last_payload(events)
            if as_json:
                _print_json({"ok": True, "status": events[-1].status.value, **payload})
                return 0
            print(events[-2].message if len(events) >= 2 else events[-1].message)
            return 0

        status = asyncio.run(services.virtmanager.inspect_status())
        if as_json:
            _print_json({"ok": True, **asdict(status)})
            return 0
        print(status.summary)
        print(
            f"  CPU virt={status.cpu_virt_extension}, /dev/kvm={status.dev_kvm_exists}, "
            f"virt-manager={status.virt_manager_installed}, "
            f"libvirt-daemon-system={status.libvirt_daemon_installed}, "
            f"ovmf={status.ovmf_installed}, swtpm={status.swtpm_installed}"
        )
        print(
            f"  Groups: libvirt={status.user_in_libvirt_group}, kvm={status.user_in_kvm_group} | "
            f"default net: active={status.default_network_active}, "
            f"autostart={status.default_network_autostart}"
        )
        if status.vms:
            print("  VMs: " + ", ".join(f"{vm['name']} ({vm['state']})" for vm in status.vms))
        for warn in status.warnings:
            print(f"  ! {warn}")
        return 0

    print("Use 'unikit integrations waydroid|zerotier|protonvpn'.")
    return 0


def _handle_update(args: argparse.Namespace, services: CliServices) -> int:
    assert services.updater is not None
    as_json = bool(getattr(args, "json", False))
    if getattr(args, "install", False):
        target_ver = getattr(args, "version", None)
        if not target_ver:
            check_res = asyncio.run(
                services.updater.check_for_updates(force=bool(getattr(args, "force", False)))
            )
            if not check_res.update_available or not check_res.latest_version:
                if as_json:
                    _print_json(
                        {
                            "ok": check_res.status != "offline",
                            "installed": False,
                            "status": check_res.status,
                            "message": check_res.summary,
                        }
                    )
                    return 0 if check_res.status != "offline" else 1
                print(check_res.summary)
                return 0 if check_res.status != "offline" else 1
            target_ver = check_res.latest_version

        events = asyncio.run(
            _collect_job_events(
                services.updater.install_update_job(
                    services.engine,
                    target_ver,
                    dry_run=True if getattr(args, "dry_run", False) else None,
                )
            )
        )
        payload = _last_payload(events)
        ok = bool(payload.get("ok", True))
        if as_json:
            _print_json({"ok": ok, "status": events[-1].status.value, **payload})
            return 0 if ok else 1
        print(events[-2].message if len(events) >= 2 else events[-1].message)
        return 0 if ok else 1

    result = asyncio.run(
        services.updater.check_for_updates(force=bool(getattr(args, "force", False)))
    )
    if as_json:
        _print_json(
            {
                "ok": result.status != "offline",
                **asdict(result),
                "update_available": result.update_available,
                "apt_install_command": result.apt_install_command,
            }
        )
        return 0
    host_tag = f" | Host OS: Ubuntu {result.host_os_version}" if result.host_os_version else ""
    print(f"UniKit v{result.current_version} (Ubuntu {result.target_lts} LTS series{host_tag})")
    print(f"Status: {result.summary}")
    if result.update_available:
        print(f"Release page: {result.release_url}")
        print("Install automatically: unikit update --install")
        print(f"Or install manually: {result.apt_install_command}")
    if result.next_major_version and result.next_major_lts:
        print(
            f"Note: v{result.next_major_version} for Ubuntu {result.next_major_lts} LTS "
            "is also available on GitHub Releases (stay on your current series until upgrading OS)."
        )
    return 0


def run_cli(
    argv: list[str] | None = None,
    *,
    services: CliServices | None = None,
) -> int:
    """Execute the UniKit CLI command and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    if args.command is None:
        parser.print_help()
        return 0

    active_services = services or build_default_services()
    if args.command == "tui":
        from unikit.interfaces.tui.app import launch_tui

        return launch_tui(services=active_services)

    try:
        if args.command == "apps":
            return _handle_apps(args, active_services)
        if args.command == "clean":
            return _handle_clean(args, active_services)
        if args.command == "doctor":
            return _handle_doctor(args, active_services)
        if args.command == "gpu":
            return _handle_gpu(args, active_services)
        if args.command == "gaming":
            return _handle_gaming(args, active_services)
        if args.command == "power":
            return _handle_power(args, active_services)
        if args.command == "dns":
            return _handle_dns(args, active_services)
        if args.command == "integrations":
            return _handle_integrations(args, active_services)
        if args.command == "backup":
            return _handle_backup(args, active_services)
        if args.command == "update":
            return _handle_update(args, active_services)
    except Exception as exc:  # noqa: BLE001 — surface clean CLI error instead of raw traceback
        return _print_error(str(exc), as_json=as_json)

    parser.print_help()
    return 0
