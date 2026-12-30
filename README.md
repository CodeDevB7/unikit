# UniKit

[![Latest Release](https://img.shields.io/github/v/release/CodeDevB7/unikit?display_name=tag)](https://github.com/CodeDevB7/unikit/releases/latest)
[![CI](https://github.com/CodeDevB7/unikit/actions/workflows/ci.yml/badge.svg)](https://github.com/CodeDevB7/unikit/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**UniKit** is an open-source, GNOME-focused System Management Suite built exclusively for **Ubuntu Desktop (GNOME / GTK 4 / Wayland-first)**. A single async Python Core powers its native **GTK 4 + libadwaita GUI** (`unikit-gui`), **CLI** (`unikit` / `ukit`), and **Textual TUI** (`unikit tui`), with privileged system changes delegated strictly to an on-demand **PolicyKit-protected D-Bus daemon** (`org.unikit.Daemon`).

> Looking for Kubuntu (KDE Plasma 6)? See the companion project **[KubuKit](https://github.com/CodeDevB7/kubukit)**.

## Why UniKit?

I built UniKit as a longtime Windows user transitioning to Linux. Moving to Linux is exciting, but everyday tasks that Windows users take for granted — like managing apps across multiple formats, setting up NVIDIA/VA-API video acceleration, fixing muffled built-in laptop mics, configuring gaming dependencies, or toggling Lenovo battery conservation mode — are often scattered across terminal commands and forum guides.

UniKit brings those everyday essentials together in one native GTK 4 + libadwaita app, keeping Linux approachable without taking control away from you, running the GUI as root, or replacing GNOME's built-in tools.

## Screenshots (Native Ubuntu GNOME — GTK 4 + libadwaita)

### System Health Dashboard, Dual-Boot Recovery & Quick Fixes
![UniKit Dashboard and System Doctor](docs/screenshots/dashboard.png)

### GPU Drivers, VA-API Hardware Acceleration, Codecs & Clean Mic DSP
![UniKit GPU, Media and Audio](docs/screenshots/gpu-media.png)

### Ubuntu Gaming Setup (Steam, Lutris, 32-bit Vulkan & GameMode)
![UniKit Gaming Setup](docs/screenshots/gaming.png)

## Features

- **Unified App Manager, Package Sources & Web Browsers**
  - Browse, search, and filter **APT**, **Flatpak**, **Snap**, and **AppImage** apps in one place, with a clean default view (`Manual APT only` + optional **Show system packages & libraries** toggle) and auto-refreshing tabs/sub-tabs.
  - **Guarded Uninstall** across all 4 formats with preview, space estimate, optional purge/data-delete, Trash-first removal for AppImages, and early blocking of protected Ubuntu/GNOME/kernel/core OS packages.
  - **1-Click Add AppImage to Application Menu:** copies any verified ELF `.AppImage` into `~/Applications/` (`chmod +x`), creates a local `.desktop` launcher (`~/.local/share/applications/`), and offers optional 1-click installation of `libfuse2t64` (never installs legacy `fuse` or breaks `fuse3`).
  - **Safe Deep-Clean** (Trash-first via `gio trash --` so folders can be restored from Files) covering curated profiles including Firefox, Google Chrome (`google-chrome-stable`), Brave, Chromium, VLC, GIMP, VS Code, OBS Studio, Lutris, and Discord.
  - **Startup Apps Manager (`FreeDesktop Autostart`):** inspect and enable/disable user & non-essential system login apps strictly in `~/.config/autostart/` (100% synced with GNOME Startup Applications; Trash-first restore for system overrides; essential GNOME/PipeWire/Polkit daemons protected).
  - Simplified **Flatpak & Snap sandbox permissions** toggles.
  - Official **Ubuntu Flatpak + Flathub + GNOME Software** 1-click setup (`flatpak`, `gnome-software`, `gnome-software-plugin-flatpak`), **Office & Windows Document Fonts Compatibility Pack** (`fonts-crosextra-carlito` ≈ Calibri, `fonts-crosextra-caladea` ≈ Cambria, `fonts-liberation2` ≈ Arial/Times New Roman — zero EULA hangs, never alters GNOME UI fonts), plus a **guided, reversible Snap removal & restore** workflow (`99-unikit-nosnap.pref`, preserving `~/snap` and warning if Ubuntu App Center `snap-store` is removed).
  - Official **Web Browser Installer / Reinstaller** for **Firefox** (Mozilla APT), **Google Chrome**, and **Brave** (DEB822 repositories scoped to `Architectures: amd64`), plus **Chromium** via Flathub.
- **3-Stage Safe Cleaner (`Scan -> Preview -> Execute`)**
  - APT orphan dependencies & package archive cache, disabled old Snap revisions, unused Flatpak runtimes (read-only metadata inspection), `systemd-journald` logs, incomplete/cancelled **Timeshift & Snapper** snapshots (5-layer safety guard; never touches valid restore points), thumbnails, and opt-in **Firefox / Chrome / Chromium / Brave** web caches across **APT, Snap, and Flatpak**.
- **GPU Drivers, Media VA-API, Browser Acceleration & Built-in Mic Clean DSP**
  - Live detection of active **Intel (`i915`/`xe`, `vainfo` iHD)** and **NVIDIA** drivers (`nvidia-driver-*` + module version) and Secure Boot MOK notices.
  - NVIDIA driver switcher (`nouveau`, `nvidia-open`, `nvidia-proprietary` via `ubuntu-drivers`), **Intel/NVIDIA VA-API** presets, separate **Multimedia Codecs** (`ubuntu-restricted-extras`), **OBS Studio** APT/Flatpak diagnostics, **Browser VA-API status & 1-click setup/reset**, Wayland **Per-App GPU Offload**, and 1-click user-space **Built-in Microphone Clean DSP (PipeWire WebRTC)** fixing stereo phase inversion (`FL`/`FR`), DC offset, fan rumble, echo, and keyboard clicks (reversible via Trash, zero root required).
- **Gaming Setup (Steam, Lutris, Vulkan 32-bit, Hybrid GPU, GameMode & MangoHud)**
  - Preflight readiness checks for 32-bit multiarch (`i386`), Ubuntu `multiverse`, 64/32-bit Vulkan & OpenGL (`libvulkan1:i386`, `mesa-vulkan-drivers:i386`, `libgl1:i386`), matching 32-bit NVIDIA GL (`libnvidia-gl-<series>:i386`), `wine32:i386`, and `steam-devices` controller udev rules.
  - 1-click installation for **Steam** (Native APT `steam-installer` recommended, or Flatpak + `steam-devices`) and **Lutris** (Flatpak from Flathub or Native APT from `multiverse` + Wine 32-bit), plus optional **GameMode** & **MangoHud** — warning against Snap Steam and NTFS game libraries.
  - Auto-detected **Hybrid GPU / NVIDIA PRIME (Optimus)** controls for dual-GPU laptops: keep the Steam UI on Intel/AMD iGPU to save battery while launching games on NVIDIA (`switcherooctl launch %command%`), with automatic `.desktop` backup and 1-click reset.
- **Laptop Power, Lenovo Battery & ZRAM Memory Compression**
  - Performance profiles (`low-power`, `balanced`, `performance`) via ACPI `platform_profile` / `powerprofilesctl`.
  - Live read-only **Battery Telemetry** via `upower` (percentage, real charging state, real-time **Watt** draw, **Battery Health %**, and charge cycles) plus Lenovo Vantage-style mutually exclusive battery modes (**Normal / Conservation ~60% / Rapid Charge** on supported IdeaPad/Legion and ThinkPad thresholds) with optional boot persistence and dual-boot guidance.
  - **1-Click ZRAM Memory Compression (Anti-Freeze)** via official `systemd-zram-generator` drop-in (`/etc/systemd/zram-generator.conf.d/99-unikit-zram.conf`, `zstd`, `min(ram/2, 8 GiB)`, priority 100) — prevents out-of-memory freezes like Windows Memory Compression without touching `/etc/fstab` or existing disk swap.
- **Quick Integrations & Global Private DNS**
  - **Global Private DNS (DoT)** via `/etc/systemd/resolved.conf.d/99-unikit-dns.conf` (Cloudflare, Quad9, AdGuard, Google, or 1-click reset to Automatic/ISP) + DNS cache flush.
  - **Waydroid** official repo setup (`GAPPS` / `Vanilla`), **GPU hardware acceleration selector** (pin Intel/AMD iGPU on hybrid laptops, AMD/Intel/Nouveau dGPU, SwiftShader software fallback for NVIDIA-only PCs, or Automatic via `drm_device` + `waydroid upgrade -o`), SHA-256 verified **ARM64 + ARM32 APK translation** (`libhoudini` for Intel / `libndk` for AMD via non-destructive overlayfs, 1-click reversible), 1-click **Open Storage Folder** (Android `/sdcard` with safe POSIX ACL access preserving UID 1023), session controls, APK install & `waydroid0` UFW repair; **ZeroTier** network manager with friendly aliases; **Proton VPN** WireGuard `.conf` import into NetworkManager + stuck `pvpn-*` kill-switch cleanup; and **Virt-Manager (QEMU/KVM + libvirt)** 1-click Ubuntu VM setup (`qemu-system-x86`, `libvirt-daemon-system`, UEFI `ovmf`, TPM 2.0 `swtpm`, `default` NAT network, UFW `virbr0`, and `libvirt`/`kvm` user groups).
- **System Doctor, Dual-Boot Wellness & Lightweight Backup**
  - Read-only diagnostics (`dpkg --audit`, non-root `apt-get -s check`, `/proc/locks` lock detection, `/` & `/boot` disk space, GPU, VA-API, **Wi-Fi dual-boot driver/rfkill health**, **NVIDIA sleep/resume services**, and **dual-boot clock sync**) with 1-click recovery actions (**Reset/Reload Wi-Fi**, non-root **Restart Audio PipeWire**, **Restart Bluetooth**, and **Enable NVIDIA Sleep Services**).
  - Metadata-only JSON app/dotfile backup & dry-run restore, root filesystem (`ext4`/Btrfs) readiness detection, 1-click **Timeshift** (`ext4` RSYNC / Btrfs `@`) and **Snapper + Btrfs Assistant** installation, native snapshot-app launchers, and low-free-space (`< 30 GiB`) RSYNC warnings.
- **Updates & About (LTS-Aligned GitHub Self-Updater)**
  - Dedicated **Updates & About** tab plus a live bottom-right version indicator (`v1.x.x` / `Update available`) that checks GitHub Releases politely (read-only, zero telemetry, cached 24h, silent offline, toggleable on startup) and automatically aligns with your host OS LTS from `/etc/os-release` (locking Ubuntu 26.04 LTS to `v1.x.x` and unlocking `v2.x.x` only after upgrading to 28.04 LTS).
  - Includes **1-click Download & Install Update** via PolicyKit daemon (`SHA256SUMS.txt` + `dpkg-deb` verification, automatic cleanup of all temporary `.deb`/checksum files, and optional 1-click app restart), auto-generated release changelogs, and **1-Click Copy Safe System Summary** (privacy-sanitized Markdown stripping username, hostname, IPs, MACs, and emails for GitHub bug reports).

---

> [!IMPORTANT]
> **Ubuntu-Only Support (GNOME):**
> UniKit is built and tested **exclusively for standard Ubuntu Desktop** (GNOME / GTK 4 / Wayland-first). Kubuntu (use [KubuKit](https://github.com/CodeDevB7/kubukit) instead) and other Linux distributions — including Debian, Linux Mint, Pop!_OS, Fedora, and Arch-based distros — are **untested and unsupported**.
>
> Read-only diagnostics (`unikit doctor`, `unikit power status`, `--dry-run`) are safe to run anytime. Before running major system changes (NVIDIA driver switching, Snap removal, Gaming multiarch setup, or firewall/VPN fixes), creating a **Timeshift** snapshot is recommended.

## Installation

### Release Versioning & Ubuntu LTS Compatibility
UniKit aligns its **major version number** with each **Ubuntu LTS** generation so users staying on a specific LTS can always pick the matching release from the [GitHub Releases](https://github.com/CodeDevB7/unikit/releases) tab without breaking changes:

| Release Series | Target Ubuntu Version | Updates Included |
| :--- | :--- | :--- |
| **`v1.x.x`** (Current) | **Ubuntu 26.04 LTS** (GNOME) | All feature additions & bugfixes (`v1.FEATURES.BUGFIXES`) |
| **`v2.x.x`** (Future) | **Ubuntu 28.04 LTS** (Next LTS) | Reserved for the next LTS generation |

### Option 1: Download `.deb` from GitHub Releases (Recommended)
Download the latest `unikit_*_all.deb` package from the **[GitHub Releases](https://github.com/CodeDevB7/unikit/releases/latest)** page and install it with APT so system dependencies (`python3-apt`, `python3-dbus-next`, `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`, PolicyKit, D-Bus, and systemd units) are configured automatically:

```bash
sudo apt install ./unikit_*_all.deb
```

### Option 2: Build `.deb` Locally from Source
```bash
sudo apt install debhelper dh-python pybuild-plugin-pyproject dpkg-dev python3-all python3-setuptools
git clone https://github.com/CodeDevB7/unikit.git
cd unikit
cp -r packaging/debian debian
chmod +x debian/rules debian/postinst debian/postrm
dpkg-buildpackage -us -uc -b
sudo apt install ../unikit_*.deb
```

### Option 3: Developer Virtualenv Setup
```bash
git clone https://github.com/CodeDevB7/unikit.git
cd unikit
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,dbus]"
pytest -v
ruff check .
```

---

## Usage & Manual

### Launching Interfaces
```bash
unikit-gui          # Native Ubuntu GNOME (GTK 4 + libadwaita) desktop app
unikit tui          # Interactive terminal UI (requires unikit[tui])
unikit --help       # Full CLI help (alias: ukit)
```

> [!TIP]
> **Safe Dry-Run Mode (GUI Safety Lock):**
> Every time you open `unikit-gui`, the global **Dry-Run Mode** checkbox at the **bottom-left of the sidebar** starts **enabled (checked)** so accidental clicks only preview actions without changing your system. **Uncheck `Dry-Run Mode`** at the bottom-left whenever you are ready to apply real changes.
>
> In the CLI, most mutating commands support **`--dry-run`** to preview actions safely and **`--json`** for structured machine-readable output.

### CLI Command Reference

| Area | Common Commands | Description |
| :--- | :--- | :--- |
| **Doctor** | `unikit doctor` | Run read-only system health checks (dpkg/APT, locks, disk, GPU, VA-API, Wi-Fi, NVIDIA sleep, dual-boot clock) |
| | `unikit doctor --summary [--json]` | Print a privacy-sanitized Markdown system summary ready to paste into bug reports |
| | `unikit doctor --fix <action> [--dry-run]` | Run a whitelisted recovery action (`dpkg-configure`, `apt-fix-broken`, `flush-dns-cache`, `wifi-reset`, `audio-restart`, `bluetooth-restart`, `nvidia-sleep-enable`, `waydroid-ufw`, `protonvpn-killswitch-fix`) |
| **Apps** | `unikit apps list [--source apt\|flatpak\|snap\|appimage] [--search QUERY] [--manual-only]` | List and filter installed applications with sizes |
| | `unikit apps add-appimage <FILE.AppImage> [--name NAME] [--dry-run]` | Copy a verified ELF `.AppImage` into `~/Applications/` (`chmod +x`) and add an Application Menu entry |
| | `unikit apps install-fuse2 [--dry-run]` | Install `libfuse2t64` for older AppImages (safe alongside `fuse3` & Ubuntu GNOME) |
| | `unikit apps startup <list\|enable\|disable> [<desktop_id>] [--dry-run]` | List or safely enable/disable FreeDesktop startup apps in `~/.config/autostart/` (protected GNOME daemons locked) |
| | `unikit apps uninstall <apt\|flatpak\|snap\|appimage> <app_id> [--purge] [--dry-run]` | Preview and safely uninstall an app (blocks essential Ubuntu/GNOME packages; Trash-first for AppImages) |
| | `unikit apps deep-clean <app_id> [--dry-run]` | Move curated leftover app folders to Trash (`gio trash --`) |
| | `unikit apps permissions <flatpak\|snap> <app_id> [--grant\|--revoke PERM]` | Inspect or toggle sandbox permissions |
| **Package Sources** | `unikit apps sources status` | Check Flatpak/Flathub readiness, Office fonts, and Snap preflight warnings |
| | `unikit apps sources setup-flatpak [--dry-run]` | Install `flatpak`, `gnome-software`, `gnome-software-plugin-flatpak`, and Flathub |
| | `unikit apps sources install-office-fonts [--dry-run]` | Install open-source Office-compatible fonts (`fonts-crosextra-carlito`, `fonts-crosextra-caladea`, `fonts-liberation2`) |
| | `unikit apps sources remove-snap [--dry-run] [--allow-no-browser]` | Safely remove Snap in dependency order + pin APT (`99-unikit-nosnap.pref`, preserves `~/snap`) |
| | `unikit apps sources restore-snap [--dry-run]` | Reverse Snap removal and reinstall `snapd` |
| **Web Browsers** | `unikit apps browsers status` | Show installed packaging format (APT / Snap / Flatpak) for Firefox, Chrome, Brave, Chromium |
| | `unikit apps browsers install <firefox\|google-chrome\|brave\|chromium> [--method apt\|flatpak] [--dry-run]` | Install or reinstall official browsers via DEB822 APT repos (`Architectures: amd64`) or Flathub |
| **Safe Cleaner** | `unikit clean scan [--browser-cache]` | Stage 1 & 2 scan/preview (add `--browser-cache` for Firefox/Chrome/Chromium/Brave across APT/Snap/Flatpak) |
| | `unikit clean run --all [--browser-cache] [--dry-run]` | Stage 3 execute cleanup (or select specific items with `--id <id>`) |
| **GPU & Media** | `unikit gpu status` | Show GPUs, active Intel/NVIDIA drivers, VA-API profiles, OBS, and browser GPU acceleration status |
| | `unikit gpu driver <nouveau\|nvidia-open\|nvidia-proprietary> [--dry-run]` | Switch NVIDIA driver flavor via `ubuntu-drivers` |
| | `unikit gpu media <intel-modern\|intel-legacy\|nvidia-vaapi\|ubuntu-codecs> [--dry-run]` | Install VA-API drivers or multimedia codecs (`ubuntu-restricted-extras`) |
| | `unikit gpu browser <firefox\|google-chrome\|chromium\|brave> [--reset] [--dry-run]` | Enable or reset browser hardware video acceleration (with automatic backup) |
| | `unikit gpu offload <app.desktop> [--nvidia-env] [--reset] [--dry-run]` | Configure or reset Wayland per-app discrete GPU offload |
| | `unikit gpu mic <status\|enable\|disable> [--channel fl\|fr\|auto] [--hw-gain 28\|50\|keep] [--dry-run]` | Inspect, enable, or revert user-space PipeWire WebRTC Clean Mic DSP (fixes phase inversion, DC offset & noise) |
| **Gaming** | `unikit gaming status` | Inspect `i386`, `multiverse`, 64/32-bit Vulkan/NVIDIA libs, Steam, Lutris, GameMode, and MangoHud |
| | `unikit gaming install-steam [--method apt\|flatpak] [--dry-run]` | Install Steam (Native APT `steam-installer` + 32-bit Vulkan/GPU libs, or Flatpak + `steam-devices`) |
| | `unikit gaming install-lutris [--method flatpak\|apt] [--dry-run]` | Install Lutris (Flatpak from Flathub, or Native APT + `wine32:i386` + `winetricks` + 32-bit Vulkan) |
| | `unikit gaming install-extras [--dry-run]` | Install GameMode (+ 32-bit libs), MangoHud, and `vulkan-tools` |
| | `unikit gaming steam-gpu <igpu\|nvidia\|reset> [--dry-run]` | On hybrid Intel/AMD + NVIDIA laptops, keep Steam GUI on iGPU (save battery) or run on NVIDIA / reset |
| **Power** | `unikit power status` | Inspect thermal profile and Lenovo battery charging state |
| | `unikit power profile <low-power\|balanced\|performance> [--dry-run]` | Set system performance profile |
| | `unikit power charging <normal\|conservation\|rapid> [--no-persist] [--dry-run]` | Set Lenovo battery charging mode (with optional boot persistence) |
| | `unikit power zram <status\|enable\|disable> [--dry-run]` | Inspect, enable, or disable ZRAM memory compression (`systemd-zram-generator`, `zstd`) |
| **DNS** | `unikit dns status` | Inspect Global Private DNS (DoT) drop-in and active VPN links |
| | `unikit dns set <automatic\|cloudflare\|quad9\|adguard\|google> [--dry-run]` | Apply or reset Global Private DNS via `systemd-resolved` |
| | `unikit dns flush [--dry-run]` | Flush `systemd-resolved` DNS cache |
| **Integrations** | `unikit integrations waydroid <status\|setup\|gpu\|arm-install\|arm-remove\|open-storage\|grant-storage\|start\|stop\|restart\|multi-window\|install-apk\|fix-network>` | Install Waydroid (`--variant gapps\|vanilla`), select GPU (`gpu <auto\|igpu\|dgpu\|software>`), add/remove ARM64+ARM32 translation, open Android internal storage (`/sdcard`) with safe ACL access, control sessions, install APKs, or fix UFW `waydroid0` |
| | `unikit integrations zerotier <list\|join\|leave\|alias>` | Manage ZeroTier networks and friendly XDG aliases |
| | `unikit integrations protonvpn <status\|import-wg\|fix-killswitch>` | Import WireGuard `.conf` into NetworkManager or remove stuck `pvpn-*` kill-switch interfaces |
| | `unikit integrations virt-manager <status\|setup\|fix-network\|fix-groups>` | Inspect VT-x/AMD-V & KVM readiness, install Virt-Manager + libvirt/OVMF/swtpm, fix `virbr0`/UFW, or add user to `libvirt`/`kvm` |
| **Backup** | `unikit backup snapshots` | Inspect root filesystem (`ext4`/Btrfs) and Timeshift/Snapper readiness |
| | `unikit backup install-snapshot <timeshift\|snapper> [--dry-run]` | Install Timeshift (`ext4` RSYNC / Btrfs `@`) or Snapper + Btrfs Assistant (Btrfs only) |
| | `unikit backup export [--output FILE]` | Export installed app list & dotfile metadata to JSON |
| | `unikit backup inspect <FILE>` | Inspect an exported UniKit backup bundle |
| **Updates** | `unikit update [--force] [--install] [--dry-run] [--json]` | Check GitHub Releases or run SHA-256 verified 1-click self-update with automatic temp cleanup |

---

## Security & Architecture

- **No `sudo` / `pkexec` in user interfaces:** Privileged actions communicate exclusively with `org.unikit.Daemon` over the system D-Bus, validated server-side against strict whitelists, authorized via **PolicyKit** (`org.freedesktop.PolicyKit1`), and recorded in `/var/log/unikit/audit.jsonl`.
- **Hardware-Safety & Privacy CI Guard:** Automated CI checks (`tests/test_hardware_safety_guard.py`) fail builds if any motherboard/firmware/voltage/raw-disk risk (`i2c`, `smbus`, `gpio`, `ec_sys`, `acpi_call`, `/dev/mem`, `/dev/port`, `msr`, `undervolt`, `ryzenadj`, `flashrom`, `fwupdmgr`, `efivars`, `efibootmgr`, `setpci`, `mkfs`, `fdisk`, `parted`, `/dev/sd*`, `/dev/nvme*`), non-whitelisted `/sys/` path, or personal data/secret leak is ever introduced.
- **Background Upgrade Resilience:** Daemon APT transactions use `-o DPkg::Lock::Timeout=120`, `NEEDRESTART_SUSPEND=1`, and `/etc/needrestart/conf.d/99-unikit.conf` so concurrent `unattended-upgrades` or `needrestart` hooks never interrupt active operations.
- **Trash-first & Reversible:** User-space cleanup always moves files to Trash (`gio trash --`), browser/desktop overrides create automatic backups before modifying `~/.local/share/applications/` or `user.js`, DNS uses a single drop-in (`/etc/systemd/resolved.conf.d/99-unikit-dns.conf`), and Snap removal is reversible via `99-unikit-nosnap.pref` while preserving `~/snap`.
- **Native Ubuntu GNOME UI:** The GTK 4 + libadwaita GUI uses standard Adwaita widgets with zero hardcoded stylesheets so Ubuntu Yaru Light/Dark themes, accent colors, and GNOME Wayland integration work natively, with automatic live status refresh whenever you switch sidebar pages or sub-tabs.
- **Verified in CI:** Backed by **162 automated unit tests** (`pytest` + `ruff`), Ubuntu 24.04 `.deb` build & install validation, a real headless **GTK 4 + libadwaita 10-page smoke test** under `xvfb-run`, and a reusable 13-step Ubuntu KVM E2E runner ([scripts/vm_self_test.py](scripts/vm_self_test.py)).

## Project Documentation
- [AGENTS.md](AGENTS.md) — Architecture boundaries, English-only app standard, and security guardrails.
- [docs/BLUEPRINT.md](docs/BLUEPRINT.md) — Full system blueprint and v1.0 scope.
- [docs/ROADMAP_TASKS.md](docs/ROADMAP_TASKS.md) — Incremental task checklist from Phase 1 to Release 1.0.
- [docs/VM_TEST_CHECKLIST.md](docs/VM_TEST_CHECKLIST.md) — End-to-end verification checklist for Ubuntu 24.04 / 26.04 LTS.
- Repository: https://github.com/CodeDevB7/unikit

## Trademark Notice
UniKit is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Canonical Ltd. / Ubuntu, the GNOME Foundation, Lenovo, NVIDIA Corporation, Valve Corporation, Lutris, Proton AG, ZeroTier, Inc., or Google LLC. All trademarks and product names are the property of their respective owners and are used solely for descriptive compatibility purposes. UniKit uses its own custom GPL-3.0 application icon (`org.unikit.app.svg`) alongside standard GNOME Adwaita/Yaru symbolic icons and does not bundle third-party brand logos.

## License
Copyright (C) 2026 CodeDevB7

UniKit is free software licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**. See [LICENSE](LICENSE) for the full license text.
