# Project Blueprint: UniKit

**UniKit** is an open-source, *GNOME-focused System Management Suite* built exclusively for **Ubuntu Desktop (GNOME / GTK 4 / Wayland-first)** that brings Windows/macOS-level simplicity without taking control away from Linux users. It is designed to **complement** GNOME built-in tools (GNOME Software / App Center, GNOME System Monitor, GNOME Settings) rather than duplicate them.

> Companion Kubuntu (KDE Plasma 6) edition: **[KubuKit](https://github.com/CodeDevB7/kubukit)**.

## 1. Identity & Targets
- **Project Name:** UniKit (`unikit`, short CLI alias `ukit`, GUI `unikit-gui`)
- **Primary App Language:** **English** (GUI, CLI, TUI, PolicyKit dialogs, logs), structured for future i18n via `gettext` (`_()`)
- **Target Distro:** Exclusively **Ubuntu Desktop (GNOME, Wayland-first)** with a clean, modular Core
- **GUI Identity:** Native **GTK 4 + libadwaita** (zero hardcoded color CSS; automatically follows Ubuntu Yaru Light/Dark theme and system accent color) with custom GPL-3.0 icon (`org.unikit.app.svg`) and auto-refreshing sidebar pages & sub-tabs
- **Distribution Format:** Native Debian package (`.deb`) for seamless D-Bus, PolicyKit, `python3-apt`, `needrestart` conffile, and system `python3-gi` / `gir1.2-gtk-4.0` / `gir1.2-adw-1` integration

## 2. System Architecture
```mermaid
flowchart TD
    A["GUI (GTK 4 / libadwaita)"] --> D["UniKit Async Core"]
    B["CLI (unikit / ukit)"] --> D
    C["TUI (Textual)"] --> D

    D --> E{"Admin Privilege Needed?"}
    E -->|No| F["User-Space Operations"]
    E -->|Yes| G["PolicyKit Auth (auth_admin_keep)"]

    G --> H["Privileged D-Bus Daemon (systemd)"]
    H --> I["Validated Backend Methods"]
    I --> J["Audit Log (/var/log/unikit/audit.jsonl)"]
```

## 3. Delivered Modules & Integrations
1. **Dashboard & System Doctor:** System health overview (`dpkg --audit`, non-root `apt-get -s check`, `/proc/locks` held-lock detection, `/` & `/boot` disk space, GPU driver & VA-API check), deep-links to native GNOME tools (`gnome-control-center`, `gnome-system-monitor`, `gnome-software` / `snap-store`), and 1-click PolicyKit Quick Fixes.
2. **Unified Application Manager, Package Sources & Web Browsers:**
   - Single view for **APT, Flatpak, Snap, and AppImage** with clean default filtering (`Manual APT only` + optional **Show system packages & libraries** toggle), source badges & sizes, **Guarded Uninstall** (early blocking of protected Ubuntu/GNOME/kernel/core packages + friendly resolver messages + scrollable warnings), **Safe Deep-Clean** (curated `app_leftovers.json` + Trash-first via `gio trash --`), and simplified Flatpak/Snap sandbox permission toggles.
   - **Package Sources:** Official 1-click Ubuntu Flatpak + Flathub + GNOME Software setup (`flatpak`, `gnome-software`, `gnome-software-plugin-flatpak`), plus guided reversible Snap removal & restore (`99-unikit-nosnap.pref`, preserving `~/snap` and warning if Ubuntu App Center `snap-store` is removed).
   - **Official Web Browser Installer:** Firefox (Mozilla APT), Google Chrome, and Brave via signed DEB822 repos (`Architectures: amd64`), plus Chromium via Flathub.
3. **Safe Cleaner Engine:** Mandatory 3-stage flow (**Scan -> Preview -> Execute**) covering APT cache, orphaned packages, **disabled old Snap revisions**, unused Flatpak runtimes (read-only metadata inspection), `systemd-journald` logs, broken/cancelled **Timeshift & Snapper** snapshots (5-layer safety guard; never touches valid restore points), thumbnails, and opt-in **Firefox / Chrome / Chromium / Brave** caches across APT, Snap, and Flatpak.
4. **GPU Driver, Offload & Media Acceleration Manager (Wayland-First):**
   - **GPU Driver Switcher (via `ubuntu-drivers`):** Safe NVIDIA switching (**Nouveau** vs **NVIDIA Open `nvidia-driver-XXX-open`** vs **Legacy Proprietary**) with Secure Boot (MOK) check & reboot notice.
   - **Per-App GPU Offload & Profiles:** Launch selected apps on dGPU (`switcheroo-control` & `.desktop` overrides) plus `envycontrol`/`supergfxctl` integration.
   - **Media & Hardware Acceleration Wizard:** Intel media drivers (`intel-media-va-driver-non-free` / `i965-va-driver`), `nvidia-vaapi-driver`, Ubuntu multimedia codecs (`ubuntu-restricted-extras`), `vainfo` & `video`/`render` group checks, **OBS Studio** VA-API/QSV verification (APT & Flatpak), and hardware acceleration setup for **Firefox, Google Chrome, Chromium, and Brave** (with automatic backup & 1-click Reset).
5. **Ubuntu Gaming Setup & Hybrid GPU (Optimus):**
   - Readiness inspection and 1-click setup for `i386` multiarch, `multiverse`, 64/32-bit Vulkan & OpenGL, matching `libnvidia-gl-<series>:i386`, **Steam** (APT `steam-installer` recommended or Flatpak + `steam-devices`), **Lutris** (Flathub or APT + `wine32:i386`), **GameMode**, and **MangoHud**.
   - Auto-detected **Hybrid GPU / NVIDIA PRIME (Optimus)** controls for dual-GPU laptops: keep Steam's GUI on Intel/AMD iGPU while running games on NVIDIA (`switcherooctl launch %command%`).
6. **Power & Battery Manager (Lenovo Vantage-Style):**
   - System performance profiles (*Battery Saver / Balanced / Performance*) via `platform_profile` & `power-profiles-daemon`.
   - Lenovo battery charging modes (**Normal / Conservation ~60% / Rapid Charge** for IdeaPad/Yoga/Legion; custom thresholds for ThinkPad) with mutual-exclusivity enforcement and optional systemd boot persistence.
7. **Quick Integrations & Global Private DNS:**
   - **Global Private DNS (DoT):** System-wide DNS via `/etc/systemd/resolved.conf.d/99-unikit-dns.conf` (Automatic/ISP, Cloudflare, Quad9, Google, AdGuard DNS) + Flush DNS Cache while preserving VPN per-link DNS.
   - **Waydroid Control, Installer & ARM64/ARM32 Translation:** Official `repo.waydro.id` DEB822 setup (`GAPPS` / `Vanilla`), SHA-256 verified **ARM64 + ARM32 APK translation** (`libhoudini` recommended for Intel / `libndk` recommended for AMD via non-destructive overlayfs, mutually exclusive switching & 1-click removal), Wayland check, detached session Start/Stop/Restart, Full UI launcher, Multi-Window toggle, APK installer, and UFW `waydroid0` fix.
   - **ZeroTier Manager:** Join/Leave networks with friendly aliases, connection status & virtual IP copy, and `allowDefault`/`allowDNS`/`allowManaged` toggles.
   - **Proton VPN Helper:** Official app status, 1-click **WireGuard `.conf`** import into **NetworkManager**, and emergency **Fix Kill Switch (`pvpn-killswitch`)**.
   - **Virt-Manager (QEMU/KVM + libvirt):** VT-x/AMD-V & `/dev/kvm` diagnostics, 1-click Ubuntu VM stack (`qemu-system-x86`, `libvirt-daemon-system`, UEFI `ovmf`, TPM 2.0 `swtpm`, without conflicting standalone `dnsmasq`), `default` NAT network (`virbr0`)/UFW fix, and `libvirt`/`kvm` group setup.
8. **Lightweight Backup & Snapshots:** Metadata-only JSON export/inspect/dry-run restore of installed apps & dotfiles, root filesystem (`ext4`/Btrfs) readiness checks, 1-click **Timeshift** / **Snapper + Btrfs Assistant** installer, native app launchers, and `< 30 GiB` RSYNC low-disk warnings.

## 4. Safety, Hardening & Delegated Scope
- **Hardware-Safety CI Guard:** Automated CI test (`tests/test_hardware_safety_guard.py`) forbids low-level hardware bus/register access (`i2c`, `smbus`, `gpio`, `ec_sys`, `/dev/mem`, `/dev/port`, `msr`, `flashrom`, `efivars`) and locks all `sysfs` writes to audited Linux kernel driver paths.
- **Background Upgrade Resilience:** Daemon APT commands enforce `-o DPkg::Lock::Timeout=120` and `NEEDRESTART_SUSPEND=1`, and the `.deb` ships `/etc/needrestart/conf.d/99-unikit.conf` so concurrent `unattended-upgrades` runs do not interrupt active UniKit daemon transactions.
- **Delegated to GNOME:** Full Software Center (GNOME Software / App Center), detailed Task Manager (GNOME System Monitor), full Settings panels (`gnome-control-center`).
- **v2.0+ Backlog:** Additional laptop power vendors (ASUS/Dell), beginner-friendly NTFS/ext4 Auto-Mount manager, Boot Speed Analyzer, and APT repository / Launchpad PPA hosting.

## 5. Release Milestones
- **v1.0.0 – v1.0.2 (Current Release — Core, GTK 4 GUI & Ubuntu 24.04 CI Verified):**
  - Full feature parity with KubuKit Phases 1–7 adapted natively for **Ubuntu Desktop (GNOME / GTK 4 + libadwaita / Wayland-first)**.
  - 142/142 unit tests passing, Ruff clean (0 errors), `.deb` install + real headless GTK 4 + libadwaita 9-page smoke test passing on Ubuntu 24.04 CI, and auto-refreshing sidebar pages & sub-tabs.
  - Pending manual/VM verification: full 13-step E2E run inside a fresh Ubuntu Desktop (GNOME) KVM VM (`scripts/vm_self_test.py`) + real GNOME screenshots for `README.md`.
