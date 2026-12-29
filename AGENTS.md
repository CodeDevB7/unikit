# AGENTS.md — UniKit Architecture & Safety Guardrails

This document is the mandatory contract for all AI coding agents and contributors working on **UniKit**. Read this file and `docs/BLUEPRINT.md` before writing or modifying any code.

## 1. Language & UX Standard (MANDATORY)
- **App Language = English:** ALL user-facing text in the application—GUI labels, dialogs, tooltips, CLI `--help` descriptions, TUI screens, progress/error messages, `.desktop` metadata, PolicyKit prompts, and `app_leftovers.json` warnings—MUST be written in clear, natural, beginner-friendly **English** (avoid raw Linux jargon in the GUI).
- **Code & Comments:** Write all code identifiers, docstrings, comments, and test names in English. Prepare GUI strings for future localization (`gettext` / `_()`), escaping dynamic/ampersand text with `GLib.markup_escape_text` for libadwaita Pango-markup titles and subtitles.

## 2. Core Architecture Principles
- **Single Async Core:** All business logic (package management, cleaner, GPU & media acceleration, gaming, power/battery, integrations & DNS, troubleshooter, backup) MUST live in `src/unikit/core/`, `src/unikit/modules/`, and `src/unikit/backends/`.
- **Thin Interfaces:** `interfaces/cli/`, `interfaces/tui/`, and `interfaces/gui/` ONLY render data and forward user intent to Core. Never embed system logic inside GUI/CLI/TUI.
- **Async & Cancellable:** All long-running operations (scan, uninstall, clean, doctor, media verify, driver switch) must use `asyncio`, emit `ProgressEvent`, and honor `CancellationToken`.
- **Distro-Agnostic & Vendor-Adapter Core:** Core and `modules/` must not hardcode Ubuntu- or Lenovo-specific commands; use the abstract contracts in `backends/base.py`.

## 3. Security, Motherboard Protection & Privacy Guardrails (CRITICAL — NON-NEGOTIABLE)
- **ZERO Motherboard / Firmware / Voltage / Raw-Disk Risk (STRICT):**
  - **NEVER** add, suggest, or touch any code that writes to motherboard/firmware/low-level buses: `i2c`, `smbus`, `gpio`, `ec_sys`, `acpi_call`, `thinkpad_ec`, `tp_smapi`, `/dev/mem`, `/dev/kmem`, `/dev/port`, CPU MSRs (`wrmsr`/`rdmsr`), voltage/undervolt/TDP/overclock tools (`intel-undervolt`, `ryzenadj`, `throttled`, `nvclock`, `nvidia-smi -pl`), BIOS/UEFI flashers or NVRAM mutators (`flashrom`, `fwupdmgr`, `efivars`, `efibootmgr`, `dmidecode -w`), raw PCI writes (`setpci`), or raw disk partitioning/formatting/wipe commands (`mkfs`, `fdisk`, `gdisk`, `parted`, `wipefs`, `blkdiscard`, `/dev/sd*`, `/dev/nvme*`).
  - All `sysfs` access MUST stay strictly inside the audited static Linux kernel driver whitelist (`ideapad_laptop`, `thinkpad_acpi`, `acpi/platform_profile`).
  - This rule is enforced automatically on every test, PR, and release build by `tests/test_hardware_safety_guard.py` — **NEVER weaken, bypass, or delete this guard test**.
- **ZERO Personal Information or Secrets in Repo (STRICT):**
  - **NEVER** commit personal usernames, real `/home/<user>/` or `/media/<user>/` paths, hostnames, hardware serial numbers, personal email addresses (always use `CodeDevB7 <CodeDevB7@users.noreply.github.com>` for packaging metadata), SSH/WireGuard private keys, or API/GitHub tokens anywhere in code, tests, scripts, packaging, or docs. Use environment variables or generic placeholders (`/mnt/unikit-vm`, `vmuser`) instead. Enforced permanently by `test_no_personal_info_or_secrets_in_repo`.
- **NEVER** run GUI/CLI/TUI as `root`, and **NEVER** invoke `sudo` or `pkexec` directly from GUI/CLI code.
- All administrative actions (APT remove/purge/install codecs & drivers, Snap remove, system journald vacuum, GPU driver/profile switching, `sysfs` power/charging writes, `systemd-resolved` DNS config, Waydroid UFW/GPU/ARM rules, ZeroTier CLI, Proton VPN kill-switch fix, Wi-Fi/Bluetooth recovery) MUST go through the **Privileged D-Bus Daemon** (`src/unikit/daemon/service.py`) authorized via **PolicyKit** (`auth_admin_keep`).
- **NEVER** expose D-Bus methods accepting arbitrary shell commands (`sh -c`, `bash -c`) or arbitrary filesystem/`sysfs` paths from clients. Enforce strict server-side whitelists and validation.
- **Mandatory Audit Log:** Every mutating action must be recorded via `AuditLogger` in `src/unikit/core/audit.py`.

## 4. Module-Specific Rules
- **APT Backend & Daemon Hardening:** Use `python3-apt` (`libapt-pkg` bindings) for package inspection and dependencies. Never parse `apt` CLI stdout. When the daemon invokes `apt-get`/`dpkg`, always set `LC_ALL=C`, `DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_SUSPEND=1`, and `-o DPkg::Lock::Timeout=120` (plus `/etc/needrestart/conf.d/99-unikit.conf` in packaging). Always block removal of `PROTECTED_SYSTEM_PACKAGES`, the running kernel, and `unikit` itself both in Core previews and server-side in the daemon.
- **Package Sources, Browsers & Gaming:** Configure third-party APT repos strictly via signed DEB822 `.sources` files (`Architectures: amd64` where required, never `curl | bash`). Keep Snap removal guided and reversible (`99-unikit-nosnap.pref`, preserving `~/snap`, warning if `snap-store` is removed without `gnome-software`). For Gaming, check `i386`, `multiverse`, 32-bit Vulkan/NVIDIA GL, and Hybrid GPU PRIME offload without modifying Valve's original symlink target.
- **Safe Deep-Clean (Trash-First):** Removing user app data (`~/.config`, `~/.local/share`, `~/.cache`) MUST NOT default to permanent `rm -rf`. Move items to **Trash (FreeDesktop Trash / `gio trash`)** using the curated mapping in `src/unikit/data/app_leftovers.json` with an explicit user preview checklist.
- **3-Stage Safe Cleaner:** Every cleanup action must support `scan()` -> `preview()` (path, size, impact) -> `execute(selected_ids, dry_run=...)`. Broken Timeshift/Snapper cleanup must enforce multi-layer safety guards (never touching valid restore points, active processes, or booted subvolumes).
- **GPU Driver, Offload & Media Acceleration (Wayland-First):**
  - **NVIDIA Driver Switcher:** Wrap official **`ubuntu-drivers`** via D-Bus Daemon (`nouveau` vs `nvidia-driver-XXX-open` for GTX 16/RTX 20-50 vs legacy `nvidia-driver-XXX` for Maxwell/Pascal). Always check **Secure Boot (MOK)** status and display a reboot notice.
  - **Per-App GPU Offload:** Prioritize `switcheroo-control` and local `.desktop` overrides on Wayland.
  - **Intel Media/VA-API:** Focus on `intel-media-va-driver-non-free` (Intel Gen 8+/Iris Xe/Arc) vs `i965-va-driver` (legacy Intel), verify `vainfo` & `video`/`render` groups, and check Flatpak runtime `org.freedesktop.Platform.VAAPI.Intel` for OBS Flatpak.
  - **NVIDIA Browser VA-API:** Offer `nvidia-vaapi-driver` when using NVIDIA dGPU for browser video decode.
  - **Browser Acceleration (Firefox, Google Chrome, Chromium, Brave):** Use `user.js` for Firefox; for **Google Chrome (`.deb`) and Chromium (Snap/Flatpak/APT)** on Ubuntu, use **local `.desktop` overrides** in `~/.local/share/applications/` (do not rely solely on `chrome-flags.conf`, which official Chrome `.deb` ignores), always with automatic backup and 1-click **Reset to Default**.
- **Power & Battery (Lenovo Vantage-Style):**
  - Use `/sys/firmware/acpi/platform_profile` & `power-profiles-daemon` for thermal/performance profiles.
  - For Lenovo IdeaPad/Legion (`ideapad_laptop`), **Conservation Mode (~60%)** and **Rapid Charge** are *mutually exclusive*. For ThinkPad (`thinkpad_acpi`), use `charge_control_{start,end}_threshold`.
  - Auto-detect hardware and gracefully hide unsupported vendor controls.
- **Quick Integrations & Global Private DNS:**
  - **Global DNS (DoT):** Write ONLY to `/etc/systemd/resolved.conf.d/99-unikit-dns.conf` (never edit `/etc/systemd/resolved.conf` directly) so 1-click Reset simply deletes the drop-in. Preserve VPN per-link DNS to avoid DNS leaks.
  - **Waydroid / ZeroTier / Proton VPN / Virt-Manager (KVM):** Act as a clean wrapper + quick fixer (Waydroid official DEB822 repo setup + SHA-256 verified overlayfs ARM64/ARM32 translation `libhoudini`/`libndk` with Zip Slip checks & 1-click removal + UFW `waydroid0`, ZeroTier aliases & toggles, Proton VPN WireGuard import to NetworkManager & `pvpn-killswitch` cleanup, and Virt-Manager KVM setup using `qemu-system-x86` + `libvirt-daemon-system`/`dnsmasq-base` without standalone `dnsmasq`).
- **Native Ubuntu GNOME GUI:** Use system GTK 4 + libadwaita packages (`python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` from Ubuntu APT) with zero hardcoded color CSS so Ubuntu Yaru Light/Dark theming integrates natively. Auto-refresh live read-only status when navigating sidebar pages and inner `Adw.ViewStack` sub-tabs via a latest-wins queue.

## 5. Workflow, Versioning & Testing
- **LTS-Aligned Release Versioning & Automatic Conventional Commit Bumps (MANDATORY):**
  - **Major version (`v1.x.x`, `v2.x.x`, ...) maps 1:1 to each Ubuntu LTS generation:**
    - **`v1.x.x`** -> **Ubuntu 26.04 LTS (GNOME)** (`v1.FEATURES.BUGFIXES`).
    - **`v2.x.x`** -> **Ubuntu 28.04 LTS (GNOME)** (next LTS generation — create a `lts/26.04` maintenance branch first, then commit with `lts(28.04): ...` or include `LTS-RELEASE:` in the commit body so `release.yml` automatically bumps to `v2.0.0`).
  - **Commit Prefix Rules (automatically read by `.github/workflows/release.yml`):**
    - **Next Ubuntu LTS transition -> MUST start with `lts:` or `lts(<YY.04>):`** (or include `LTS-RELEASE:` in commit body) -> automatically bumps **MAJOR (`+v1.0.0`, `MINOR=0, PATCH=0`)**, e.g., `v1.x.x` -> `v2.0.0 (Ubuntu 28.04 LTS)`. Never use `lts:` during the current LTS cycle.
    - **New user-facing feature -> MUST start with `feat:` or `feat(<scope>):`** -> automatically bumps the **middle (FEATURES)** digit (`+v0.1.0`, e.g., `v1.0.1` -> `v1.1.0`, `v1.1.3` -> `v1.2.0`).
    - **Bugfix, safety/security hardening, refactor, perf, chore, or test -> MUST start with `fix:`, `chore:`, `refactor:`, `perf:`, or `test:`** (never `feat:` for bugfixes!) -> automatically bumps the **last (BUGFIXES)** digit (`+v0.0.1`, e.g., `v1.1.0` -> `v1.1.1`).
    - **Docs-only updates (`README.md`, `AGENTS.md`, `docs/**`) -> use `docs:`** -> skipped by `paths-ignore`, no redundant release created.
  - Keep `.github/workflows/release.yml` stamping the release title with `(Ubuntu <LTS> LTS)` and matching `.deb` package versions to the release tag.
- Work incrementally following `docs/ROADMAP_TASKS.md` (1 task = 1 focused change).
- **NEVER** execute destructive commands, switch GPU drivers, modify DNS/firewall, or write to real `sysfs` on the host during development. Write mocked unit tests with `pytest` in `tests/`.
- Run real integration tests only inside an Ubuntu Desktop VM with snapshots (or dedicated test hardware for GPU/Lenovo).
- Ensure `pytest` and `ruff check .` (plus Ubuntu 24.04 CI GTK 4 smoke test) pass before completing every task.
