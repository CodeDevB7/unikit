# Development Roadmap & Agent Tasks (UniKit)

**Current Status:** **v1.0.1+** released on GitHub (`CodeDevB7/unikit`) — Phases 1–7 feature parity complete, **native GTK 4 + libadwaita GUI** built & verified across all 9 pages in **Ubuntu 24.04 GitHub Actions CI (`xvfb-run`)**, **142 unit tests passing**, and **Ruff clean (0 errors)**. Full 13-step Ubuntu Desktop (GNOME) VM E2E run (`Task 6.3`) and real Ubuntu GNOME screenshots are queued next. Companion Kubuntu (KDE Plasma 6) edition: **[KubuKit](https://github.com/CodeDevB7/kubukit)**.

Use this checklist to track delivered milestones and assign incremental tasks (e.g., *"Work on Task X.Y following AGENTS.md"*). Remember: **all app UI/CLI/TUI output must be in English**.

## Phase 1 — Foundation & Security (Core + Daemon)
- [x] **Task 1.1:** Project scaffold, `pyproject.toml`, `AGENTS.md`, `docs/BLUEPRINT.md`, and starter unit tests.
- [x] **Task 1.2:** Complete `src/unikit/core/config.py` with schema validation (TOML/JSON) and XDG path defaults.
- [x] **Task 1.3:** Implement D-Bus daemon contract in `src/unikit/daemon/service.py` and PolicyKit checks in `src/unikit/daemon/polkit.py` (`dbus-next`) + mocked unit tests.
- [x] **Task 1.4:** Implement `src/unikit/backends/apt.py` using `python3-apt` (list packages, sizes, orphan detection, dry-run uninstall/purge) + mocked unit tests.

## Phase 2 — CLI & Core Modules
- [x] **Task 2.1:** Implement `flatpak.py`, `snap.py` (including disabled old revisions detection), and `appimage.py` backends + unit tests.
- [x] **Task 2.2:** Build `modules/apps/` (cross-format aggregation, filtering, and Safe Deep-Clean using `data/app_leftovers.json` + Trash-first).
- [x] **Task 2.3:** Build `modules/cleaner/` (Scan -> Preview with impact notes -> Execute with `--dry-run`).
- [x] **Task 2.4:** Build `modules/troubleshooter/` (`unikit doctor`: check dpkg/apt health via non-root `apt-get -s check`, `/proc/locks` lock detection, disk space, GPU driver, and VA-API status).
- [x] **Task 2.5:** Build English CLI in `interfaces/cli/` (`apps`, `clean`, `doctor`, `backup`, `gpu`, `gaming`, `power`, `dns`, `integrations`) supporting `--json` and `--dry-run`.

## Phase 3 — TUI (Textual)
- [x] **Task 3.1:** Build `unikit tui` in `interfaces/tui/` with interactive tabs (Dashboard, Apps, Cleaner, Doctor, Backup) consuming Core `ProgressEvent` streams.

## Phase 4 — Native Ubuntu GNOME GUI (GTK 4 + libadwaita)
- [x] **Task 4.1:** Build native GTK 4 + libadwaita application shell (`Adw.ApplicationWindow`, `Adw.NavigationSplitView`, inheriting Ubuntu Yaru Light/Dark) with main sidebar navigation.
- [x] **Task 4.2:** Build Dashboard page (system health summary + `gnome-control-center` / `gnome-system-monitor` / `gnome-software` deep-links + 1-click Quick Fixes).
- [x] **Task 4.3:** Build Applications page (source badges, search, Uninstall/Deep-Clean/Sandbox preview dialogs) and Cleaner page (3-stage wizard).
- [x] **Task 4.4:** Build `modules/backup/` (JSON package/dotfile metadata export/import & Timeshift/Snapper detection).

## Phase 5 — GPU, Driver Switcher, Media Accel, Lenovo Power & Sandbox
- [x] **Task 5.1:** Implement `backends/gpu_hw.py` and `modules/gpu/` for GPU/driver detection and **Per-App GPU Offload** (`switcheroo-control` & local `.desktop` overrides).
- [x] **Task 5.2:** Add **GPU Driver Switcher** (wrapping `ubuntu-drivers` via D-Bus Daemon for Nouveau / NVIDIA Open `-open` / Legacy Proprietary + Secure Boot MOK check) and `envycontrol`/`supergfxctl` profile integration.
- [x] **Task 5.3:** Implement `backends/media_accel.py` for **Media & Hardware Acceleration Wizard** (Intel Gen 8+ `intel-media-va-driver-non-free` vs `i965-va-driver`, `nvidia-vaapi-driver`, separate Ubuntu multimedia codecs `ubuntu-restricted-extras`, `vainfo`, OBS APT/Flatpak VA-API/QSV check, and **Firefox** `user.js` + **Google Chrome** / **Chromium** / **Brave** local `.desktop` override setup with backup & 1-click Reset).
- [x] **Task 5.4:** Implement `backends/power_lenovo.py` and `modules/power/` (`platform_profile`/`power-profiles-daemon`, mutually exclusive Lenovo Conservation Mode ~60% & Rapid Charge, ThinkPad thresholds, and optional systemd boot persistence).
- [x] **Task 5.5:** Add simplified Flatpak & Snap sandbox permission toggles in app details (GUI & CLI).

## Phase 5.5 — Quick Integrations & Global Private DNS
- [x] **Task 5.6:** Implement **Global Private DNS (DoT)** in `backends/network_dns.py` via `/etc/systemd/resolved.conf.d/99-unikit-dns.conf` (Cloudflare, Quad9, Google, AdGuard, 1-click Reset, Flush DNS Cache).
- [x] **Task 5.7:** Implement **Waydroid Control** in `modules/integrations/` (Wayland check, detached container/session Start/Stop/Restart, Full UI launcher, Multi-Window toggle, APK installer, and UFW `waydroid0` network fix).
- [x] **Task 5.8:** Implement **ZeroTier Manager** (Join/Leave + friendly aliases + status/copy IP + route/DNS toggles) and **Proton VPN Helper** (WireGuard `.conf` import to NetworkManager + `pvpn-killswitch` cleanup).

## Phase 6 — Packaging, CI/CD & Ubuntu GNOME Verification
- [x] **Task 6.1:** Complete Debian packaging metadata in `packaging/debian/` (`control` with `python3-gi`/`gir1.2-gtk-4.0`/`gir1.2-adw-1`, `rules`, `postinst`, `postrm`, `unikit.install`), custom Ubuntu-palette GPL-3.0 icon (`org.unikit.app.svg`), and local builder (`packaging/build_local_deb.py`).
- [x] **Task 6.2:** Add GitHub Actions CI (`.github/workflows/ci.yml` with `ruff`, `pytest`, `.deb` build/install, and real headless GTK 4 + libadwaita 9-page smoke test) and automated patch release workflow (`.github/workflows/release.yml`, skipping doc-only pushes).
- [ ] **Task 6.3:** Run full 13-step E2E verification (`scripts/vm_self_test.py`) — installation, D-Bus/Polkit, fuzzing, failure/cancel recovery, interactive Yaru Light/Dark GUI, and clean purge — inside a fresh Ubuntu Desktop (GNOME) KVM VM and capture native screenshots for `README.md`.

## Phase 7 — Ubuntu GNOME Suite Expansion & Hardening (`v1.0.0` – `v1.0.2`)
- [x] **Task 7.1 (Package Sources & Official Web Browser Installer):** Add 1-click Ubuntu Flatpak + Flathub + GNOME Software (`gnome-software-plugin-flatpak`) setup, guided reversible Snap removal & restore (`99-unikit-nosnap.pref`, preserving `~/snap` & warning if `snap-store` is removed without `gnome-software`), and Official Web Browser Installer/Reinstaller (Firefox Mozilla APT, Google Chrome, Brave DEB822 `Architectures: amd64`, Chromium Flathub).
- [x] **Task 7.2 (Ubuntu Gaming & Hybrid GPU Optimus):** Add Gaming tab & CLI (`i386` multiarch, `multiverse`, 64/32-bit Vulkan & matching `libnvidia-gl-<series>:i386`, Steam APT/Flatpak + `steam-devices`, Lutris Flatpak/APT + `wine32:i386`, GameMode, MangoHud) plus auto-detected **Hybrid GPU / NVIDIA PRIME (Optimus)** Steam iGPU/NVIDIA toggle and `switcherooctl launch %command%` helper.
- [x] **Task 7.3 (Snapshot Readiness & Broken Snapshot Safe Cleaner):** Add root filesystem (`ext4`/Btrfs) readiness checks, 1-click Timeshift / Snapper + Btrfs Assistant installer, `< 30 GiB` RSYNC low-disk warning, and 5-layer fail-safe broken/cancelled Timeshift & Snapper snapshot cleaner plus APT/Snap/Flatpak browser cache scanning.
- [x] **Task 7.4 (Virt-Manager KVM & Waydroid ARM64/ARM32 Translation):** Add 1-click Ubuntu Virt-Manager + QEMU/KVM (`qemu-system-x86`, `libvirt-daemon-system`, `ovmf`, `swtpm`, `virbr0`/UFW, `libvirt`/`kvm` groups), official Waydroid repo setup (`GAPPS`/`Vanilla`), and SHA-256 verified **ARM64 + ARM32 APK translation** (`libhoudini` for Intel / `libndk` for AMD via non-destructive overlayfs, 1-click reversible).
- [x] **Task 7.5 (Guarded Uninstall, UX Polish & Auto-Refresh):** Add unified guarded Uninstall across APT/Flatpak/Snap/AppImage with early protected Ubuntu/GNOME/Linux package blocking, friendly APT resolver error messages, scrollable preview warnings, expanded Safe Deep-Clean aliases (`google-chrome-stable`, Brave, OBS, Lutris, Discord), clean default Applications view (`Manual APT only` + `Show system packages & libraries` toggle), already-installed confirmations, busy/non-cancellable transaction UX, and latest-wins queued auto-refresh across every sidebar page and inner `Adw.ViewStack` sub-tab.
- [x] **Task 7.6 (Ubuntu-Only Focus, CI Smoke Guard & Daemon Hardening):** Scope support exclusively to **Ubuntu Desktop (GNOME / GTK 4 / Wayland-first)**, add permanent hardware-safety CI guard (`tests/test_hardware_safety_guard.py`), enforce zero Pango markup/critical warnings in real Ubuntu 24.04 GTK 4 CI, and harden daemon APT execution with `-o DPkg::Lock::Timeout=120`, `NEEDRESTART_SUSPEND=1`, `/etc/needrestart/conf.d/99-unikit.conf`, and `python3 -m unikit.daemon`.
