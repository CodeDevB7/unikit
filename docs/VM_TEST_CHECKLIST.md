# Ubuntu Desktop (GNOME) VM Integration Test Checklist (Task 6.3)

**Status:** **PENDING FULL UBUNTU VM RUN** *(Ubuntu 24.04 `.deb` installation + headless GTK 4 + libadwaita 9-page GUI smoke test ALREADY PASSED in GitHub Actions CI; full 13-step live D-Bus/PolicyKit/Snap/Flatpak/DNS/Gaming E2E run inside a disposable Ubuntu Desktop KVM VM is queued next via [`scripts/vm_self_test.py`](../scripts/vm_self_test.py)).*

> Always run integration mutations **strictly inside a disposable Ubuntu Desktop (24.04 / 26.04 LTS, GNOME / Wayland) VM with snapshots** (or dedicated test hardware for physical NVIDIA/Lenovo features). Never install test PolicyKit rules or run mutating tests on a production host.

## Automated Runner Command
```bash
python3 scripts/vm_self_test.py \
  --vm-dir /path/to/mounted/external-ssd/unikit-vm \
  --deb ../unikit_*_all.deb \
  --snapshot clean-base \
  --ram-mb 4096 \
  --cpus 2
```

## 1. VM Preparation & Resource Safety
- [ ] Boot a fresh Ubuntu Desktop (24.04 / 26.04 LTS, GNOME / Wayland) QEMU/KVM VM stored as a `.qcow2` file on an external mounted filesystem (zero host block-device access).
- [ ] Enforce strict resource cap (`-m <= 4096`, `-smp <= 2`) with clean poweroff on exit.
- [ ] Create baseline QCOW2 snapshot named `clean-base`.

## 2. Package Installation & System Wiring (`[a]`)
- [x] *(Verified in Ubuntu 24.04 CI)* Clean install of `unikit_*_all.deb` via `apt-get`, verifying `/usr/bin/unikit`, `/usr/bin/ukit`, `/usr/bin/unikit-gui`, desktop entry (`GTK;GNOME;`), icon `org.unikit.app.svg`, D-Bus, PolicyKit, systemd unit, and `/etc/needrestart/conf.d/99-unikit.conf`.
- [ ] Verify D-Bus on-demand activation (`Ping` -> `True`) inside a systemd-booted Ubuntu Desktop VM.

## 3. Privileged D-Bus Daemon, Fuzzing & Concurrency (`[b]`, `[c]`)
- [ ] Verify 6 malicious `busctl` payloads are rejected fail-closed with zero side effects.
- [ ] Verify concurrent mutating daemon calls serialize cleanly without APT lock races.
- [ ] Verify `CancellationToken` abort, forced GPU/APT failure error handling, zero leftover `.tmp` files, live `/proc/locks` held-lock detection, and `/var/log/unikit/audit.jsonl` logging.

## 4. System Doctor, App Manager, Sources, Browsers & Cleaner (`[d]`, `[e]`, `[f]`)
- [ ] Non-root `unikit doctor --json` reports zero false positives; `flush-dns-cache` and `apt-fix-broken` repairs succeed.
- [ ] List installed apps; install Flatpak + Flathub + `gnome-software` + `gnome-software-plugin-flatpak`; verify Trash-first Safe Deep-Clean (`gio trash`); verify reversible Snap removal (`99-unikit-nosnap.pref`, preserving `~/snap`) and full Snap restore.
- [ ] Verify Browser Installer readiness (`unikit apps browsers status`) and dry-runs (`firefox:apt`, `google-chrome:apt`, `brave:apt`, `chromium:flatpak` + `chromium:apt` guard rejection).
- [ ] Verify 3-stage Safe Cleaner (`scan` -> `--dry-run` -> live Trash-first execute).

## 5. DNS, Gaming, Backup, Hardware Fallback & Integrations (`[g]`–`[k]`)
- [ ] Apply Cloudflare Global Private DNS (DoT) drop-in (`/etc/systemd/resolved.conf.d/99-unikit-dns.conf`) leaving `/etc/systemd/resolved.conf` untouched, flush cache, and reset cleanly.
- [ ] Enable `i386` multiarch and install GameMode, MangoHud, and `vulkan-tools` with clean `dpkg --audit`.
- [ ] Export metadata-only backup JSON (zero dotfile secret contents), run `backup inspect`, dry-run restore, and `backup snapshots`.
- [ ] Verify graceful VM hardware fallback (`power status`, `gpu status`), Firefox VA-API `user.js` + `.desktop` offload apply/reset.
- [ ] Verify Waydroid status + Wayland guard, ZeroTier alias CRUD, Proton VPN WireGuard zero-leak check, and Virt-Manager diagnostic fields + dry-runs (`setup`, `fix-network`, `fix-groups`).

## 6. Native GTK 4 + libadwaita GUI, TUI & Clean Purge (`[l]`, `[m]`)
- [x] *(Verified in Ubuntu 24.04 CI)* Headless GTK 4 + libadwaita GUI under `xvfb-run` cycled all 9 sidebar pages (`['dashboard', 'apps', 'cleaner', 'gpu', 'gaming', 'power', 'integrations', 'backup', 'settings']`) with zero Python exceptions and zero Pango markup/CRITICAL warnings.
- [ ] Interactively verify Yaru Light/Dark theme switching, GNOME deep-links (`gnome-system-monitor`, `gnome-software`/`snap-store`, `gnome-control-center`), auto-refreshing sub-tabs (Waydroid, Package Sources, Browsers, Virt-Manager), and capture screenshots for `README.md`.
- [ ] Verify clean `apt-get remove` & `apt-get purge unikit` removes binaries and `/etc/needrestart/conf.d/99-unikit.conf`, stops `unikit-daemon.service`, and leaves `dpkg --audit` empty.

## 7. Physical Hardware Spot-Checks (Dedicated Laptop / Desktop Only)
- [ ] Real NVIDIA GPU driver switching (`ubuntu-drivers` + Secure Boot MOK notice) and Hybrid GPU / NVIDIA PRIME (Optimus) Steam toggle on a dual-GPU laptop.
- [ ] Real Lenovo `ideapad_laptop` / `thinkpad_acpi` battery charging mode switching (`conservation` / `rapid` / `normal`) and boot persistence.
