---
name: Bug report
about: Report a bug or unexpected behavior in UniKit on Ubuntu (GNOME)
title: "[Bug]: "
labels: bug
assignees: ""
---

> [!IMPORTANT]
> **Ubuntu-Only Support (GNOME):**
> Bug reports are accepted **only for standard Ubuntu Desktop (GNOME / Wayland-first)**. Kubuntu (use [KubuKit](https://github.com/CodeDevB7/kubukit) instead) and other Linux distributions (Debian, Linux Mint, Pop!_OS, Fedora, Arch-based distros, etc.) are untested and unsupported.

## Describe the Bug
A clear and concise description of what went wrong.

## Steps to Reproduce
1. Open UniKit (`unikit-gui` or CLI command `unikit ...`)
2. Click / run '...'
3. Observe error: '...'

## Expected Behavior
What you expected to happen instead.

## System Information
Please run the commands below in Terminal and paste the output here:

- **Ubuntu version** (e.g., Ubuntu 24.04 / 26.04 — run `lsb_release -a`):
  ```text
  (paste output here)
  ```
- **GNOME Shell version & desktop session** (`echo "$XDG_SESSION_TYPE" && gnome-shell --version`):
  ```text
  (paste output here)
  ```
- **Laptop / Desktop model & GPU** (`cat /sys/devices/virtual/dmi/id/product_name && lspci -nnk | grep -A2 -iE 'vga|3d'`):
  ```text
  (paste output here)
  ```
- **UniKit version** (`unikit --version` or `dpkg -l unikit`):
  ```text
  (paste output here)
  ```

## `unikit doctor` Output
```text
(paste output of `unikit doctor` here)
```

## Additional Diagnostic Output (Optional)
If related to GPU, Gaming, or Package Sources, please include `unikit gpu status`, `unikit gaming status`, or `unikit apps sources status`:
```text
(paste output here if relevant)
```

## Screenshots / Logs
If applicable, attach screenshots or recent daemon logs (`journalctl -u unikit-daemon.service -n 50 --no-pager`).
