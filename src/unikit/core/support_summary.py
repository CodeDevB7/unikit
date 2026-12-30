"""Privacy-sanitized system summary builder for GitHub bug reports (100% read-only).

Collects OS version, kernel, desktop session, GPU/VA-API, ZRAM, PipeWire Clean Mic DSP,
and System Doctor status while explicitly stripping usernames, home paths, hostnames,
IP addresses, MAC addresses, and email addresses.
"""

from __future__ import annotations

import getpass
import os
import platform
import re
import socket
from pathlib import Path
from typing import Any

from unikit.core.updater import get_installed_version

_IPV4_RE = re.compile(r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HOME_PATH_RE = re.compile(r"/(?:home|media|run/media)/[A-Za-z0-9._-]+")


def sanitize_support_text(
    text: str,
    *,
    username: str | None = None,
    hostname: str | None = None,
) -> str:
    """Scrub personal identifiers (username, hostname, home paths, IPs, MACs, emails)."""
    cleaned = _HOME_PATH_RE.sub("/home/<user>", text)
    cleaned = _EMAIL_RE.sub("<email>", cleaned)
    cleaned = _MAC_RE.sub("<mac>", cleaned)
    cleaned = _IPV4_RE.sub("<ip>", cleaned)

    detected_user = username
    if detected_user is None:
        try:
            detected_user = getpass.getuser()
        except Exception:  # noqa: BLE001
            detected_user = ""
    home_name = Path.home().name
    for token in {detected_user, home_name}:
        if token and len(token) >= 3:
            cleaned = re.sub(rf"\b{re.escape(token)}\b", "<user>", cleaned)

    detected_host = hostname
    if detected_host is None:
        try:
            detected_host = socket.gethostname()
        except OSError:
            detected_host = ""
    if detected_host and len(detected_host) >= 3 and detected_host.lower() != "localhost":
        cleaned = re.sub(rf"\b{re.escape(detected_host)}\b", "<host>", cleaned)

    return cleaned


def _read_os_pretty_name(os_release_path: Path = Path("/etc/os-release")) -> str:
    if not os_release_path.is_file():
        return "Unknown Linux"
    try:
        for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return "Unknown Linux"


def build_safe_system_summary(
    *,
    app_version: str | None = None,
    gpu_overview: dict[str, Any] | None = None,
    zram_status: Any | None = None,
    doctor_report: Any | None = None,
    os_release_path: Path = Path("/etc/os-release"),
    username: str | None = None,
    hostname: str | None = None,
) -> str:
    """Build a compact Markdown system summary safe to paste into public GitHub Issues."""
    ver = app_version or get_installed_version()
    os_name = _read_os_pretty_name(os_release_path)
    kernel = f"{platform.release()} ({platform.machine()})"
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "unknown")
    session = os.environ.get("XDG_SESSION_TYPE", "unknown")

    lines = [
        f"### UniKit System Summary (v{ver})",
        f"- **OS:** {os_name}",
        f"- **Kernel:** {kernel}",
        f"- **Desktop / Session:** {desktop} ({session})",
    ]

    if gpu_overview:
        gpus = gpu_overview.get("gpus") or []
        if gpus:
            gpu_desc = ", ".join(
                f"{g.model} ({g.kernel_driver or 'no driver'})" for g in gpus
            )
            lines.append(f"- **GPUs:** {gpu_desc}")
        media = gpu_overview.get("media_status")
        if media is not None:
            va_desc = (
                f"active ({media.vaapi_driver_version or 'VA-API OK'})"
                if media.vainfo_ok
                else "not confirmed"
            )
            lines.append(f"- **VA-API:** {va_desc}")
        mic = gpu_overview.get("mic_status")
        if mic is not None:
            mic_desc = (
                "active"
                if mic.active
                else ("configured" if mic.config_present else "not configured")
            )
            lines.append(f"- **PipeWire Clean Mic DSP:** {mic_desc}")

    if zram_status is not None:
        ram_gib = zram_status.mem_total_bytes / (1024**3) if zram_status.mem_total_bytes else 0.0
        zram_desc = (
            f"active ({zram_status.algorithm or 'zstd'}, {zram_status.disksize_bytes / (1024**3):.1f} GiB)"
            if zram_status.active
            else "inactive"
        )
        lines.append(f"- **Memory / ZRAM:** {ram_gib:.1f} GiB RAM | ZRAM: {zram_desc}")

    if doctor_report is not None:
        overall = doctor_report.overall_status.value.upper()
        issues = [
            f"{chk.title} ({chk.severity.value.upper()})"
            for chk in doctor_report.checks
            if chk.severity.value != "ok"
        ]
        issue_note = f" — {', '.join(issues)}" if issues else ""
        lines.append(f"- **System Doctor:** {overall}{issue_note}")

    raw_text = "\n".join(lines) + "\n"
    return sanitize_support_text(raw_text, username=username, hostname=hostname)


__all__ = [
    "build_safe_system_summary",
    "sanitize_support_text",
]
