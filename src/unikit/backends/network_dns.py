"""Global Private DNS (DNS-over-TLS / DoT) drop-in generator for systemd-resolved (Task 5.6).

Always write to `/etc/systemd/resolved.conf.d/99-unikit-dns.conf` so restoring
Automatic/ISP DNS only requires deleting this single drop-in file.
"""

from __future__ import annotations

import asyncio
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.events import CancellationToken

RESOLVED_DROPIN_PATH = "/etc/systemd/resolved.conf.d/99-unikit-dns.conf"
ALLOWED_DOT_MODES: frozenset[str] = frozenset({"yes", "opportunistic", "no"})
DNS_SERVER_TOKEN_RE = re.compile(r"\A[0-9a-fA-F:.]+(?:#[A-Za-z0-9.-]+)?\Z")
_VPN_LINK_RE = re.compile(r"\ALink\s+\d+\s+\(([^)]+)\)", re.IGNORECASE)
_VPN_PREFIXES: tuple[str, ...] = ("tun", "wg", "proton", "zt", "tailscale", "tap")


class DnsBackendError(RuntimeError):
    """Base exception for Global Private DNS backend errors."""


class DnsValidationError(DnsBackendError, ValueError):
    """Raised when DNS preset IDs, server tokens, or DoT modes fail validation."""


@dataclass(frozen=True, slots=True)
class DnsPreset:
    id: str
    label: str
    servers: tuple[str, ...]
    dot_mode: str = "opportunistic"  # "yes" | "opportunistic" | "no"


DNS_PRESETS: dict[str, DnsPreset] = {
    "cloudflare": DnsPreset(
        id="cloudflare",
        label="Cloudflare (1.1.1.1 — Fast & Privacy-Focused)",
        servers=("1.1.1.1#cloudflare-dns.com", "1.0.0.1#cloudflare-dns.com"),
        dot_mode="yes",
    ),
    "quad9": DnsPreset(
        id="quad9",
        label="Quad9 (9.9.9.9 — Malware Protection)",
        servers=("9.9.9.9#dns.quad9.net", "149.112.112.112#dns.quad9.net"),
        dot_mode="yes",
    ),
    "adguard": DnsPreset(
        id="adguard",
        label="AdGuard DNS (Ad & Tracker Blocking)",
        servers=("94.140.14.14#dns.adguard-dns.com", "94.140.15.15#dns.adguard-dns.com"),
        dot_mode="yes",
    ),
    "google": DnsPreset(
        id="google",
        label="Google Public DNS (8.8.8.8)",
        servers=("8.8.8.8#dns.google", "8.8.4.4#dns.google"),
        dot_mode="yes",
    ),
}

ALLOWED_DNS_PRESET_IDS: frozenset[str] = frozenset({"automatic", *DNS_PRESETS})


@dataclass(frozen=True, slots=True)
class DnsStatus:
    """Read-only inspection of the systemd-resolved Global Private DNS drop-in and VPN links."""

    active_preset: str
    dropin_exists: bool
    dropin_path: Path
    dot_mode: str
    servers: tuple[str, ...]
    vpn_links_detected: tuple[str, ...]
    summary: str


def render_resolved_dropin(preset_id: str) -> str:
    """Render a clean systemd-resolved drop-in file for a known DNS preset."""
    if preset_id not in DNS_PRESETS:
        raise ValueError(f"Unknown DNS preset: {preset_id!r}")
    preset = DNS_PRESETS[preset_id]
    dns_line = " ".join(preset.servers)
    return (
        "# Managed by UniKit — delete this file to restore Automatic/ISP DNS\n"
        "[Resolve]\n"
        f"DNS={dns_line}\n"
        f"DNSOverTLS={preset.dot_mode}\n"
    )


def render_custom_resolved_dropin(
    servers: Sequence[str],
    *,
    dot_mode: str = "opportunistic",
) -> str:
    """Validate and render a systemd-resolved drop-in for custom DoT DNS servers."""
    if not isinstance(dot_mode, str) or dot_mode not in ALLOWED_DOT_MODES:
        allowed = ", ".join(sorted(ALLOWED_DOT_MODES))
        raise DnsValidationError(
            f"Invalid DNSOverTLS mode {sanitize_preview(dot_mode)!r}. Expected one of: {allowed}."
        )
    if isinstance(servers, (str, bytes)) or not isinstance(servers, Sequence) or not servers:
        raise DnsValidationError("At least one DNS server address must be provided.")

    validated: list[str] = []
    for raw in servers:
        if not isinstance(raw, str) or not DNS_SERVER_TOKEN_RE.match(raw):
            raise DnsValidationError(
                f"Invalid DNS server entry: {sanitize_preview(raw)!r}"
            )
        validated.append(raw)

    dns_line = " ".join(validated)
    return (
        "# Managed by UniKit — delete this file to restore Automatic/ISP DNS\n"
        "[Resolve]\n"
        f"DNS={dns_line}\n"
        f"DNSOverTLS={dot_mode}\n"
    )


def _match_preset(servers: tuple[str, ...], dot_mode: str) -> str:
    for preset_id, preset in DNS_PRESETS.items():
        if servers == preset.servers and dot_mode == preset.dot_mode:
            return preset_id
    return "custom"


def _parse_dropin_file(path: Path) -> tuple[tuple[str, ...], str]:
    servers: tuple[str, ...] = ()
    dot_mode = "no"
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "[")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        clean_key = key.strip()
        clean_val = value.strip()
        if clean_key == "DNS":
            servers = tuple(clean_val.split())
        elif clean_key == "DNSOverTLS":
            dot_mode = clean_val
    return servers, dot_mode


def validate_dns_preset_id(preset_id: Any) -> str:
    """Validate that a preset ID is either 'automatic' or a known DNS preset."""
    if not isinstance(preset_id, str) or preset_id not in ALLOWED_DNS_PRESET_IDS:
        allowed = ", ".join(sorted(ALLOWED_DNS_PRESET_IDS))
        raise DnsValidationError(
            f"Unknown DNS preset {sanitize_preview(preset_id)!r}. Expected one of: {allowed}."
        )
    return preset_id


def _parse_resolvectl_global(stdout: str) -> tuple[str, str]:
    """Extract live Global DNS server(s) and DNSOverTLS flag from `resolvectl status`."""
    in_global = False
    live_dns = ""
    dot_flag = ""
    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if not raw_line or not raw_line[0].isspace():
            if stripped == "Global":
                in_global = True
                continue
            if in_global:
                break
        if not in_global:
            continue
        if stripped.startswith("Protocols:"):
            for token in stripped.split():
                if "DNSOverTLS" in token:
                    dot_flag = token
        elif stripped.startswith("Current DNS Server:") or (
            stripped.startswith("DNS Servers:") and not live_dns
        ):
            live_dns = stripped.split(":", 1)[1].strip()
    return live_dns, dot_flag


class NetworkDnsBackend:
    """Read-only inspector for systemd-resolved Global Private DNS and active VPN DNS links."""

    def __init__(
        self,
        *,
        dropin_path: Path = Path(RESOLVED_DROPIN_PATH),
        runner: CommandRunner | None = None,
    ) -> None:
        self._dropin_path = dropin_path
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()

    async def inspect_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> DnsStatus:
        """Inspect the active UniKit DNS drop-in and detect active VPN per-link interfaces."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("DNS status inspection cancelled by user.")

        def _read_dropin() -> tuple[bool, tuple[str, ...], str, bool]:
            try:
                st = os.stat(self._dropin_path)
            except FileNotFoundError:
                return False, (), "no", False
            except PermissionError:
                return False, (), "no", True
            except OSError:
                return False, (), "no", False
            if not stat.S_ISREG(st.st_mode):
                return False, (), "no", False
            try:
                servers, dot_mode = _parse_dropin_file(self._dropin_path)
                return True, servers, dot_mode, False
            except PermissionError:
                return False, (), "no", True
            except OSError:
                return False, (), "no", False

        dropin_exists, servers, dot_mode, perm_denied = await asyncio.to_thread(_read_dropin)
        active_preset = _match_preset(servers, dot_mode) if dropin_exists else "automatic"

        vpn_links: list[str] = []
        live_global_dns = ""
        live_dot_flag = ""
        if self._runner.which("resolvectl") is not None:
            result = await self._runner.run(["resolvectl", "status"], token=token)
            if result.returncode == 0:
                live_global_dns, live_dot_flag = _parse_resolvectl_global(result.stdout)
                for line in result.stdout.splitlines():
                    match = _VPN_LINK_RE.match(line.strip())
                    if not match:
                        continue
                    iface = match.group(1).strip()
                    if iface.lower().startswith(_VPN_PREFIXES) and iface not in vpn_links:
                        vpn_links.append(iface)

        if perm_denied:
            summary = (
                f"Cannot read {self._dropin_path} due to restrictive directory permissions. "
                "Re-apply a DNS preset or Automatic to fix permissions."
            )
        elif not dropin_exists:
            summary = "Using Automatic/ISP DNS (no UniKit drop-in active)."
        else:
            summary = (
                f"Global Private DNS preset '{active_preset}' active "
                f"(DNSOverTLS={dot_mode}, servers: {', '.join(servers)})."
            )
        if live_global_dns:
            dot_note = f" ({live_dot_flag})" if live_dot_flag else ""
            summary += f"\nLive systemd-resolved Global DNS: {live_global_dns}{dot_note}."
        if vpn_links:
            summary += f"\nVPN per-link DNS preserved on: {', '.join(vpn_links)}."

        return DnsStatus(
            active_preset=active_preset,
            dropin_exists=dropin_exists,
            dropin_path=self._dropin_path,
            dot_mode=dot_mode,
            servers=servers,
            vpn_links_detected=tuple(vpn_links),
            summary=summary,
        )
