"""ZeroTier Manager and Proton VPN Helper integrations (Task 5.8)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import tempfile
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.config import get_xdg_paths
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

ZEROTIER_NETWORK_ID_RE = re.compile(r"\A[0-9a-fA-F]{16}\Z")
ZEROTIER_ALLOWED_SETTINGS: frozenset[str] = frozenset(
    {"allowDefault", "allowDNS", "allowManaged"}
)


class ZeroTierError(RuntimeError):
    """Base exception for ZeroTier manager errors."""


class ZeroTierValidationError(ZeroTierError, ValueError):
    """Raised when a ZeroTier network ID, alias, or setting fails validation."""


class ProtonVpnError(RuntimeError):
    """Base exception for Proton VPN helper errors."""


class ProtonVpnValidationError(ProtonVpnError, ValueError):
    """Raised when a WireGuard configuration file fails validation."""


@dataclass(frozen=True, slots=True)
class ZeroTierNetwork:
    """Joined ZeroTier network entry enriched with a user-friendly alias."""

    network_id: str
    name: str
    alias: str
    status: str
    assigned_ips: tuple[str, ...]
    allow_default: bool
    allow_dns: bool
    allow_managed: bool


@dataclass(frozen=True, slots=True)
class ProtonVpnStatus:
    """Read-only inspection of Proton VPN installation, WireGuard profiles, and kill-switch."""

    official_app_installed: bool
    cli_installed: bool
    nmcli_available: bool
    wireguard_connections: tuple[str, ...]
    killswitch_interfaces: tuple[str, ...]


def validate_zerotier_network_id(network_id: Any) -> str:
    """Validate and normalize a 16-character hexadecimal ZeroTier network ID."""
    if not isinstance(network_id, str) or not ZEROTIER_NETWORK_ID_RE.match(network_id):
        raise ZeroTierValidationError(
            f"Invalid ZeroTier network ID: {sanitize_preview(network_id)!r}. "
            "Expected a 16-character hexadecimal ID."
        )
    return network_id.lower()


def _atomic_write_json(target: Path, payload: dict[str, str]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(rendered)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


class ZeroTierManager:
    """Manages ZeroTier network aliases, inspection, and dry-run/validated network controls."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        aliases_path: Path | None = None,
        zerotier_binary: str = "zerotier-cli",
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._aliases_path = (
            aliases_path
            if aliases_path is not None
            else get_xdg_paths().config_dir / "zerotier_aliases.json"
        )
        self._binary = zerotier_binary

    def load_aliases(self) -> dict[str, str]:
        """Load saved ZeroTier network friendly aliases from XDG config."""
        if not self._aliases_path.is_file():
            return {}
        try:
            data = json.loads(self._aliases_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            str(k).lower(): str(v)
            for k, v in data.items()
            if isinstance(k, str) and ZEROTIER_NETWORK_ID_RE.match(k) and isinstance(v, str)
        }

    def set_alias(self, network_id: str, alias: str) -> dict[str, str]:
        """Save or remove a friendly alias for a ZeroTier network ID."""
        valid_id = validate_zerotier_network_id(network_id)
        if not isinstance(alias, str):
            raise ZeroTierValidationError("Network alias must be a string.")
        aliases = self.load_aliases()
        cleaned = alias.strip()
        if cleaned:
            aliases[valid_id] = cleaned[:64]
        else:
            aliases.pop(valid_id, None)
        _atomic_write_json(self._aliases_path, aliases)
        return aliases

    async def list_networks(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[ZeroTierNetwork]:
        """List joined ZeroTier networks enriched with friendly aliases."""
        if self._runner.which(self._binary) is None:
            return []
        res = await self._runner.run([self._binary, "-j", "listnetworks"], token=token)
        if res.returncode != 0:
            detail = res.stderr.strip() or f"exit code {res.returncode}"
            raise ZeroTierError(f"Failed to query ZeroTier networks: {detail}")

        try:
            raw_list = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise ZeroTierError(f"Invalid JSON from zerotier-cli: {exc}") from exc
        if not isinstance(raw_list, list):
            return []

        aliases = await asyncio.to_thread(self.load_aliases)
        networks: list[ZeroTierNetwork] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            raw_id = str(item.get("id") or item.get("nwid") or "")
            if not ZEROTIER_NETWORK_ID_RE.match(raw_id):
                continue
            net_id = raw_id.lower()
            ips = tuple(str(ip) for ip in item.get("assignedAddresses", []) if isinstance(ip, str))
            networks.append(
                ZeroTierNetwork(
                    network_id=net_id,
                    name=str(item.get("name", "")),
                    alias=aliases.get(net_id, ""),
                    status=str(item.get("status", "UNKNOWN")),
                    assigned_ips=ips,
                    allow_default=bool(item.get("allowDefault", False)),
                    allow_dns=bool(item.get("allowDNS", False)),
                    allow_managed=bool(item.get("allowManaged", True)),
                )
            )
        networks.sort(key=lambda net: net.alias or net.name or net.network_id)
        return networks

    def join_network_job(
        self,
        network_id: str,
        *,
        alias: str | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Validate a ZeroTier join request and optionally store its friendly alias."""
        valid_id = validate_zerotier_network_id(network_id)
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: ZeroTier join validated for network '{valid_id}'.",
                    percent=95.0,
                    payload={"network_id": valid_id, "alias": alias, "dry_run": True},
                )
                return

            if alias is not None:
                await asyncio.to_thread(self.set_alias, valid_id, alias)
            if self._runner.which(self._binary) is None:
                raise ZeroTierError("ZeroTier CLI ('zerotier-cli') is not installed.")
            res = await self._runner.run([self._binary, "join", valid_id], token=cancel_token)
            if res.returncode != 0:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                raise ZeroTierError(
                    f"Failed to join ZeroTier network '{valid_id}': {detail}. "
                    "Administrator authorization may be required."
                )
            yield ProgressEvent(
                job_id=job_id,
                message=f"Joined ZeroTier network '{valid_id}'.",
                percent=95.0,
                payload={"network_id": valid_id, "alias": alias, "dry_run": False},
            )

        return self.engine.run_job(
            action="zerotier.join",
            target=valid_id,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def leave_network_job(
        self,
        network_id: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Leave a validated ZeroTier network ID."""
        valid_id = validate_zerotier_network_id(network_id)
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: ZeroTier leave validated for network '{valid_id}'.",
                    percent=95.0,
                    payload={"network_id": valid_id, "dry_run": True},
                )
                return

            if self._runner.which(self._binary) is None:
                raise ZeroTierError("ZeroTier CLI ('zerotier-cli') is not installed.")
            res = await self._runner.run([self._binary, "leave", valid_id], token=cancel_token)
            if res.returncode != 0:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                raise ZeroTierError(f"Failed to leave ZeroTier network '{valid_id}': {detail}")
            yield ProgressEvent(
                job_id=job_id,
                message=f"Left ZeroTier network '{valid_id}'.",
                percent=95.0,
                payload={"network_id": valid_id, "dry_run": False},
            )

        return self.engine.run_job(
            action="zerotier.leave",
            target=valid_id,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def set_network_setting_job(
        self,
        network_id: str,
        setting: str,
        enabled: bool,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Toggle allowDefault, allowDNS, or allowManaged for a ZeroTier network."""
        valid_id = validate_zerotier_network_id(network_id)
        if not isinstance(setting, str) or setting not in ZEROTIER_ALLOWED_SETTINGS:
            allowed = ", ".join(sorted(ZEROTIER_ALLOWED_SETTINGS))
            raise ZeroTierValidationError(
                f"Invalid ZeroTier setting {sanitize_preview(setting)!r}. "
                f"Expected one of: {allowed}."
            )
        if not isinstance(enabled, bool):
            raise ZeroTierValidationError("Parameter 'enabled' must be a boolean.")

        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        value = "1" if enabled else "0"

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: would set {setting}={value} on network '{valid_id}'.",
                    percent=95.0,
                    payload={
                        "network_id": valid_id,
                        "setting": setting,
                        "enabled": enabled,
                        "dry_run": True,
                    },
                )
                return

            if self._runner.which(self._binary) is None:
                raise ZeroTierError("ZeroTier CLI ('zerotier-cli') is not installed.")
            res = await self._runner.run(
                [self._binary, "set", valid_id, f"{setting}={value}"],
                token=cancel_token,
            )
            if res.returncode != 0:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                raise ZeroTierError(f"Failed to update ZeroTier setting '{setting}': {detail}")
            yield ProgressEvent(
                job_id=job_id,
                message=f"Updated '{setting}' on network '{valid_id}' to {value}.",
                percent=95.0,
                payload={
                    "network_id": valid_id,
                    "setting": setting,
                    "enabled": enabled,
                    "dry_run": False,
                },
            )

        return self.engine.run_job(
            action="zerotier.set_setting",
            target=f"{valid_id}:{setting}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )


class ProtonVpnManager:
    """Proton VPN detector, WireGuard NetworkManager importer, and kill-switch fixer."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        nmcli_binary: str = "nmcli",
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._daemon_client = daemon_client
        self._nmcli_binary = nmcli_binary

    async def get_status(self, *, token: CancellationToken | None = None) -> ProtonVpnStatus:
        """Detect Proton VPN app/CLI, WireGuard profiles, and stuck kill-switch connections."""
        official_app = self._runner.which("protonvpn-app") is not None
        cli_installed = self._runner.which("protonvpn-cli") is not None
        nmcli_ok = self._runner.which(self._nmcli_binary) is not None

        wg_conns: list[str] = []
        ks_ifaces: list[str] = []
        if nmcli_ok:
            res = await self._runner.run(
                [self._nmcli_binary, "-t", "-f", "NAME,TYPE,STATE", "connection", "show"],
                token=token,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split(":")
                    if len(parts) < 2:
                        continue
                    name, conn_type = parts[0].strip(), parts[1].strip().lower()
                    if conn_type == "wireguard":
                        wg_conns.append(name)
                    if "pvpn-killswitch" in name.lower() or "pvpn-ipv6leak" in name.lower():
                        ks_ifaces.append(name)

        return ProtonVpnStatus(
            official_app_installed=official_app,
            cli_installed=cli_installed,
            nmcli_available=nmcli_ok,
            wireguard_connections=tuple(sorted(wg_conns)),
            killswitch_interfaces=tuple(sorted(ks_ifaces)),
        )

    def import_wireguard_job(
        self,
        conf_path: Path,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Validate and import a WireGuard `.conf` profile into Ubuntu NetworkManager."""
        raw_str = str(conf_path)
        if "\x00" in raw_str or not raw_str.lower().endswith(".conf"):
            raise ProtonVpnValidationError(
                f"Expected a WireGuard '.conf' file, got: {sanitize_preview(raw_str)!r}"
            )
        resolved = Path(conf_path).expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"WireGuard configuration file not found: {resolved}")

        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            # Validate structure without ever logging or returning secret PrivateKey content.
            content = await asyncio.to_thread(resolved.read_text, encoding="utf-8")
            if "[Interface]" not in content or "[Peer]" not in content:
                raise ProtonVpnValidationError(
                    "Invalid WireGuard config: missing [Interface] or [Peer] section."
                )

            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: WireGuard profile '{resolved.name}' validated for import.",
                    percent=95.0,
                    payload={"profile_name": resolved.stem, "dry_run": True},
                )
                return

            if self._runner.which(self._nmcli_binary) is None:
                raise ProtonVpnError("NetworkManager CLI ('nmcli') is not available.")
            res = await self._runner.run(
                [
                    self._nmcli_binary,
                    "connection",
                    "import",
                    "type",
                    "wireguard",
                    "file",
                    str(resolved),
                ],
                token=cancel_token,
            )
            if res.returncode != 0:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                raise ProtonVpnError(f"Failed to import WireGuard profile: {detail}")
            yield ProgressEvent(
                job_id=job_id,
                message=f"Imported WireGuard profile '{resolved.stem}' into Ubuntu NetworkManager.",
                percent=95.0,
                payload={"profile_name": resolved.stem, "dry_run": False},
            )

        return self.engine.run_job(
            action="protonvpn.import_wireguard",
            target=resolved.name,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def fix_killswitch_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Remove stuck Proton VPN kill-switch interfaces via org.unikit.Daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message="Dry run: Proton VPN kill-switch cleanup validated.",
                    percent=95.0,
                    payload={"action": "protonvpn-killswitch-fix", "dry_run": True},
                )
                return

            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "protonvpn-killswitch-fix", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "protonvpn-killswitch-fix", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "protonvpn-killswitch-fix",
                    "dry_run": False,
                    "ok": response.ok,
                },
            )

        return self.engine.run_job(
            action="protonvpn.fix_killswitch",
            target="pvpn-killswitch",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
