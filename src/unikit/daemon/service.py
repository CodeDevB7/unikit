"""Restricted privileged D-Bus service.

CRITICAL: Never expose methods accepting raw shell commands or arbitrary
filesystem/sysfs paths. Validate all arguments strictly on the daemon side.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
import logging
import pwd
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from unikit import __version__
from unikit.core.audit import AuditEntry, AuditLogger
from unikit.daemon.polkit import (
    ACTION_CLEANER,
    ACTION_GPU,
    ACTION_MEDIA,
    ACTION_NETWORK,
    ACTION_PACKAGES,
    ACTION_POWER,
    ACTION_REPAIR,
    AuthorizationError,
    PolicyKitAuthorizer,
)

logger = logging.getLogger(__name__)

# Authenticated non-root desktop username resolved from D-Bus peer UID (never from client args).
CURRENT_CALLER_USER: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "unikit_current_caller_user",
    default=None,
)

BUS_NAME = "org.unikit.Daemon"
OBJECT_PATH = "/org/unikit/Daemon"
INTERFACE_NAME = "org.unikit.Daemon"
INTROSPECTABLE_INTERFACE = "org.freedesktop.DBus.Introspectable"
PEER_INTERFACE = "org.freedesktop.DBus.Peer"

DEFAULT_DAEMON_AUDIT_LOG = Path("/var/log/unikit/audit.jsonl")

DBUS_ERROR_INVALID_ARGS = "org.freedesktop.DBus.Error.InvalidArgs"
DBUS_ERROR_ACCESS_DENIED = "org.freedesktop.DBus.Error.AccessDenied"
DBUS_ERROR_NOT_SUPPORTED = "org.freedesktop.DBus.Error.NotSupported"
DBUS_ERROR_UNKNOWN_METHOD = "org.freedesktop.DBus.Error.UnknownMethod"
DBUS_ERROR_LIMITS_EXCEEDED = "org.freedesktop.DBus.Error.LimitsExceeded"
DBUS_ERROR_FAILED = "org.unikit.Daemon.Error.Failed"

PACKAGE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9+.-]{1,127}\Z")
RELEASE_VERSION_RE = re.compile(r"\Av?([1-9]\d*)\.(\d+)\.(\d+)\Z")
MAX_PACKAGES_PER_REQUEST = 100
MAX_PREVIEW_LENGTH = 128
MAX_DBUS_ERROR_LENGTH = 1024
DEFAULT_MAX_CONCURRENT_REQUESTS = 16

ALLOWED_PACKAGE_OPERATIONS: frozenset[str] = frozenset(
    {"install", "remove", "purge", "autoremove"}
)
ALLOWED_CLEAN_TARGETS: frozenset[str] = frozenset(
    {
        "apt-cache",
        "apt-autoremove",
        "snap-old-revisions",
        "journald-vacuum",
        "timeshift-broken-snapshots",
        "snapper-broken-snapshots",
    }
)
ALLOWED_GPU_DRIVERS: frozenset[str] = frozenset(
    {"nouveau", "nvidia-open", "nvidia-proprietary"}
)
ALLOWED_MEDIA_PRESETS: frozenset[str] = frozenset(
    {"intel-modern", "intel-legacy", "nvidia-vaapi", "ubuntu-codecs"}
)
ALLOWED_POWER_PROFILES: frozenset[str] = frozenset(
    {"low-power", "balanced", "performance"}
)
ALLOWED_CHARGING_MODES: frozenset[str] = frozenset({"normal", "conservation", "rapid"})
ALLOWED_DNS_PRESETS: frozenset[str] = frozenset(
    {"automatic", "cloudflare", "quad9", "adguard", "google"}
)
REPAIR_ACTION_POLKIT_MAP: dict[str, str] = {
    "dpkg-configure": ACTION_REPAIR,
    "apt-fix-broken": ACTION_REPAIR,
    "flush-dns-cache": ACTION_NETWORK,
    "wifi-reset": ACTION_NETWORK,
    "bluetooth-restart": ACTION_REPAIR,
    "nvidia-sleep-enable": ACTION_GPU,
    "waydroid-ufw": ACTION_NETWORK,
    "setup-waydroid-vanilla": ACTION_PACKAGES,
    "setup-waydroid-gapps": ACTION_PACKAGES,
    "waydroid-install-libhoudini": ACTION_PACKAGES,
    "waydroid-install-libndk": ACTION_PACKAGES,
    "waydroid-remove-arm-translation": ACTION_PACKAGES,
    "waydroid-gpu-auto": ACTION_GPU,
    "waydroid-gpu-igpu": ACTION_GPU,
    "waydroid-gpu-dgpu": ACTION_GPU,
    "waydroid-gpu-software": ACTION_GPU,
    "waydroid-grant-storage-access": ACTION_REPAIR,
    "protonvpn-killswitch-fix": ACTION_NETWORK,
    "setup-flatpak": ACTION_PACKAGES,
    "remove-snap": ACTION_PACKAGES,
    "restore-snap": ACTION_PACKAGES,
    "install-steam-apt": ACTION_PACKAGES,
    "install-steam-flatpak": ACTION_PACKAGES,
    "install-lutris-apt": ACTION_PACKAGES,
    "install-lutris-flatpak": ACTION_PACKAGES,
    "install-gaming-extras": ACTION_PACKAGES,
    "install-timeshift": ACTION_PACKAGES,
    "install-snapper": ACTION_PACKAGES,
    "install-browser-firefox-apt": ACTION_PACKAGES,
    "install-browser-firefox-flatpak": ACTION_PACKAGES,
    "install-browser-chrome-apt": ACTION_PACKAGES,
    "install-browser-chrome-flatpak": ACTION_PACKAGES,
    "install-browser-brave-apt": ACTION_PACKAGES,
    "install-browser-brave-flatpak": ACTION_PACKAGES,
    "install-browser-chromium-flatpak": ACTION_PACKAGES,
    "setup-virt-manager": ACTION_PACKAGES,
    "virt-manager-fix-network": ACTION_NETWORK,
    "virt-manager-fix-groups": ACTION_REPAIR,
    "zram-enable": ACTION_PACKAGES,
    "zram-disable": ACTION_PACKAGES,
    "install-office-fonts": ACTION_PACKAGES,
    "install-appimage-fuse2": ACTION_PACKAGES,
}
ALLOWED_REPAIR_ACTIONS: frozenset[str] = frozenset(REPAIR_ACTION_POLKIT_MAP)

_MEMBER_POLKIT_MAP: dict[str, str] = {
    "ManagePackages": ACTION_PACKAGES,
    "CleanSystemTarget": ACTION_CLEANER,
    "SetGpuDriver": ACTION_GPU,
    "InstallMediaPreset": ACTION_MEDIA,
    "SetPowerProfile": ACTION_POWER,
    "SetBatteryChargingMode": ACTION_POWER,
    "ApplyGlobalDns": ACTION_NETWORK,
    "RunSystemRepair": ACTION_REPAIR,
    "SelfUpdateApp": ACTION_PACKAGES,
}

INTROSPECTION_XML = """<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node name="/org/unikit/Daemon">
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="xml" direction="out" type="s"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
  </interface>
  <interface name="org.unikit.Daemon">
    <method name="Ping">
      <arg name="alive" direction="out" type="b"/>
    </method>
    <method name="GetVersion">
      <arg name="version" direction="out" type="s"/>
    </method>
    <method name="ManagePackages">
      <arg name="operation" direction="in" type="s"/>
      <arg name="packages" direction="in" type="as"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="CleanSystemTarget">
      <arg name="target" direction="in" type="s"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="SetGpuDriver">
      <arg name="flavor" direction="in" type="s"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="InstallMediaPreset">
      <arg name="preset" direction="in" type="s"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="SetPowerProfile">
      <arg name="profile" direction="in" type="s"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="SetBatteryChargingMode">
      <arg name="mode" direction="in" type="s"/>
      <arg name="persist" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="ApplyGlobalDns">
      <arg name="preset_id" direction="in" type="s"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="RunSystemRepair">
      <arg name="repair_action" direction="in" type="s"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
    <method name="SelfUpdateApp">
      <arg name="version" direction="in" type="s"/>
      <arg name="dry_run" direction="in" type="b"/>
      <arg name="result_json" direction="out" type="s"/>
    </method>
  </interface>
</node>
"""


class DaemonValidationError(ValueError):
    """Raised when a D-Bus request contains invalid or non-whitelisted arguments."""


def _sanitize_preview(value: Any, *, max_len: int = MAX_PREVIEW_LENGTH) -> str:
    """Return a bounded, printable preview of untrusted input for errors and audit logs."""
    raw = value if isinstance(value, str) else repr(value)
    bounded = raw[: max_len + 1]
    cleaned = "".join(ch if ch.isprintable() and ch not in "\r\n\t\x00" else "?" for ch in bounded)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _truncate_error_text(text: str, *, max_len: int = MAX_DBUS_ERROR_LENGTH) -> str:
    """Cap D-Bus error reply length and strip control characters to prevent bus disconnects."""
    cleaned = "".join(ch if ch.isprintable() or ch == " " else " " for ch in text[: max_len + 1])
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def validate_package_name(name: str) -> str:
    """Validate a Debian/Ubuntu package name against a strict allowlist regex."""
    if not isinstance(name, str) or not PACKAGE_NAME_RE.match(name):
        raise DaemonValidationError(f"Invalid package name: {_sanitize_preview(name)!r}")
    return name


def validate_release_version(version: Any) -> str:
    """Validate a UniKit release version strictly ('X.Y.Z' or 'vX.Y.Z') -> 'X.Y.Z'."""
    if not isinstance(version, str):
        raise DaemonValidationError(
            f"Invalid release version: {_sanitize_preview(version)!r}. Expected 'X.Y.Z'."
        )
    match = RELEASE_VERSION_RE.match(version.strip())
    if not match:
        raise DaemonValidationError(
            f"Invalid release version: {_sanitize_preview(version)!r}. Expected 'X.Y.Z' or 'vX.Y.Z'."
        )
    return f"{int(match.group(1))}.{int(match.group(2))}.{int(match.group(3))}"


def validate_bool(value: Any, field_name: str) -> bool:
    """Validate that an argument is strictly a boolean."""
    if not isinstance(value, bool):
        raise DaemonValidationError(f"Parameter '{field_name}' must be a boolean.")
    return value


def validate_choice(value: Any, allowed: frozenset[str], field_name: str) -> str:
    """Validate that a string argument belongs to a strict server-side whitelist."""
    if not isinstance(value, str) or value not in allowed:
        options = ", ".join(sorted(allowed))
        raise DaemonValidationError(
            f"Invalid value for '{field_name}': {_sanitize_preview(value)!r}. "
            f"Expected one of: {options}."
        )
    return value


def validate_package_request(
    operation: Any,
    packages: Any,
    dry_run: Any,
) -> tuple[str, tuple[str, ...], bool]:
    """Validate a ManagePackages request before authorization or execution."""
    op = validate_choice(operation, ALLOWED_PACKAGE_OPERATIONS, "operation")
    is_dry_run = validate_bool(dry_run, "dry_run")

    if isinstance(packages, (str, bytes)) or not isinstance(packages, Sequence):
        raise DaemonValidationError("Parameter 'packages' must be a list of package names.")
    if len(packages) > MAX_PACKAGES_PER_REQUEST:
        raise DaemonValidationError(
            f"Too many packages requested ({len(packages)}). "
            f"Maximum allowed is {MAX_PACKAGES_PER_REQUEST}."
        )
    if op != "autoremove" and len(packages) == 0:
        raise DaemonValidationError(
            f"Operation '{op}' requires at least one package name."
        )

    validated_pkgs = tuple(validate_package_name(pkg) for pkg in packages)
    return op, validated_pkgs, is_dry_run


@dataclass(frozen=True, slots=True)
class DaemonActionResult:
    """Structured JSON-serializable result returned by privileged daemon methods."""

    ok: bool
    action: str
    message: str
    dry_run: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        """Serialize this result to a compact JSON string for D-Bus transport."""
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def from_json(cls, raw: str) -> DaemonActionResult:
        """Parse and validate a JSON string returned by the daemon."""
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise DaemonValidationError("Daemon result JSON must be an object.")
        ok = data.get("ok")
        action = data.get("action")
        message = data.get("message")
        dry_run = data.get("dry_run", False)
        details = data.get("details", {})
        if not isinstance(ok, bool):
            raise DaemonValidationError("Field 'ok' must be a boolean.")
        if not isinstance(action, str) or not isinstance(message, str):
            raise DaemonValidationError("Fields 'action' and 'message' must be strings.")
        if not isinstance(dry_run, bool):
            raise DaemonValidationError("Field 'dry_run' must be a boolean.")
        if not isinstance(details, dict):
            raise DaemonValidationError("Field 'details' must be an object.")
        return cls(ok=ok, action=action, message=message, dry_run=dry_run, details=details)


@dataclass(slots=True)
class DaemonActionHandlers:
    """Pluggable async backend handlers wired in Tasks 1.4, 2.x, and 5.x."""

    manage_packages: Callable[[str, tuple[str, ...], bool], Awaitable[DaemonActionResult]] | None = (
        None
    )
    clean_system_target: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None
    set_gpu_driver: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None
    install_media_preset: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None
    set_power_profile: Callable[[str], Awaitable[DaemonActionResult]] | None = None
    set_battery_charging_mode: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None
    apply_global_dns: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None
    run_system_repair: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None
    self_update_app: Callable[[str, bool], Awaitable[DaemonActionResult]] | None = None


class UniKitDaemonService:
    """Transport-agnostic privileged daemon enforcing validation, PolicyKit, and audit logs."""

    def __init__(
        self,
        *,
        authorizer: PolicyKitAuthorizer | None = None,
        audit_logger: AuditLogger | None = None,
        handlers: DaemonActionHandlers | None = None,
    ) -> None:
        self.authorizer = authorizer or PolicyKitAuthorizer()
        self.audit = audit_logger or AuditLogger(log_path=DEFAULT_DAEMON_AUDIT_LOG)
        self.handlers = handlers or DaemonActionHandlers()
        self._mutation_lock = asyncio.Lock()

    async def ping(self) -> bool:
        """Read-only health check confirming the daemon is responsive."""
        return True

    async def get_version(self) -> str:
        """Return the running daemon version string."""
        return __version__

    def _safe_audit_record(self, entry: AuditEntry) -> None:
        """Record an audit entry without allowing sink failures to break request handling."""
        try:
            self.audit.record(entry)
        except (OSError, TypeError, ValueError) as exc:
            logger.error(
                "Failed to persist audit entry for action=%s status=%s: %s",
                entry.action,
                entry.status,
                exc,
            )

    def record_rejected(
        self,
        *,
        action: str,
        target: str,
        sender: str,
        polkit_action: str,
        error: str,
        dry_run: bool = False,
    ) -> None:
        """Record a rejected invalid request in the audit log with bounded fields."""
        self._safe_audit_record(
            AuditEntry(
                action=action,
                target=_sanitize_preview(target),
                status="rejected",
                dry_run=dry_run,
                details={
                    "sender": _sanitize_preview(sender),
                    "polkit_action": polkit_action,
                    "error": _truncate_error_text(error),
                },
            )
        )

    async def _execute_privileged(
        self,
        *,
        sender: str,
        polkit_action: str,
        audit_action: str,
        fallback_target: Any,
        dry_run: Any,
        validator: Callable[[], tuple[str, tuple[Any, ...], dict[str, Any], str]],
        handler: Callable[..., Awaitable[DaemonActionResult]] | None,
    ) -> DaemonActionResult:
        """Enforce Validate -> PolicyKit -> Execute -> Audit for every privileged method."""
        safe_dry_run = dry_run if isinstance(dry_run, bool) else False
        try:
            target, validated_args, audit_details, resolved_polkit_action = validator()
        except DaemonValidationError as exc:
            self.record_rejected(
                action=audit_action,
                target=_sanitize_preview(fallback_target),
                sender=sender,
                polkit_action=polkit_action,
                error=str(exc),
                dry_run=safe_dry_run,
            )
            raise

        base_details: dict[str, Any] = {
            "sender": _sanitize_preview(sender),
            "polkit_action": resolved_polkit_action,
            **audit_details,
        }

        try:
            await self.authorizer.require_authorization(
                sender,
                resolved_polkit_action,
                details={"unikit.action": audit_action, "unikit.target": target},
            )
        except AuthorizationError as exc:
            self._safe_audit_record(
                AuditEntry(
                    action=audit_action,
                    target=target,
                    status="denied",
                    dry_run=safe_dry_run,
                    details={**base_details, "error": _truncate_error_text(str(exc))},
                )
            )
            raise

        async def _invoke_handler() -> DaemonActionResult:
            if handler is not None:
                return await handler(*validated_args)
            if safe_dry_run:
                return DaemonActionResult(
                    ok=True,
                    action=audit_action,
                    message=f"Dry run validated for {audit_action} on {target}.",
                    dry_run=True,
                    details=audit_details,
                )
            raise NotImplementedError(
                f"Backend handler for '{audit_action}' is not registered yet."
            )

        try:
            if safe_dry_run:
                result = await _invoke_handler()
            else:
                # Serialize mutating system operations (APT locks, sysfs, resolved drop-in).
                async with self._mutation_lock:
                    result = await _invoke_handler()
        except asyncio.CancelledError:
            self._safe_audit_record(
                AuditEntry(
                    action=audit_action,
                    target=target,
                    status="cancelled",
                    dry_run=safe_dry_run,
                    details=base_details,
                )
            )
            raise
        except Exception as exc:
            self._safe_audit_record(
                AuditEntry(
                    action=audit_action,
                    target=target,
                    status="failed",
                    dry_run=safe_dry_run,
                    details={**base_details, "error": _truncate_error_text(str(exc))},
                )
            )
            raise

        audit_status = "completed" if result.ok else "failed"
        final_details = (
            base_details
            if result.ok
            else {**base_details, "error": _truncate_error_text(result.message)}
        )
        self._safe_audit_record(
            AuditEntry(
                action=audit_action,
                target=target,
                status=audit_status,
                dry_run=safe_dry_run,
                details=final_details,
            )
        )
        return result

    async def manage_packages(
        self,
        sender: str,
        operation: str,
        packages: Sequence[str],
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Install, remove, purge, or autoremove validated system packages."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            op, pkgs, is_dry = validate_package_request(operation, packages, dry_run)
            target = f"{op}:{','.join(pkgs)}" if pkgs else op
            return target, (op, pkgs, is_dry), {"operation": op, "packages": list(pkgs)}, ACTION_PACKAGES

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_PACKAGES,
            audit_action="daemon.manage_packages",
            fallback_target=operation,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.manage_packages,
        )

    async def clean_system_target(
        self,
        sender: str,
        target: str,
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Clean a whitelisted system cache or log target."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            clean_target = validate_choice(target, ALLOWED_CLEAN_TARGETS, "target")
            is_dry = validate_bool(dry_run, "dry_run")
            return clean_target, (clean_target, is_dry), {"target": clean_target}, ACTION_CLEANER

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_CLEANER,
            audit_action="daemon.clean_system_target",
            fallback_target=target,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.clean_system_target,
        )

    async def set_gpu_driver(
        self,
        sender: str,
        flavor: str,
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Switch the system GPU driver to a whitelisted flavor."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            gpu_flavor = validate_choice(flavor, ALLOWED_GPU_DRIVERS, "flavor")
            is_dry = validate_bool(dry_run, "dry_run")
            return gpu_flavor, (gpu_flavor, is_dry), {"flavor": gpu_flavor}, ACTION_GPU

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_GPU,
            audit_action="daemon.set_gpu_driver",
            fallback_target=flavor,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.set_gpu_driver,
        )

    async def install_media_preset(
        self,
        sender: str,
        preset: str,
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Install a whitelisted media acceleration or codec preset."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            media_preset = validate_choice(preset, ALLOWED_MEDIA_PRESETS, "preset")
            is_dry = validate_bool(dry_run, "dry_run")
            return media_preset, (media_preset, is_dry), {"preset": media_preset}, ACTION_MEDIA

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_MEDIA,
            audit_action="daemon.install_media_preset",
            fallback_target=preset,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.install_media_preset,
        )

    async def set_power_profile(
        self,
        sender: str,
        profile: str,
    ) -> DaemonActionResult:
        """Apply a whitelisted system performance/thermal profile."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            power_profile = validate_choice(profile, ALLOWED_POWER_PROFILES, "profile")
            return power_profile, (power_profile,), {"profile": power_profile}, ACTION_POWER

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_POWER,
            audit_action="daemon.set_power_profile",
            fallback_target=profile,
            dry_run=False,
            validator=_validate,
            handler=self.handlers.set_power_profile,
        )

    async def set_battery_charging_mode(
        self,
        sender: str,
        mode: str,
        persist: bool = True,
    ) -> DaemonActionResult:
        """Apply a whitelisted laptop battery charging mode."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            charging_mode = validate_choice(mode, ALLOWED_CHARGING_MODES, "mode")
            should_persist = validate_bool(persist, "persist")
            return (
                charging_mode,
                (charging_mode, should_persist),
                {"mode": charging_mode, "persist": should_persist},
                ACTION_POWER,
            )

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_POWER,
            audit_action="daemon.set_battery_charging_mode",
            fallback_target=mode,
            dry_run=False,
            validator=_validate,
            handler=self.handlers.set_battery_charging_mode,
        )

    async def apply_global_dns(
        self,
        sender: str,
        preset_id: str,
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Apply or reset the systemd-resolved Global Private DNS preset."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            dns_preset = validate_choice(preset_id, ALLOWED_DNS_PRESETS, "preset_id")
            is_dry = validate_bool(dry_run, "dry_run")
            return dns_preset, (dns_preset, is_dry), {"preset_id": dns_preset}, ACTION_NETWORK

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_NETWORK,
            audit_action="daemon.apply_global_dns",
            fallback_target=preset_id,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.apply_global_dns,
        )

    async def run_system_repair(
        self,
        sender: str,
        repair_action: str,
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Run a whitelisted system or network repair action."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            action = validate_choice(repair_action, ALLOWED_REPAIR_ACTIONS, "repair_action")
            is_dry = validate_bool(dry_run, "dry_run")
            polkit_id = REPAIR_ACTION_POLKIT_MAP[action]
            return action, (action, is_dry), {"repair_action": action}, polkit_id

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_REPAIR,
            audit_action="daemon.run_system_repair",
            fallback_target=repair_action,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.run_system_repair,
        )

    async def self_update_app(
        self,
        sender: str,
        version: str,
        dry_run: bool = False,
    ) -> DaemonActionResult:
        """Download, SHA-256 verify, LTS-check, install, and clean up a UniKit release .deb."""

        def _validate() -> tuple[str, tuple[Any, ...], dict[str, Any], str]:
            clean_ver = validate_release_version(version)
            is_dry = validate_bool(dry_run, "dry_run")
            return f"v{clean_ver}", (clean_ver, is_dry), {"version": clean_ver}, ACTION_PACKAGES

        return await self._execute_privileged(
            sender=sender,
            polkit_action=ACTION_PACKAGES,
            audit_action="daemon.self_update_app",
            fallback_target=version,
            dry_run=dry_run,
            validator=_validate,
            handler=self.handlers.self_update_app,
        )


def _expect_argc(body: Sequence[Any], expected: int, method_name: str) -> list[Any]:
    if len(body) != expected:
        raise DaemonValidationError(
            f"Method '{method_name}' expects {expected} argument(s), got {len(body)}."
        )
    return list(body)


class DBusDaemonServer:
    """Low-level dbus-next message dispatcher preserving authentic msg.sender for PolicyKit."""

    def __init__(
        self,
        bus: Any,
        service: UniKitDaemonService | None = None,
        *,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
    ) -> None:
        self.bus = bus
        self.service = service or UniKitDaemonService(
            authorizer=PolicyKitAuthorizer(bus=bus)
        )
        self._max_concurrent_requests = max(1, max_concurrent_requests)
        self._pending_tasks: set[asyncio.Task[None]] = set()

    def attach(self) -> None:
        """Register the low-level message handler on the D-Bus MessageBus."""
        self.bus.add_message_handler(self._on_message)

    def _on_message(self, msg: Any) -> Any:
        msg_type = getattr(msg, "message_type", None)
        type_name = getattr(msg_type, "name", str(msg_type))
        if type_name != "METHOD_CALL" or getattr(msg, "path", None) != OBJECT_PATH:
            return None

        if len(self._pending_tasks) >= self._max_concurrent_requests:
            return self._error_reply(
                msg,
                DBUS_ERROR_LIMITS_EXCEEDED,
                "Daemon is busy; too many concurrent requests.",
            )

        task = asyncio.create_task(self._dispatch_and_reply(msg))
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return True

    async def _dispatch_and_reply(self, msg: Any) -> None:
        """Dispatch a METHOD_CALL and guarantee a D-Bus reply is always sent."""
        try:
            reply = await self.handle_message(msg)
        except BaseException as exc:
            logger.exception("Unhandled error while dispatching %s.%s", msg.interface, msg.member)
            reply = self._error_reply(
                msg,
                DBUS_ERROR_FAILED,
                f"Unexpected daemon error: {exc}",
            )

        try:
            send_result = self.bus.send(reply)
            if inspect.isawaitable(send_result):
                await send_result
        except Exception:
            logger.exception("Failed to send D-Bus reply for %s.%s", msg.interface, msg.member)
        else:
            if msg.member == "SelfUpdateApp" and self._should_reload_after_self_update(reply):
                loop = asyncio.get_running_loop()
                loop.call_later(1.0, self._disconnect_for_reload)

    @staticmethod
    def _should_reload_after_self_update(reply: Any) -> bool:
        """Return True iff `reply` is a successful live SelfUpdateApp return payload."""
        body = getattr(reply, "body", None) or []
        if not body or not isinstance(body[0], str):
            return False
        try:
            payload = json.loads(body[0])
        except (TypeError, ValueError):
            return False
        return (
            isinstance(payload, dict)
            and payload.get("ok") is True
            and payload.get("dry_run") is False
            and isinstance(payload.get("details"), dict)
            and payload["details"].get("restart_required") is True
        )

    def _disconnect_for_reload(self) -> None:
        """Gracefully exit the daemon after replying so the next call loads the new version."""
        logger.info("Exiting UniKit daemon cleanly after SelfUpdateApp to load upgraded code.")
        disconnect = getattr(self.bus, "disconnect", None)
        if callable(disconnect):
            disconnect()

    @staticmethod
    def _method_return(msg: Any, signature: str = "", body: list[Any] | None = None) -> Any:
        from dbus_next import Message

        return Message.new_method_return(msg, signature, body or [])

    @staticmethod
    def _error_reply(msg: Any, error_name: str, error_text: str) -> Any:
        from dbus_next import Message

        return Message.new_error(msg, error_name, _truncate_error_text(error_text))

    async def handle_message(self, msg: Any) -> Any:
        """Route a single incoming D-Bus METHOD_CALL and build its reply Message."""
        interface = getattr(msg, "interface", None) or INTERFACE_NAME
        member = getattr(msg, "member", "")
        sender = getattr(msg, "sender", "") or ""
        body = list(getattr(msg, "body", []) or [])

        try:
            if interface == INTROSPECTABLE_INTERFACE and member == "Introspect":
                _expect_argc(body, 0, "Introspect")
                return self._method_return(msg, "s", [INTROSPECTION_XML])

            if interface == PEER_INTERFACE and member == "Ping":
                _expect_argc(body, 0, "Peer.Ping")
                return self._method_return(msg, "", [])

            if interface != INTERFACE_NAME:
                return self._error_reply(
                    msg,
                    DBUS_ERROR_UNKNOWN_METHOD,
                    f"Unknown interface or method: {interface}.{member}",
                )

            if member == "Ping":
                _expect_argc(body, 0, "Ping")
                return self._method_return(msg, "b", [await self.service.ping()])

            if member == "GetVersion":
                _expect_argc(body, 0, "GetVersion")
                return self._method_return(msg, "s", [await self.service.get_version()])

            result = await self._dispatch_privileged_member(member, sender, body)
            if result is None:
                return self._error_reply(
                    msg,
                    DBUS_ERROR_UNKNOWN_METHOD,
                    f"Unknown method: {INTERFACE_NAME}.{member}",
                )
            return self._method_return(msg, "s", [result.to_json()])
        except DaemonValidationError as exc:
            return self._error_reply(msg, DBUS_ERROR_INVALID_ARGS, str(exc))
        except AuthorizationError as exc:
            return self._error_reply(msg, DBUS_ERROR_ACCESS_DENIED, str(exc))
        except NotImplementedError as exc:
            return self._error_reply(msg, DBUS_ERROR_NOT_SUPPORTED, str(exc))
        except Exception as exc:
            logger.exception("Daemon method %s failed", member)
            return self._error_reply(msg, DBUS_ERROR_FAILED, str(exc))

    async def _resolve_caller_username(self, sender: str) -> str | None:
        """Resolve authentic desktop username from D-Bus peer UID (uid >= 1000 only)."""
        if not sender or not hasattr(self.bus, "call"):
            return None
        try:
            from dbus_next import Message, MessageType

            req = Message(
                destination="org.freedesktop.DBus",
                path="/org/freedesktop/DBus",
                interface="org.freedesktop.DBus",
                member="GetConnectionUnixUser",
                signature="s",
                body=[sender],
            )
            reply = await asyncio.wait_for(self.bus.call(req), timeout=5.0)
            if reply is None or getattr(reply, "message_type", None) != MessageType.METHOD_RETURN:
                return None
            body = getattr(reply, "body", None) or []
            if not body or not isinstance(body[0], int):
                return None
            uid = int(body[0])
            if uid < 1000:
                return None
            return pwd.getpwuid(uid).pw_name
        except Exception:  # noqa: BLE001 — non-fatal fallback if peer UID lookup unavailable
            return None

    async def _dispatch_privileged_member(
        self,
        member: str,
        sender: str,
        body: list[Any],
    ) -> DaemonActionResult | None:
        if member not in _MEMBER_POLKIT_MAP:
            return None

        def _checked_argc(expected: int) -> list[Any]:
            try:
                return _expect_argc(body, expected, member)
            except DaemonValidationError as exc:
                self.service.record_rejected(
                    action=f"daemon.{member}",
                    target="<invalid-arity>",
                    sender=sender,
                    polkit_action=_MEMBER_POLKIT_MAP[member],
                    error=str(exc),
                )
                raise

        needs_caller_user = (
            member == "RunSystemRepair"
            and len(body) >= 1
            and body[0]
            in {"setup-virt-manager", "virt-manager-fix-groups", "waydroid-grant-storage-access"}
        )
        caller_user = await self._resolve_caller_username(sender) if needs_caller_user else None
        user_token = CURRENT_CALLER_USER.set(caller_user)
        try:
            if member == "ManagePackages":
                op, pkgs, dry_run = _checked_argc(3)
                return await self.service.manage_packages(sender, op, pkgs, dry_run)
            if member == "CleanSystemTarget":
                target, dry_run = _checked_argc(2)
                return await self.service.clean_system_target(sender, target, dry_run)
            if member == "SetGpuDriver":
                flavor, dry_run = _checked_argc(2)
                return await self.service.set_gpu_driver(sender, flavor, dry_run)
            if member == "InstallMediaPreset":
                preset, dry_run = _checked_argc(2)
                return await self.service.install_media_preset(sender, preset, dry_run)
            if member == "SetPowerProfile":
                (profile,) = _checked_argc(1)
                return await self.service.set_power_profile(sender, profile)
            if member == "SetBatteryChargingMode":
                mode, persist = _checked_argc(2)
                return await self.service.set_battery_charging_mode(sender, mode, persist)
            if member == "ApplyGlobalDns":
                preset_id, dry_run = _checked_argc(2)
                return await self.service.apply_global_dns(sender, preset_id, dry_run)
            if member == "RunSystemRepair":
                repair_action, dry_run = _checked_argc(2)
                return await self.service.run_system_repair(sender, repair_action, dry_run)
            if member == "SelfUpdateApp":
                version, dry_run = _checked_argc(2)
                return await self.service.self_update_app(sender, version, dry_run)
            return None
        finally:
            CURRENT_CALLER_USER.reset(user_token)


async def run_daemon(
    *,
    audit_logger: AuditLogger | None = None,
    handlers: DaemonActionHandlers | None = None,
) -> None:
    """Connect to the system D-Bus, claim org.unikit.Daemon, and serve requests."""
    from dbus_next import BusType, NameFlag, RequestNameReply
    from dbus_next.aio import MessageBus

    from unikit.daemon.handlers import build_default_daemon_handlers

    effective_handlers = handlers if handlers is not None else build_default_daemon_handlers()
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    service = UniKitDaemonService(
        authorizer=PolicyKitAuthorizer(bus=bus),
        audit_logger=audit_logger,
        handlers=effective_handlers,
    )
    server = DBusDaemonServer(bus=bus, service=service)
    server.attach()
    try:
        reply = await bus.request_name(BUS_NAME, NameFlag.DO_NOT_QUEUE)
        if reply != RequestNameReply.PRIMARY_OWNER:
            raise RuntimeError(
                f"Unable to acquire D-Bus name '{BUS_NAME}' (reply={reply!r})."
            )
        await bus.wait_for_disconnect()
    finally:
        bus.disconnect()


if __name__ == "__main__":  # pragma: no cover
    asyncio.run(run_daemon())
