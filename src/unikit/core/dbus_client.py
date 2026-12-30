"""Client wrapper for communicating with org.unikit.Daemon over the system D-Bus."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Self

from unikit.core.events import CancellationToken

BUS_NAME = "org.unikit.Daemon"
OBJECT_PATH = "/org/unikit/Daemon"
INTERFACE_NAME = "org.unikit.Daemon"

DEFAULT_CALL_TIMEOUT_SECONDS = 900.0

_UNAVAILABLE_ERRORS: frozenset[str] = frozenset(
    {
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.NameHasNoOwner",
        "org.freedesktop.DBus.Error.NoReply",
        "org.freedesktop.DBus.Error.Disconnected",
        "org.freedesktop.DBus.Error.LimitsExceeded",
    }
)


class DaemonClientError(RuntimeError):
    """Base exception raised by PrivilegedDaemonClient."""


class DaemonUnavailableError(DaemonClientError):
    """Raised when dbus-next or the system D-Bus daemon is unavailable."""


class DaemonAccessDeniedError(DaemonClientError, PermissionError):
    """Raised when PolicyKit denies authorization for a daemon request."""


class DaemonValidationError(DaemonClientError, ValueError):
    """Raised when the daemon rejects invalid request arguments."""


class DaemonNotSupportedError(DaemonClientError, NotImplementedError):
    """Raised when a daemon operation is not implemented or supported yet."""


class DaemonExecutionError(DaemonClientError):
    """Raised when the daemon reports an execution failure."""


@dataclass(frozen=True, slots=True)
class DaemonResponse:
    """Structured response returned by privileged daemon methods."""

    ok: bool
    action: str
    message: str
    dry_run: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, raw: str) -> DaemonResponse:
        """Decode a JSON payload returned by org.unikit.Daemon."""
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DaemonExecutionError(f"Invalid JSON payload from daemon: {exc}") from exc
        if not isinstance(data, dict) or not {"ok", "action", "message"}.issubset(data):
            raise DaemonExecutionError("Malformed response object received from daemon.")
        ok = data["ok"]
        action = data["action"]
        message = data["message"]
        dry_run = data.get("dry_run", False)
        details = data.get("details", {})
        if not isinstance(ok, bool):
            raise DaemonExecutionError("Malformed 'ok' field in daemon response.")
        if not isinstance(action, str) or not isinstance(message, str):
            raise DaemonExecutionError("Malformed 'action' or 'message' field in daemon response.")
        if not isinstance(dry_run, bool):
            raise DaemonExecutionError("Malformed 'dry_run' field in daemon response.")
        if not isinstance(details, dict):
            raise DaemonExecutionError("Malformed 'details' field in daemon response.")
        return cls(ok=ok, action=action, message=message, dry_run=dry_run, details=details)


def _raise_for_dbus_error(reply: Any) -> None:
    error_name = getattr(reply, "error_name", "") or "org.unikit.Daemon.Error.Failed"
    body = getattr(reply, "body", None) or []
    detail = str(body[0]) if body else f"D-Bus error: {error_name}"

    if error_name == "org.freedesktop.DBus.Error.AccessDenied":
        raise DaemonAccessDeniedError(detail)
    if error_name == "org.freedesktop.DBus.Error.InvalidArgs":
        raise DaemonValidationError(detail)
    if error_name == "org.freedesktop.DBus.Error.NotSupported":
        raise DaemonNotSupportedError(detail)
    if error_name in _UNAVAILABLE_ERRORS:
        raise DaemonUnavailableError(detail)
    raise DaemonExecutionError(detail)


class PrivilegedDaemonClient:
    """Async client for org.unikit.Daemon over the system D-Bus."""

    def __init__(
        self,
        *,
        bus: Any | None = None,
        timeout_seconds: float | None = DEFAULT_CALL_TIMEOUT_SECONDS,
    ) -> None:
        self._bus = bus
        self._owns_bus = bus is None
        self._timeout_seconds = timeout_seconds

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.disconnect()

    async def connect(self) -> None:
        """Connect to the system D-Bus if no bus instance was injected."""
        if self._bus is not None:
            return
        try:
            from dbus_next import BusType
            from dbus_next.aio import MessageBus
        except ImportError as exc:
            raise DaemonUnavailableError(
                "The 'dbus-next' package is required to communicate with org.unikit.Daemon."
            ) from exc

        try:
            self._bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
            self._owns_bus = True
        except Exception as exc:
            raise DaemonUnavailableError(
                f"Unable to connect to the system D-Bus: {exc}"
            ) from exc

    async def disconnect(self) -> None:
        """Disconnect the underlying D-Bus connection when owned by this client."""
        if self._bus is not None and self._owns_bus:
            self._bus.disconnect()
            self._bus = None

    async def _call(
        self,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
        *,
        token: CancellationToken | None = None,
    ) -> list[Any]:
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Privileged daemon request cancelled by user.")
        await self.connect()
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Privileged daemon request cancelled by user.")

        try:
            from dbus_next import Message, MessageType
        except ImportError as exc:
            raise DaemonUnavailableError(
                "The 'dbus-next' package is required to communicate with org.unikit.Daemon."
            ) from exc

        try:
            msg = Message(
                destination=BUS_NAME,
                path=OBJECT_PATH,
                interface=INTERFACE_NAME,
                member=member,
                message_type=MessageType.METHOD_CALL,
                signature=signature,
                body=body or [],
            )
        except Exception as exc:
            raise DaemonValidationError(
                f"Invalid D-Bus arguments for {INTERFACE_NAME}.{member}: {exc}"
            ) from exc

        try:
            call_coro = self._bus.call(msg)
            reply = (
                await asyncio.wait_for(call_coro, timeout=self._timeout_seconds)
                if self._timeout_seconds is not None
                else await call_coro
            )
        except TimeoutError as exc:
            raise DaemonUnavailableError(
                f"Timed out waiting for {INTERFACE_NAME}.{member}."
            ) from exc
        except Exception as exc:
            raise DaemonUnavailableError(
                f"Failed to invoke {INTERFACE_NAME}.{member}: {exc}"
            ) from exc

        if reply is None:
            raise DaemonUnavailableError(
                f"No reply received from {INTERFACE_NAME}.{member}."
            )

        msg_type = getattr(reply, "message_type", None)
        type_name = getattr(msg_type, "name", str(msg_type))
        if type_name == "ERROR":
            _raise_for_dbus_error(reply)

        return list(getattr(reply, "body", []) or [])

    async def _call_action(
        self,
        member: str,
        signature: str,
        body: list[Any],
        *,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        reply_body = await self._call(member, signature, body, token=token)
        if not reply_body or not isinstance(reply_body[0], str):
            raise DaemonExecutionError(
                f"Expected JSON string response from {INTERFACE_NAME}.{member}."
            )
        return DaemonResponse.from_json(reply_body[0])

    async def ping(self, *, token: CancellationToken | None = None) -> bool:
        """Check whether org.unikit.Daemon is reachable."""
        reply_body = await self._call("Ping", token=token)
        return bool(reply_body and reply_body[0])

    async def get_version(self, *, token: CancellationToken | None = None) -> str:
        """Retrieve the daemon version string."""
        reply_body = await self._call("GetVersion", token=token)
        if not reply_body or not isinstance(reply_body[0], str):
            raise DaemonExecutionError("Expected version string from GetVersion.")
        return reply_body[0]

    async def manage_packages(
        self,
        operation: str,
        packages: Sequence[str],
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request package installation, removal, purge, or autoremove."""
        return await self._call_action(
            "ManagePackages",
            "sasb",
            [operation, list(packages), dry_run],
            token=token,
        )

    async def clean_system_target(
        self,
        target: str,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request cleanup of a whitelisted system cache or log target."""
        return await self._call_action(
            "CleanSystemTarget",
            "sb",
            [target, dry_run],
            token=token,
        )

    async def set_gpu_driver(
        self,
        flavor: str,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request a GPU driver flavor switch."""
        return await self._call_action(
            "SetGpuDriver",
            "sb",
            [flavor, dry_run],
            token=token,
        )

    async def install_media_preset(
        self,
        preset: str,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request installation of a whitelisted media acceleration preset."""
        return await self._call_action(
            "InstallMediaPreset",
            "sb",
            [preset, dry_run],
            token=token,
        )

    async def set_power_profile(
        self,
        profile: str,
        *,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request a system performance profile change."""
        return await self._call_action(
            "SetPowerProfile",
            "s",
            [profile],
            token=token,
        )

    async def set_battery_charging_mode(
        self,
        mode: str,
        *,
        persist: bool = True,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request a laptop battery charging mode change."""
        return await self._call_action(
            "SetBatteryChargingMode",
            "sb",
            [mode, persist],
            token=token,
        )

    async def apply_global_dns(
        self,
        preset_id: str,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request applying or resetting the Global Private DNS preset."""
        return await self._call_action(
            "ApplyGlobalDns",
            "sb",
            [preset_id, dry_run],
            token=token,
        )

    async def run_system_repair(
        self,
        repair_action: str,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request running a whitelisted system repair action."""
        return await self._call_action(
            "RunSystemRepair",
            "sb",
            [repair_action, dry_run],
            token=token,
        )

    async def self_update_app(
        self,
        version: str,
        *,
        dry_run: bool = False,
        token: CancellationToken | None = None,
    ) -> DaemonResponse:
        """Request verified SHA-256 download, LTS check, and APT install of a UniKit release."""
        return await self._call_action(
            "SelfUpdateApp",
            "sb",
            [version, dry_run],
            token=token,
        )
