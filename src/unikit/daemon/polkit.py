"""PolicyKit authorization helper for validating D-Bus callers."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

POLKIT_BUS_NAME = "org.freedesktop.PolicyKit1"
POLKIT_OBJECT_PATH = "/org/freedesktop/PolicyKit1/Authority"
POLKIT_INTERFACE = "org.freedesktop.PolicyKit1.Authority"
POLKIT_METHOD_CHECK = "CheckAuthorization"
POLKIT_CHECK_SIGNATURE = "(sa{sv})sa{ss}us"

POLKIT_FLAG_NONE = 0
POLKIT_FLAG_ALLOW_USER_INTERACTION = 1

ACTION_PACKAGES = "org.unikit.daemon.manage-packages"
ACTION_CLEANER = "org.unikit.daemon.clean-system"
ACTION_GPU = "org.unikit.daemon.manage-gpu"
ACTION_MEDIA = "org.unikit.daemon.manage-media"
ACTION_POWER = "org.unikit.daemon.manage-power"
ACTION_NETWORK = "org.unikit.daemon.manage-network"
ACTION_REPAIR = "org.unikit.daemon.repair-system"

VALID_ACTION_IDS: frozenset[str] = frozenset(
    {
        ACTION_PACKAGES,
        ACTION_CLEANER,
        ACTION_GPU,
        ACTION_MEDIA,
        ACTION_POWER,
        ACTION_NETWORK,
        ACTION_REPAIR,
    }
)

UNIQUE_BUS_NAME_RE = re.compile(r"\A:[0-9]+\.[0-9]+\Z")
DEFAULT_POLKIT_TIMEOUT_SECONDS = 120.0


class AuthorizationError(PermissionError):
    """Raised when PolicyKit denies an administrative daemon request."""

    def __init__(
        self,
        message: str,
        *,
        action_id: str,
        sender: str,
        is_challenge: bool = False,
    ) -> None:
        super().__init__(message)
        self.action_id = action_id
        self.sender = sender
        self.is_challenge = is_challenge


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Structured result from a PolicyKit CheckAuthorization query."""

    authorized: bool
    is_challenge: bool
    action_id: str
    sender: str
    details: dict[str, str] = field(default_factory=dict)


def validate_bus_sender(sender_bus_name: str) -> str:
    """Validate that the caller identifier is a D-Bus unique bus name (e.g. ':1.42')."""
    if not isinstance(sender_bus_name, str) or not UNIQUE_BUS_NAME_RE.match(sender_bus_name):
        raise ValueError(f"Invalid D-Bus unique sender name: {sender_bus_name!r}")
    return sender_bus_name


def validate_action_id(action_id: str) -> str:
    """Validate that the requested PolicyKit action ID is declared by UniKit."""
    if not isinstance(action_id, str) or action_id not in VALID_ACTION_IDS:
        raise ValueError(f"Unknown PolicyKit action ID: {action_id!r}")
    return action_id


def _stringify_details(raw_details: Any) -> dict[str, str]:
    if not isinstance(raw_details, Mapping):
        return {}
    cleaned: dict[str, str] = {}
    for key, val in raw_details.items():
        unwrapped = getattr(val, "value", val)
        cleaned[str(key)] = str(unwrapped)
    return cleaned


def build_check_authorization_message(
    sender_bus_name: str,
    action_id: str,
    *,
    allow_interaction: bool = True,
    details: Mapping[str, str] | None = None,
    cancellation_id: str = "",
) -> Any:
    """Build a dbus-next Message for org.freedesktop.PolicyKit1.Authority.CheckAuthorization."""
    sender = validate_bus_sender(sender_bus_name)
    action = validate_action_id(action_id)
    if not isinstance(allow_interaction, bool):
        raise TypeError("Parameter 'allow_interaction' must be a boolean.")
    if not isinstance(cancellation_id, str):
        raise TypeError("Parameter 'cancellation_id' must be a string.")

    from dbus_next import Message, MessageType, Variant

    flags = POLKIT_FLAG_ALLOW_USER_INTERACTION if allow_interaction else POLKIT_FLAG_NONE
    str_details = {str(k): str(v) for k, v in (details or {}).items()}
    subject = ["system-bus-name", {"name": Variant("s", sender)}]

    return Message(
        destination=POLKIT_BUS_NAME,
        path=POLKIT_OBJECT_PATH,
        interface=POLKIT_INTERFACE,
        member=POLKIT_METHOD_CHECK,
        message_type=MessageType.METHOD_CALL,
        signature=POLKIT_CHECK_SIGNATURE,
        body=[subject, action, str_details, flags, cancellation_id],
    )


def _parse_polkit_reply(
    reply: Any,
    *,
    sender: str,
    action_id: str,
) -> AuthorizationDecision:
    """Parse a PolicyKit CheckAuthorization reply, failing closed on any anomaly."""
    if reply is None:
        return AuthorizationDecision(
            authorized=False,
            is_challenge=False,
            action_id=action_id,
            sender=sender,
            details={"reason": "No reply received from PolicyKit."},
        )

    msg_type = getattr(reply, "message_type", None)
    type_name = getattr(msg_type, "name", str(msg_type))
    if type_name != "METHOD_RETURN":
        error_name = getattr(reply, "error_name", "unknown")
        return AuthorizationDecision(
            authorized=False,
            is_challenge=False,
            action_id=action_id,
            sender=sender,
            details={"reason": f"PolicyKit returned error: {error_name}"},
        )

    body = getattr(reply, "body", None)
    if not isinstance(body, (list, tuple)) or len(body) != 1:
        return AuthorizationDecision(
            authorized=False,
            is_challenge=False,
            action_id=action_id,
            sender=sender,
            details={"reason": "Malformed PolicyKit reply body."},
        )

    result = body[0]
    if not isinstance(result, (list, tuple)) or len(result) != 3:
        return AuthorizationDecision(
            authorized=False,
            is_challenge=False,
            action_id=action_id,
            sender=sender,
            details={"reason": "Malformed PolicyKit authorization tuple."},
        )

    is_authorized, is_challenge, raw_details = result
    if not isinstance(is_authorized, bool) or not isinstance(is_challenge, bool):
        return AuthorizationDecision(
            authorized=False,
            is_challenge=False,
            action_id=action_id,
            sender=sender,
            details={"reason": "Invalid PolicyKit authorization flags."},
        )

    return AuthorizationDecision(
        authorized=is_authorized,
        is_challenge=is_challenge,
        action_id=action_id,
        sender=sender,
        details=_stringify_details(raw_details),
    )


class PolicyKitAuthorizer:
    """Verifies D-Bus callers against org.freedesktop.PolicyKit1 (fail-closed)."""

    def __init__(
        self,
        bus: Any | None = None,
        *,
        default_allow_interaction: bool = True,
        timeout_seconds: float = DEFAULT_POLKIT_TIMEOUT_SECONDS,
    ) -> None:
        self._bus = bus
        self._default_allow_interaction = default_allow_interaction
        self._timeout_seconds = timeout_seconds

    async def evaluate(
        self,
        sender_bus_name: str,
        action_id: str,
        *,
        allow_interaction: bool | None = None,
        details: Mapping[str, str] | None = None,
        cancellation_id: str = "",
    ) -> AuthorizationDecision:
        """Query PolicyKit and return a structured AuthorizationDecision."""
        try:
            sender = validate_bus_sender(sender_bus_name)
            action = validate_action_id(action_id)
        except ValueError as exc:
            return AuthorizationDecision(
                authorized=False,
                is_challenge=False,
                action_id=str(action_id),
                sender=str(sender_bus_name),
                details={"reason": str(exc)},
            )

        interactive = (
            self._default_allow_interaction
            if allow_interaction is None
            else allow_interaction
        )
        owned_bus: Any | None = None
        try:
            message = build_check_authorization_message(
                sender,
                action,
                allow_interaction=interactive,
                details=details,
                cancellation_id=cancellation_id,
            )
            active_bus = self._bus
            if active_bus is None:
                from dbus_next import BusType
                from dbus_next.aio import MessageBus

                owned_bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
                active_bus = owned_bus

            reply = await asyncio.wait_for(
                active_bus.call(message),
                timeout=self._timeout_seconds,
            )
            return _parse_polkit_reply(reply, sender=sender, action_id=action)
        except Exception as exc:  # noqa: BLE001 — fail closed on any D-Bus/PolicyKit failure
            logger.warning(
                "PolicyKit authorization check failed closed for sender=%s action=%s: %s",
                sender,
                action,
                exc,
            )
            return AuthorizationDecision(
                authorized=False,
                is_challenge=False,
                action_id=action,
                sender=sender,
                details={"reason": f"PolicyKit check failed: {exc}"},
            )
        finally:
            if owned_bus is not None:
                owned_bus.disconnect()

    async def check_authorization(
        self,
        sender_bus_name: str,
        action_id: str,
        *,
        allow_interaction: bool | None = None,
        details: Mapping[str, str] | None = None,
        cancellation_id: str = "",
    ) -> bool:
        """Return True only when PolicyKit explicitly authorizes the caller."""
        decision = await self.evaluate(
            sender_bus_name,
            action_id,
            allow_interaction=allow_interaction,
            details=details,
            cancellation_id=cancellation_id,
        )
        return decision.authorized

    async def require_authorization(
        self,
        sender_bus_name: str,
        action_id: str,
        *,
        allow_interaction: bool | None = None,
        details: Mapping[str, str] | None = None,
        cancellation_id: str = "",
    ) -> AuthorizationDecision:
        """Verify authorization and raise AuthorizationError if denied."""
        decision = await self.evaluate(
            sender_bus_name,
            action_id,
            allow_interaction=allow_interaction,
            details=details,
            cancellation_id=cancellation_id,
        )
        if not decision.authorized:
            raise AuthorizationError(
                f"Administrator authorization denied for '{decision.action_id}'.",
                action_id=decision.action_id,
                sender=decision.sender,
                is_challenge=decision.is_challenge,
            )
        return decision


async def check_authorization(
    sender_bus_name: str,
    action_id: str,
    *,
    allow_interaction: bool = True,
    details: Mapping[str, str] | None = None,
    cancellation_id: str = "",
    bus: Any | None = None,
) -> bool:
    """Verify caller authorization via org.freedesktop.PolicyKit1."""
    authorizer = PolicyKitAuthorizer(bus=bus, default_allow_interaction=allow_interaction)
    return await authorizer.check_authorization(
        sender_bus_name,
        action_id,
        allow_interaction=allow_interaction,
        details=details,
        cancellation_id=cancellation_id,
    )


async def require_authorization(
    sender_bus_name: str,
    action_id: str,
    *,
    allow_interaction: bool = True,
    details: Mapping[str, str] | None = None,
    cancellation_id: str = "",
    bus: Any | None = None,
) -> AuthorizationDecision:
    """Require PolicyKit authorization or raise AuthorizationError."""
    authorizer = PolicyKitAuthorizer(bus=bus, default_allow_interaction=allow_interaction)
    return await authorizer.require_authorization(
        sender_bus_name,
        action_id,
        allow_interaction=allow_interaction,
        details=details,
        cancellation_id=cancellation_id,
    )
