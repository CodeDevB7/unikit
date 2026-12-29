"""Mocked unit tests for PolicyKit authorization, D-Bus daemon contract, and client."""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from dbus_next import Message, MessageType, Variant

from unikit import __version__
from unikit.core.audit import AuditLogger
from unikit.core.dbus_client import (
    BUS_NAME,
    INTERFACE_NAME,
    OBJECT_PATH,
    DaemonAccessDeniedError,
    DaemonExecutionError,
    DaemonNotSupportedError,
    DaemonResponse,
    DaemonUnavailableError,
    PrivilegedDaemonClient,
)
from unikit.core.dbus_client import DaemonValidationError as ClientValidationError
from unikit.core.events import CancellationToken
from unikit.daemon.polkit import (
    ACTION_CLEANER,
    ACTION_GPU,
    ACTION_MEDIA,
    ACTION_NETWORK,
    ACTION_PACKAGES,
    ACTION_POWER,
    ACTION_REPAIR,
    POLKIT_BUS_NAME,
    POLKIT_CHECK_SIGNATURE,
    POLKIT_FLAG_ALLOW_USER_INTERACTION,
    POLKIT_INTERFACE,
    POLKIT_METHOD_CHECK,
    POLKIT_OBJECT_PATH,
    VALID_ACTION_IDS,
    AuthorizationError,
    PolicyKitAuthorizer,
    check_authorization,
    require_authorization,
    validate_action_id,
    validate_bus_sender,
)
from unikit.daemon.service import (
    DBUS_ERROR_ACCESS_DENIED,
    DBUS_ERROR_FAILED,
    DBUS_ERROR_INVALID_ARGS,
    DBUS_ERROR_LIMITS_EXCEEDED,
    DBUS_ERROR_NOT_SUPPORTED,
    DBUS_ERROR_UNKNOWN_METHOD,
    INTROSPECTABLE_INTERFACE,
    MAX_DBUS_ERROR_LENGTH,
    MAX_PREVIEW_LENGTH,
    PEER_INTERFACE,
    DaemonActionHandlers,
    DaemonActionResult,
    DaemonValidationError,
    DBusDaemonServer,
    UniKitDaemonService,
    validate_package_name,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_XML_PATH = REPO_ROOT / "packaging" / "polkit" / "org.unikit.daemon.policy"


class _FakePolkitBus:
    """In-memory mock bus returning scripted PolicyKit CheckAuthorization replies."""

    def __init__(self, reply: Any = None, *, error: Exception | None = None) -> None:
        self.reply = reply
        self.error = error
        self.calls: list[Message] = []

    async def call(self, msg: Message) -> Any:
        self.calls.append(msg)
        if self.error is not None:
            raise self.error
        return self.reply


class _InMemoryDBus:
    """In-memory mock D-Bus routing client calls to DBusDaemonServer with a trusted sender."""

    def __init__(self, *, client_sender: str = ":1.77") -> None:
        self.client_sender = client_sender
        self.handlers: list[Any] = []
        self.sent_messages: list[Message] = []
        self._pending_futures: dict[int, asyncio.Future[Message]] = {}
        self._next_serial = 1

    def add_message_handler(self, handler: Any) -> None:
        self.handlers.append(handler)

    def send(self, msg: Message) -> None:
        self.sent_messages.append(msg)
        if msg.reply_serial in self._pending_futures:
            fut = self._pending_futures.pop(msg.reply_serial)
            if not fut.done():
                fut.set_result(msg)

    async def call(self, msg: Message) -> Message:
        serial = self._next_serial
        self._next_serial += 1
        inbound = Message(
            destination=msg.destination,
            path=msg.path,
            interface=msg.interface,
            member=msg.member,
            message_type=msg.message_type,
            signature=msg.signature,
            body=list(msg.body),
            sender=self.client_sender,
            serial=serial,
        )
        # Ensure message marshals cleanly with dbus-next wire format.
        assert len(inbound._marshall()) > 0

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Message] = loop.create_future()
        self._pending_futures[serial] = fut

        for handler in self.handlers:
            handled = handler(inbound)
            if handled:
                break

        return await asyncio.wait_for(fut, timeout=2.0)


def _polkit_reply(
    *,
    authorized: bool,
    is_challenge: bool = False,
    details: dict[str, Any] | None = None,
) -> Message:
    req = Message(
        destination=POLKIT_BUS_NAME,
        path=POLKIT_OBJECT_PATH,
        interface=POLKIT_INTERFACE,
        member=POLKIT_METHOD_CHECK,
        serial=1,
    )
    return Message.new_method_return(
        req,
        "(bba{sv})",
        [[authorized, is_challenge, details or {}]],
    )


def _make_authorizer(authorized: bool) -> AsyncMock:
    authorizer = AsyncMock(spec=PolicyKitAuthorizer)
    if authorized:
        authorizer.require_authorization.return_value = None
    else:
        authorizer.require_authorization.side_effect = AuthorizationError(
            "Administrator authorization denied.",
            action_id=ACTION_PACKAGES,
            sender=":1.42",
        )
    return authorizer


# --- A. PolicyKit (polkit.py) ---


def test_check_authorization_allows_when_polkit_returns_authorized() -> None:
    bus = _FakePolkitBus(
        reply=_polkit_reply(
            authorized=True,
            is_challenge=False,
            details={"polkit.temporary_authorization_id": Variant("s", "tmpauth-1")},
        )
    )

    async def run() -> None:
        allowed = await check_authorization(
            ":1.42",
            ACTION_PACKAGES,
            details={"unikit.target": "firefox"},
            bus=bus,
        )
        assert allowed is True

    asyncio.run(run())
    assert len(bus.calls) == 1
    sent = bus.calls[0]
    assert sent.destination == POLKIT_BUS_NAME
    assert sent.path == POLKIT_OBJECT_PATH
    assert sent.interface == POLKIT_INTERFACE
    assert sent.member == POLKIT_METHOD_CHECK
    assert sent.signature == POLKIT_CHECK_SIGNATURE
    subject, action_id, details, flags, cancel_id = sent.body
    assert subject[0] == "system-bus-name"
    assert subject[1]["name"].value == ":1.42"
    assert action_id == ACTION_PACKAGES
    assert details == {"unikit.target": "firefox"}
    assert flags == POLKIT_FLAG_ALLOW_USER_INTERACTION
    assert cancel_id == ""
    assert len(sent._marshall()) > 0


def test_check_authorization_denies_when_polkit_returns_false_or_challenge() -> None:
    bus = _FakePolkitBus(reply=_polkit_reply(authorized=False, is_challenge=True))

    async def run() -> None:
        assert await check_authorization(":1.42", ACTION_POWER, bus=bus) is False
        with pytest.raises(AuthorizationError) as exc_info:
            await require_authorization(":1.42", ACTION_POWER, bus=bus)
        assert exc_info.value.action_id == ACTION_POWER
        assert exc_info.value.sender == ":1.42"
        assert exc_info.value.is_challenge is True

    asyncio.run(run())


def test_check_authorization_fails_closed_on_dbus_error_or_malformed_reply() -> None:
    req = Message(
        destination=POLKIT_BUS_NAME,
        path=POLKIT_OBJECT_PATH,
        interface=POLKIT_INTERFACE,
        member=POLKIT_METHOD_CHECK,
        serial=1,
    )
    error_reply = Message.new_error(req, "org.freedesktop.DBus.Error.ServiceUnknown", "missing")
    malformed_reply = Message.new_method_return(req, "s", ["unexpected"])

    async def run() -> None:
        assert await check_authorization(":1.42", ACTION_GPU, bus=_FakePolkitBus(error_reply)) is False
        assert (
            await check_authorization(":1.42", ACTION_GPU, bus=_FakePolkitBus(malformed_reply))
            is False
        )
        assert (
            await check_authorization(
                ":1.42", ACTION_GPU, bus=_FakePolkitBus(error=RuntimeError("bus down"))
            )
            is False
        )

    asyncio.run(run())


def test_polkit_rejects_invalid_sender_and_unknown_action_id() -> None:
    bus = _FakePolkitBus(reply=_polkit_reply(authorized=True))

    with pytest.raises(ValueError):
        validate_bus_sender("root")
    with pytest.raises(ValueError):
        validate_bus_sender(":1.abc")
    with pytest.raises(ValueError):
        validate_action_id("org.unikit.daemon.shell-exec")

    async def run() -> None:
        assert await check_authorization("root", ACTION_PACKAGES, bus=bus) is False
        assert await check_authorization(":1.42", "org.evil.action", bus=bus) is False

    asyncio.run(run())
    assert bus.calls == []


def test_polkit_action_ids_match_policy_xml() -> None:
    tree = ET.parse(POLICY_XML_PATH)
    xml_action_ids = {
        elem.attrib["id"] for elem in tree.getroot().findall("action") if "id" in elem.attrib
    }
    assert xml_action_ids == VALID_ACTION_IDS


# --- B. Server-Side Validation & UniKitDaemonService (service.py) ---


def test_ping_and_get_version_do_not_require_polkit(tmp_path: Path) -> None:
    authorizer = _make_authorizer(authorized=False)
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
    )

    async def run() -> None:
        assert await service.ping() is True
        assert await service.get_version() == __version__

    asyncio.run(run())
    authorizer.require_authorization.assert_not_called()


def test_validators_block_injection_and_arbitrary_paths(tmp_path: Path) -> None:
    authorizer = _make_authorizer(authorized=True)
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
    )

    assert validate_package_name("nvidia-driver-550-open") == "nvidia-driver-550-open"
    for bad_pkg in ("", "vlc; rm -rf /", "../etc/passwd", "UPPERCASE", "-flag"):
        with pytest.raises(DaemonValidationError):
            validate_package_name(bad_pkg)

    async def run() -> None:
        invalid_calls = [
            service.manage_packages(":1.10", "exec", ["vlc"], True),
            service.manage_packages(":1.10", "remove", [], True),
            service.manage_packages(":1.10", "remove", ["vlc; id"], True),
            service.manage_packages(":1.10", "remove", [f"pkg-{i}" for i in range(101)], True),
            service.clean_system_target(":1.10", "/etc/passwd", True),
            service.set_gpu_driver(":1.10", "sh -c evil", True),
            service.install_media_preset(":1.10", "arbitrary-pkg", True),
            service.set_power_profile(":1.10", "overclock"),
            service.set_battery_charging_mode(":1.10", "/sys/class/power", True),
            service.apply_global_dns(":1.10", "8.8.8.8; rm -rf /", True),
            service.run_system_repair(":1.10", "bash -c fix", True),
        ]
        for coro in invalid_calls:
            with pytest.raises(DaemonValidationError):
                await coro

    asyncio.run(run())
    authorizer.require_authorization.assert_not_called()


def test_validation_runs_before_polkit_and_records_rejected_audit(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    authorizer = _make_authorizer(authorized=True)
    service = UniKitDaemonService(authorizer=authorizer, audit_logger=audit)

    async def run() -> None:
        with pytest.raises(DaemonValidationError):
            await service.manage_packages(":1.42", "remove", ["vlc; rm -rf /"], dry_run=True)

    asyncio.run(run())
    authorizer.require_authorization.assert_not_called()
    records = audit.read_recent()
    assert len(records) == 1
    assert records[0]["action"] == "daemon.manage_packages"
    assert records[0]["status"] == "rejected"
    assert records[0]["details"]["sender"] == ":1.42"


def test_polkit_denial_blocks_execution_and_records_denied_audit(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    authorizer = _make_authorizer(authorized=False)
    handler = AsyncMock()
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=audit,
        handlers=DaemonActionHandlers(manage_packages=handler),
    )

    async def run() -> None:
        with pytest.raises(AuthorizationError):
            await service.manage_packages(":1.42", "remove", ["vlc"], dry_run=False)

    asyncio.run(run())
    handler.assert_not_called()
    records = audit.read_recent()
    assert len(records) == 1
    assert records[0]["status"] == "denied"
    assert records[0]["details"]["polkit_action"] == ACTION_PACKAGES
    assert records[0]["details"]["sender"] == ":1.42"


def test_authorized_calls_invoke_validated_handlers_and_record_audit(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    authorizer = _make_authorizer(authorized=True)

    def _ok_handler(action: str) -> AsyncMock:
        return AsyncMock(
            return_value=DaemonActionResult(ok=True, action=action, message="Completed.")
        )

    handlers = DaemonActionHandlers(
        manage_packages=_ok_handler("daemon.manage_packages"),
        clean_system_target=_ok_handler("daemon.clean_system_target"),
        set_gpu_driver=_ok_handler("daemon.set_gpu_driver"),
        install_media_preset=_ok_handler("daemon.install_media_preset"),
        set_power_profile=_ok_handler("daemon.set_power_profile"),
        set_battery_charging_mode=_ok_handler("daemon.set_battery_charging_mode"),
        apply_global_dns=_ok_handler("daemon.apply_global_dns"),
        run_system_repair=_ok_handler("daemon.run_system_repair"),
    )
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=audit,
        handlers=handlers,
    )

    async def run() -> None:
        assert (await service.manage_packages(":1.1", "remove", ["vlc"], False)).ok is True
        assert (await service.clean_system_target(":1.1", "apt-cache", False)).ok is True
        assert (await service.set_gpu_driver(":1.1", "nvidia-open", False)).ok is True
        assert (await service.install_media_preset(":1.1", "intel-modern", False)).ok is True
        assert (await service.set_power_profile(":1.1", "balanced")).ok is True
        assert (await service.set_battery_charging_mode(":1.1", "conservation", True)).ok is True
        assert (await service.apply_global_dns(":1.1", "cloudflare", False)).ok is True
        assert (await service.run_system_repair(":1.1", "dpkg-configure", False)).ok is True

    asyncio.run(run())

    called_polkit_actions = [
        call.args[1] for call in authorizer.require_authorization.call_args_list
    ]
    assert called_polkit_actions == [
        ACTION_PACKAGES,
        ACTION_CLEANER,
        ACTION_GPU,
        ACTION_MEDIA,
        ACTION_POWER,
        ACTION_POWER,
        ACTION_NETWORK,
        ACTION_REPAIR,
    ]
    records = audit.read_recent()
    assert len(records) == 8
    assert all(rec["status"] == "completed" for rec in records)


def test_handler_exception_records_failed_audit_entry(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    authorizer = _make_authorizer(authorized=True)
    failing_handler = AsyncMock(side_effect=RuntimeError("apt lock busy"))
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=audit,
        handlers=DaemonActionHandlers(run_system_repair=failing_handler),
    )

    async def run() -> None:
        with pytest.raises(RuntimeError, match="apt lock busy"):
            await service.run_system_repair(":1.9", "apt-fix-broken", dry_run=False)

    asyncio.run(run())
    records = audit.read_recent()
    assert len(records) == 1
    assert records[0]["status"] == "failed"
    assert "apt lock busy" in records[0]["details"]["error"]


def test_dry_run_default_behavior_and_unregistered_handler(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    authorizer = _make_authorizer(authorized=True)
    service = UniKitDaemonService(authorizer=authorizer, audit_logger=audit)

    async def run() -> None:
        dry_res = await service.apply_global_dns(":1.5", "quad9", dry_run=True)
        assert dry_res.ok is True
        assert dry_res.dry_run is True

        with pytest.raises(NotImplementedError):
            await service.apply_global_dns(":1.5", "quad9", dry_run=False)

    asyncio.run(run())
    records = audit.read_recent()
    assert [(r["status"], r["dry_run"]) for r in records] == [
        ("completed", True),
        ("failed", False),
    ]


# --- C. DBusDaemonServer Dispatcher & PrivilegedDaemonClient ---


def test_dbus_dispatcher_routes_method_call_with_sender_and_introspect(tmp_path: Path) -> None:
    bus = _InMemoryDBus(client_sender=":1.88")
    authorizer = _make_authorizer(authorized=True)
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
    )
    server = DBusDaemonServer(bus=bus, service=service)
    server.attach()

    async def run() -> None:
        # Non-METHOD_CALL messages (e.g. PolicyKit METHOD_RETURN) must pass through untouched.
        polkit_return = _polkit_reply(authorized=True)
        assert server._on_message(polkit_return) is None

        # Introspect returns XML containing all org.unikit.Daemon methods.
        introspect_msg = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTROSPECTABLE_INTERFACE,
            member="Introspect",
            sender=":1.88",
            serial=10,
        )
        introspect_reply = await server.handle_message(introspect_msg)
        assert introspect_reply.message_type == MessageType.METHOD_RETURN
        xml_text = introspect_reply.body[0]
        assert 'interface name="org.unikit.Daemon"' in xml_text
        assert 'method name="ManagePackages"' in xml_text
        assert 'method name="SetBatteryChargingMode"' in xml_text

        # Peer.Ping returns empty METHOD_RETURN.
        peer_msg = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=PEER_INTERFACE,
            member="Ping",
            sender=":1.88",
            serial=11,
        )
        peer_reply = await server.handle_message(peer_msg)
        assert peer_reply.message_type == MessageType.METHOD_RETURN
        assert peer_reply.body == []

        # Privileged method passes msg.sender to PolicyKit.
        call_msg = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTERFACE_NAME,
            member="CleanSystemTarget",
            signature="sb",
            body=["apt-cache", True],
            sender=":1.88",
            serial=12,
        )
        reply = await server.handle_message(call_msg)
        assert reply.message_type == MessageType.METHOD_RETURN
        parsed = DaemonActionResult.from_json(reply.body[0])
        assert parsed.ok is True
        assert parsed.dry_run is True

    asyncio.run(run())
    assert authorizer.require_authorization.call_args.args[0] == ":1.88"


def test_dbus_dispatcher_maps_errors_and_never_hangs_on_unexpected_exception(
    tmp_path: Path,
) -> None:
    bus = _InMemoryDBus(client_sender=":1.99")
    authorizer = _make_authorizer(authorized=True)
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
    )
    server = DBusDaemonServer(bus=bus, service=service)
    server.attach()

    async def run() -> None:
        # 1. InvalidArgs
        bad_args = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTERFACE_NAME,
            member="SetGpuDriver",
            signature="sb",
            body=["invalid-driver", True],
            sender=":1.99",
            serial=1,
        )
        reply_bad = await server.handle_message(bad_args)
        assert reply_bad.message_type == MessageType.ERROR
        assert reply_bad.error_name == DBUS_ERROR_INVALID_ARGS

        # 2. NotSupported (dry_run=False with no registered backend yet)
        unimpl = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTERFACE_NAME,
            member="SetGpuDriver",
            signature="sb",
            body=["nouveau", False],
            sender=":1.99",
            serial=2,
        )
        reply_unimpl = await server.handle_message(unimpl)
        assert reply_unimpl.message_type == MessageType.ERROR
        assert reply_unimpl.error_name == DBUS_ERROR_NOT_SUPPORTED

        # 3. UnknownMethod
        unknown = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTERFACE_NAME,
            member="RunArbitraryShell",
            sender=":1.99",
            serial=3,
        )
        reply_unknown = await server.handle_message(unknown)
        assert reply_unknown.message_type == MessageType.ERROR
        assert reply_unknown.error_name == DBUS_ERROR_UNKNOWN_METHOD

        # 4. AccessDenied
        denied_service = UniKitDaemonService(
            authorizer=_make_authorizer(authorized=False),
            audit_logger=AuditLogger(log_path=tmp_path / "audit-denied.jsonl"),
        )
        denied_server = DBusDaemonServer(bus=bus, service=denied_service)
        denied_reply = await denied_server.handle_message(unimpl)
        assert denied_reply.message_type == MessageType.ERROR
        assert denied_reply.error_name == DBUS_ERROR_ACCESS_DENIED

        # 5. Unexpected BaseException inside handle_message still sends an error reply (no hang).
        crashing_server = DBusDaemonServer(bus=bus, service=service)
        crashing_server.handle_message = AsyncMock(side_effect=asyncio.CancelledError("aborted"))  # type: ignore[method-assign]
        bus.handlers = [crashing_server._on_message]
        reply_crash = await bus.call(
            Message(
                destination=BUS_NAME,
                path=OBJECT_PATH,
                interface=INTERFACE_NAME,
                member="Ping",
            )
        )
        assert reply_crash.message_type == MessageType.ERROR
        assert reply_crash.error_name == DBUS_ERROR_FAILED

    asyncio.run(run())


def test_dbus_client_round_trip_with_mock_bus_and_cancellation(tmp_path: Path) -> None:
    bus = _InMemoryDBus(client_sender=":1.77")
    authorizer = _make_authorizer(authorized=True)
    battery_handler = AsyncMock(
        return_value=DaemonActionResult(
            ok=True,
            action="daemon.set_battery_charging_mode",
            message="Conservation mode enabled.",
            details={"mode": "conservation", "persist": True},
        )
    )
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        handlers=DaemonActionHandlers(set_battery_charging_mode=battery_handler),
    )
    server = DBusDaemonServer(bus=bus, service=service)
    server.attach()

    async def run() -> None:
        async with PrivilegedDaemonClient(bus=bus) as client:
            assert await client.ping() is True
            assert await client.get_version() == __version__

            pkg_res = await client.manage_packages("remove", ["vlc"], dry_run=True)
            assert pkg_res.ok is True
            assert pkg_res.dry_run is True

            bat_res = await client.set_battery_charging_mode("conservation", persist=True)
            assert bat_res.ok is True
            assert bat_res.details["mode"] == "conservation"

            dns_res = await client.apply_global_dns("cloudflare", dry_run=True)
            assert dns_res.ok is True
            assert dns_res.dry_run is True

            # Validation error maps cleanly to ClientValidationError.
            with pytest.raises(ClientValidationError):
                await client.apply_global_dns("evil-dns", dry_run=True)

            # Unregistered handler maps cleanly to DaemonNotSupportedError.
            with pytest.raises(DaemonNotSupportedError):
                await client.apply_global_dns("cloudflare", dry_run=False)

            # Cancelled token aborts before touching the bus.
            token = CancellationToken()
            token.cancel()
            with pytest.raises(asyncio.CancelledError):
                await client.ping(token=token)

        # Denied PolicyKit call maps cleanly to DaemonAccessDeniedError.
        denied_bus = _InMemoryDBus(client_sender=":1.78")
        denied_server = DBusDaemonServer(
            bus=denied_bus,
            service=UniKitDaemonService(
                authorizer=_make_authorizer(authorized=False),
                audit_logger=AuditLogger(log_path=tmp_path / "audit-denied2.jsonl"),
            ),
        )
        denied_server.attach()
        async with PrivilegedDaemonClient(bus=denied_bus) as denied_client:
            with pytest.raises(DaemonAccessDeniedError):
                await denied_client.manage_packages("remove", ["vlc"], dry_run=True)

        # Bus transport failure maps to DaemonUnavailableError.
        broken_bus = _FakePolkitBus(error=OSError("system bus unreachable"))
        broken_client = PrivilegedDaemonClient(bus=broken_bus)
        with pytest.raises(DaemonUnavailableError):
            await broken_client.ping()

        # Malformed JSON reply maps to DaemonExecutionError.
        bad_json_reply = Message.new_method_return(
            Message(
                destination=BUS_NAME,
                path=OBJECT_PATH,
                interface=INTERFACE_NAME,
                member="ApplyGlobalDns",
                serial=1,
            ),
            "s",
            ["{not-json"],
        )
        bad_json_client = PrivilegedDaemonClient(bus=_FakePolkitBus(reply=bad_json_reply))
        with pytest.raises(DaemonExecutionError):
            await bad_json_client.apply_global_dns("cloudflare", dry_run=True)

    asyncio.run(run())


# --- D. Security Hardening Regression Tests (H1, H2, M1, M2, M3, L1, L2) ---


def test_security_h1_truncates_oversized_untrusted_input_in_audit_and_dbus_error(
    tmp_path: Path,
) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    service = UniKitDaemonService(
        authorizer=_make_authorizer(authorized=True),
        audit_logger=audit,
    )
    server = DBusDaemonServer(bus=_InMemoryDBus(), service=service)
    giant_payload = "\x01" * 50_000

    async def run() -> None:
        msg = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTERFACE_NAME,
            member="CleanSystemTarget",
            signature="sb",
            body=[giant_payload, True],
            sender=":1.50",
            serial=1,
        )
        reply = await server.handle_message(msg)
        assert reply.message_type == MessageType.ERROR
        assert reply.error_name == DBUS_ERROR_INVALID_ARGS
        assert len(reply.body[0]) <= MAX_DBUS_ERROR_LENGTH

    asyncio.run(run())
    records = audit.read_recent()
    assert len(records) == 1
    assert len(records[0]["target"]) <= MAX_PREVIEW_LENGTH
    assert len(records[0]["details"]["error"]) <= MAX_DBUS_ERROR_LENGTH


def test_security_h2_audit_write_failure_does_not_mask_errors_or_completed_mutations(
    tmp_path: Path,
) -> None:
    broken_audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    broken_audit.record = lambda _entry: (_ for _ in ()).throw(OSError("disk full"))  # type: ignore[method-assign]

    # 1. Completed mutation still succeeds even if audit sink fails.
    ok_handler = AsyncMock(
        return_value=DaemonActionResult(ok=True, action="daemon.set_power_profile", message="Done.")
    )
    service_ok = UniKitDaemonService(
        authorizer=_make_authorizer(authorized=True),
        audit_logger=broken_audit,
        handlers=DaemonActionHandlers(set_power_profile=ok_handler),
    )

    # 2. AuthorizationError is not masked by OSError from audit sink.
    service_denied = UniKitDaemonService(
        authorizer=_make_authorizer(authorized=False),
        audit_logger=broken_audit,
    )

    async def run() -> None:
        res = await service_ok.set_power_profile(":1.42", "balanced")
        assert res.ok is True
        with pytest.raises(AuthorizationError):
            await service_denied.set_power_profile(":1.42", "balanced")

    asyncio.run(run())


def test_security_m1_rejects_trailing_newlines_in_package_names_and_senders() -> None:
    with pytest.raises(DaemonValidationError):
        validate_package_name("vlc\n")
    with pytest.raises(ValueError):
        validate_bus_sender(":1.42\n")


def test_security_m2_bounds_concurrency_serializes_mutations_and_times_out_polkit(
    tmp_path: Path,
) -> None:
    # 1. Polkit timeout fails closed.
    class _SlowBus:
        async def call(self, _msg: Message) -> Any:
            await asyncio.sleep(1.0)
            return _polkit_reply(authorized=True)

    # 2. Concurrent mutations are serialized by _mutation_lock.
    in_flight = 0
    max_observed = 0

    async def slow_profile_handler(profile: str) -> DaemonActionResult:
        nonlocal in_flight, max_observed
        in_flight += 1
        max_observed = max(max_observed, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1
        return DaemonActionResult(ok=True, action="daemon.set_power_profile", message=profile)

    service = UniKitDaemonService(
        authorizer=_make_authorizer(authorized=True),
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        handlers=DaemonActionHandlers(set_power_profile=slow_profile_handler),
    )

    # 3. DBusDaemonServer enforces max_concurrent_requests with LimitsExceeded.
    bus = _InMemoryDBus()
    server = DBusDaemonServer(bus=bus, service=service, max_concurrent_requests=1)

    async def run() -> None:
        authorizer = PolicyKitAuthorizer(bus=_SlowBus(), timeout_seconds=0.01)
        assert await authorizer.check_authorization(":1.42", ACTION_PACKAGES) is False

        await asyncio.gather(
            service.set_power_profile(":1.1", "balanced"),
            service.set_power_profile(":1.2", "performance"),
        )
        assert max_observed == 1

        # Saturate server pending task slot and confirm immediate LimitsExceeded reply.
        blocker = asyncio.Event()
        dummy_task = asyncio.create_task(blocker.wait())
        server._pending_tasks.add(dummy_task)
        try:
            msg = Message(
                destination=BUS_NAME,
                path=OBJECT_PATH,
                interface=INTERFACE_NAME,
                member="Ping",
                sender=":1.3",
                serial=99,
            )
            immediate_reply = server._on_message(msg)
            assert isinstance(immediate_reply, Message)
            assert immediate_reply.message_type == MessageType.ERROR
            assert immediate_reply.error_name == DBUS_ERROR_LIMITS_EXCEEDED
        finally:
            blocker.set()
            await dummy_task
            server._pending_tasks.discard(dummy_task)

    asyncio.run(run())


def test_security_m3_audits_ok_false_cancelled_and_wrong_arity_calls(tmp_path: Path) -> None:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    authorizer = _make_authorizer(authorized=True)
    failing_result_handler = AsyncMock(
        return_value=DaemonActionResult(
            ok=False,
            action="daemon.clean_system_target",
            message="Cache directory busy.",
        )
    )
    cancelling_handler = AsyncMock(side_effect=asyncio.CancelledError("shutting down"))
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=audit,
        handlers=DaemonActionHandlers(
            clean_system_target=failing_result_handler,
            set_power_profile=cancelling_handler,
        ),
    )
    server = DBusDaemonServer(bus=_InMemoryDBus(), service=service)

    async def run() -> None:
        res = await service.clean_system_target(":1.10", "apt-cache", dry_run=False)
        assert res.ok is False

        with pytest.raises(asyncio.CancelledError):
            await service.set_power_profile(":1.10", "balanced")

        bad_arity_msg = Message(
            destination=BUS_NAME,
            path=OBJECT_PATH,
            interface=INTERFACE_NAME,
            member="CleanSystemTarget",
            signature="s",
            body=["apt-cache"],
            sender=":1.10",
            serial=7,
        )
        reply = await server.handle_message(bad_arity_msg)
        assert reply.error_name == DBUS_ERROR_INVALID_ARGS

    asyncio.run(run())
    statuses = [(r["action"], r["status"]) for r in audit.read_recent()]
    assert statuses == [
        ("daemon.clean_system_target", "failed"),
        ("daemon.set_power_profile", "cancelled"),
        ("daemon.CleanSystemTarget", "rejected"),
    ]


def test_security_l1_network_repairs_use_manage_network_polkit_action(tmp_path: Path) -> None:
    authorizer = _make_authorizer(authorized=True)
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
    )

    async def run() -> None:
        await service.run_system_repair(":1.20", "waydroid-ufw", dry_run=True)
        await service.run_system_repair(":1.20", "protonvpn-killswitch-fix", dry_run=True)
        await service.run_system_repair(":1.20", "flush-dns-cache", dry_run=True)
        await service.run_system_repair(":1.20", "dpkg-configure", dry_run=True)

    asyncio.run(run())
    actions = [call.args[1] for call in authorizer.require_authorization.call_args_list]
    assert actions == [ACTION_NETWORK, ACTION_NETWORK, ACTION_NETWORK, ACTION_REPAIR]


def test_security_l2_from_json_rejects_coerced_ok_and_non_dict_details() -> None:
    with pytest.raises(DaemonExecutionError, match="'ok'"):
        DaemonResponse.from_json('{"ok": "false", "action": "x", "message": "y"}')
    with pytest.raises(DaemonExecutionError, match="'details'"):
        DaemonResponse.from_json('{"ok": true, "action": "x", "message": "y", "details": null}')
    with pytest.raises(ValueError, match="'ok'"):
        DaemonActionResult.from_json('{"ok": "true", "action": "x", "message": "y"}')
    with pytest.raises(ValueError, match="'details'"):
        DaemonActionResult.from_json('{"ok": true, "action": "x", "message": "y", "details": []}')
