"""Tests for the split tunneling D-Bus interface.

Each test runs the interface on a throwaway dbus-daemon (no root needed) and
calls it like a client would. The daemon side uses CallerUidBus, which tells
the interface who the caller is, so the tests don't depend on the user running
them (CI runs them as root).
"""
import os
import shutil
import subprocess
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import pytest
from dbus_fast import DBusError, ErrorType, Message, MessageType
from dbus_fast.aio import MessageBus

from proton.vpn.core.settings import SplitTunnelingConfig, SplitTunnelingMode
from proton.vpn.daemon.split_tunneling import dbus_translator as translator
from proton.vpn.daemon.split_tunneling.apps.service import (
    AppBasedSplitTunnelingService as AppService
)
from proton.vpn.daemon.split_tunneling.client import SplitTunnelingDbusClient
from proton.vpn.daemon.split_tunneling.service import SplitTunnelingDbus
from proton.vpn.daemon.split_tunneling.split_tunneling import SplitTunnelingService

# Where the tests export the interface on the throwaway bus.
BUS_NAME = "me.proton.vpn.split_tunneling"
OBJECT_PATH = "/me/proton/vpn/split_tunneling"

USER = 1000
OTHER_USER = 1001
ROOT = 0
OTHER_USERS_CONFIG = SplitTunnelingConfig(mode=SplitTunnelingMode.INCLUDE)
NEW_CONFIG = SplitTunnelingConfig(mode=SplitTunnelingMode.EXCLUDE, app_paths=["/usr/bin/app"])


class CallerUidBus(MessageBus):
    """Daemon-side bus that answers GetConnectionUnixUser itself: every caller
    is `caller_uid`, or the lookup fails. With `caller_uid=None`, the real bus
    answers (the uid running the tests). Every other call goes to the real bus.
    """

    def __init__(self, *args, caller_uid=None, uid_lookup_fails=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.caller_uid = caller_uid
        self.uid_lookup_fails = uid_lookup_fails

    async def call(self, msg):
        if msg.member == "GetConnectionUnixUser":
            if self.uid_lookup_fails:
                return Message(
                    message_type=MessageType.ERROR, reply_serial=1,
                    error_name="org.freedesktop.DBus.Error.NameHasNoOwner",
                )
            if self.caller_uid is not None:
                return Message(
                    message_type=MessageType.METHOD_RETURN, reply_serial=1,
                    signature="u", body=[self.caller_uid],
                )
        return await super().call(msg)


@pytest.fixture
def bus_address():
    """Starts a throwaway dbus-daemon."""
    if not shutil.which("dbus-daemon"):
        pytest.skip("dbus-daemon not installed")
    daemon = subprocess.Popen(
        ["dbus-daemon", "--session", "--nofork", "--print-address=1"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        yield daemon.stdout.readline().strip()
    finally:
        daemon.terminate()
        daemon.wait()


@pytest.fixture
def st_service():
    return SplitTunnelingService(
        config_by_uid={OTHER_USER: OTHER_USERS_CONFIG},
        app_service=AsyncMock(spec=AppService)
    )


@asynccontextmanager
async def running_daemon(bus_address, st_service, caller_uid=USER, uid_lookup_fails=False):
    """Exports the interface like the daemon does and yields a client bus
    plus a proxy to the interface. The daemon sees every caller as
    `caller_uid` (None: the uid running the tests)."""
    daemon_bus = await CallerUidBus(
        bus_address=bus_address, caller_uid=caller_uid, uid_lookup_fails=uid_lookup_fails
    ).connect()
    client_bus = await MessageBus(bus_address=bus_address).connect()
    try:
        interface = SplitTunnelingDbus(daemon_bus, st_service)
        await daemon_bus.request_name(BUS_NAME)
        daemon_bus.export(OBJECT_PATH, interface)
        introspection = await client_bus.introspect(BUS_NAME, OBJECT_PATH)
        proxy = client_bus.get_proxy_object(BUS_NAME, OBJECT_PATH, introspection)
        yield client_bus, proxy.get_interface(interface.name)
    finally:
        client_bus.disconnect()
        daemon_bus.disconnect()


def _dbus_config(config=NEW_CONFIG):
    return translator.to_dbus_dict(config)


def _assert_same_config(actual, expected):
    # SplitTunnelingConfig has no __eq__: compare what goes over D-Bus.
    assert actual is not None
    assert translator.to_dbus_dict(actual) == translator.to_dbus_dict(expected)


async def _assert_access_denied(call):
    with pytest.raises(DBusError) as excinfo:
        await call
    assert excinfo.value.type == ErrorType.ACCESS_DENIED.value


@pytest.mark.asyncio
async def test_user_can_set_get_and_clear_own_config(bus_address, st_service):
    async with running_daemon(bus_address, st_service) as (_, split_tunneling):
        await split_tunneling.call_set_config(USER, _dbus_config())
        _assert_same_config(st_service.get_config(USER), NEW_CONFIG)

        dbus_config = await split_tunneling.call_get_config(USER)
        _assert_same_config(translator.from_dbus_dict(dbus_config), NEW_CONFIG)

        await split_tunneling.call_clear_config(USER)
        assert st_service.get_config(USER) is None


@pytest.mark.asyncio
async def test_real_caller_uid_is_used(bus_address, st_service):
    # The bus's real answer: whoever runs the tests can use their own config.
    me = os.getuid()
    async with running_daemon(bus_address, st_service, caller_uid=None) as (_, split_tunneling):
        await split_tunneling.call_set_config(me, _dbus_config())
        dbus_config = await split_tunneling.call_get_config(me)

    _assert_same_config(translator.from_dbus_dict(dbus_config), NEW_CONFIG)


@pytest.mark.asyncio
async def test_user_cannot_read_other_users_config(bus_address, st_service):
    async with running_daemon(bus_address, st_service) as (_, split_tunneling):
        await _assert_access_denied(split_tunneling.call_get_config(OTHER_USER))


@pytest.mark.asyncio
async def test_user_cannot_change_other_users_config(bus_address, st_service):
    async with running_daemon(bus_address, st_service) as (_, split_tunneling):
        await _assert_access_denied(split_tunneling.call_set_config(OTHER_USER, _dbus_config()))
        await _assert_access_denied(split_tunneling.call_clear_config(OTHER_USER))

    _assert_same_config(st_service.get_config(OTHER_USER), OTHER_USERS_CONFIG)


@pytest.mark.asyncio
async def test_root_can_manage_any_users_config(bus_address, st_service):
    async with running_daemon(bus_address, st_service, caller_uid=ROOT) as (_, split_tunneling):
        dbus_config = await split_tunneling.call_get_config(OTHER_USER)
        _assert_same_config(translator.from_dbus_dict(dbus_config), OTHER_USERS_CONFIG)

        await split_tunneling.call_set_config(OTHER_USER, _dbus_config())
        _assert_same_config(st_service.get_config(OTHER_USER), NEW_CONFIG)

        await split_tunneling.call_clear_config(OTHER_USER)
        assert st_service.get_config(OTHER_USER) is None


@pytest.mark.asyncio
async def test_get_all_configs_is_denied_to_users(bus_address, st_service):
    async with running_daemon(bus_address, st_service) as (_, split_tunneling):
        await _assert_access_denied(split_tunneling.call_get_all_configs())


@pytest.mark.asyncio
async def test_get_all_configs_is_allowed_to_root(bus_address, st_service):
    async with running_daemon(bus_address, st_service, caller_uid=ROOT) as (_, split_tunneling):
        all_configs = await split_tunneling.call_get_all_configs()

    assert [uid for uid, _ in all_configs] == [OTHER_USER]
    _assert_same_config(translator.from_dbus_dict(all_configs[0][1]), OTHER_USERS_CONFIG)


@pytest.mark.asyncio
async def test_access_is_denied_when_caller_uid_cannot_be_resolved(bus_address, st_service):
    async with running_daemon(
        bus_address, st_service, uid_lookup_fails=True
    ) as (_, split_tunneling):
        await _assert_access_denied(split_tunneling.call_get_config(USER))


def _get_config_without_interface(uid):
    return Message(
        destination=BUS_NAME, path=OBJECT_PATH,
        member="GetConfig", signature="q", body=[uid],
    )


@pytest.mark.asyncio
async def test_call_without_interface_is_handled(bus_address, st_service):
    # D-Bus lets callers omit the interface, and dbus_fast still dispatches
    # such calls by method name, so they must go through the same check.
    await st_service.set_config(USER, NEW_CONFIG)

    async with running_daemon(bus_address, st_service) as (client_bus, _):
        own = await client_bus.call(_get_config_without_interface(USER))
        other = await client_bus.call(_get_config_without_interface(OTHER_USER))

    # Only the message handler can return a config: the stub always denies.
    assert own.message_type == MessageType.METHOD_RETURN, own.error_name
    _assert_same_config(translator.from_dbus_dict(own.body[0]), NEW_CONFIG)
    assert other.error_name == ErrorType.ACCESS_DENIED.value


@pytest.mark.asyncio
async def test_signal_named_like_a_method_is_ignored(bus_address, st_service):
    await st_service.set_config(USER, NEW_CONFIG)

    async with running_daemon(bus_address, st_service) as (client_bus, split_tunneling):
        await client_bus.send(Message(
            message_type=MessageType.SIGNAL, destination=BUS_NAME, path=OBJECT_PATH,
            interface=split_tunneling.introspection.name,
            member="ClearConfig", signature="q", body=[USER],
        ))
        # Messages are processed in order, so the signal has been handled
        # by the time this call is answered.
        dbus_config = await split_tunneling.call_get_config(USER)

    _assert_same_config(translator.from_dbus_dict(dbus_config), NEW_CONFIG)


@pytest.mark.asyncio
async def test_existing_client_still_works(bus_address, st_service):
    async with running_daemon(bus_address, st_service) as (_, split_tunneling):
        client = SplitTunnelingDbusClient(uid=USER, interface=split_tunneling)

        await client.set_config(NEW_CONFIG)
        _assert_same_config(await client.get_config(), NEW_CONFIG)
        await split_tunneling.call_log_status()
