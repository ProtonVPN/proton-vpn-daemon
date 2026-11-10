#!/usr/bin/env python3
"""
Copyright (c) 2025 Proton AG

This file is part of Proton VPN.

Proton VPN is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Proton VPN is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from dbus_fast.aio import MessageBus
from dbus_fast.service import ServiceInterface, method
from dbus_fast import BusType, DBusError, ErrorType, Message, MessageType

from proton.vpn import logging
from proton.vpn.core.settings import SplitTunnelingConfig
from proton.vpn.daemon.split_tunneling import dbus_translator as translator
from proton.vpn.daemon.split_tunneling.split_tunneling import SplitTunnelingService

logger = logging.getLogger(__name__)


@dataclass
class UserConfig:
    """Associates `SplitTunnelingConfig` object to uid
    """
    uid: int
    config: SplitTunnelingConfig


class SplitTunnelingDbus(ServiceInterface):
    """Split tunneling dbus interface.

    This class defines the interface that is accessible via dbus.

    dbus_fast doesn't pass the incoming message to exported methods, so they
    can't tell who is calling. Instead, a message handler answers the
    methods that act on a user's config: it gets the whole message, checks
    the caller's uid with the bus and replies itself. The exported methods
    with the same names only declare the interface (for introspection) and
    deny any call that reaches them.

    Args:
        ServiceInterface (str): The name of the dbus service.
    """

    def __init__(
        self, bus: MessageBus, service: SplitTunnelingService | None = None
    ):
        super().__init__("me.proton.vpn.split_tunneling")
        self._bus = bus
        self._service = service or SplitTunnelingService()
        self._tasks: set[asyncio.Task] = set()
        # member -> (in signature, implementation). Methods without a uid
        # argument can only be called by root.
        self._uid_methods = {
            "SetConfig": ("qa{sv}", self._set_config),
            "GetConfig": ("q", self._get_config),
            "ClearConfig": ("q", self._clear_config),
            "GetAllConfigs": ("", self._get_all_configs),
        }
        bus.add_message_handler(self._handle_message)

    def _handle_message(self, msg: Message) -> bool:
        """Claims calls to the uid-scoped methods.

        Runs for every message the bus connection receives (including replies
        and signals), so it only claims method calls with the name and
        signature of a uid-scoped method. The object path and interface
        aren't checked: this is the only object exported on the connection,
        and callers may omit the interface.

        Returns:
            True if the call is handled here, so dbus_fast doesn't dispatch
            it. False otherwise.
        """
        uid_method = self._uid_methods.get(msg.member)
        if (
            msg.message_type != MessageType.METHOD_CALL
            or uid_method is None
            or msg.signature != uid_method[0]
        ):
            return False

        # The message is passed to the task, so the reply can't be mixed up
        # with another call.
        task = asyncio.ensure_future(self._reply(msg, uid_method[1]))
        self._tasks.add(task)  # keep a reference until it's done
        task.add_done_callback(self._tasks.discard)
        return True

    async def _reply(
        self, msg: Message, implementation: Callable[..., Awaitable[tuple[str, list]]]
    ):
        """Checks the caller, runs `implementation` with the call's arguments
        and replies with its result."""
        try:
            uid = msg.body[0] if msg.body else 0
            caller_uid = await self._get_caller_uid(msg.sender)
            if caller_uid not in (0, uid):  # root can manage any user's config
                reason = f"uid argument is {uid}" if msg.body else "only root can call it"
                logger.warning(
                    "Access denied to %s for caller %s with uid %s: %s",
                    msg.member, msg.sender, caller_uid, reason
                )
                raise DBusError(
                    ErrorType.ACCESS_DENIED, f"Access denied to {msg.member}: {reason}"
                )
            signature, body = await implementation(*msg.body)
            self._bus.send(Message.new_method_return(msg, signature, body))
        except DBusError as excp:
            self._bus.send(Message.new_error(msg, excp.type, excp.text))
        except Exception as excp:  # pylint: disable=broad-except
            logger.exception("Error handling %s", msg.member)
            self._bus.send(Message.new_error(msg, ErrorType.FAILED, str(excp)))

    async def _get_caller_uid(self, sender: str | None) -> int:
        """Returns the uid of the process owning the `sender` connection.

        Raises:
            DBusError: if the uid can't be resolved.
        """
        if not sender:
            raise DBusError(ErrorType.ACCESS_DENIED, "Unknown caller")

        reply = await self._bus.call(Message(
            destination="org.freedesktop.DBus",
            path="/org/freedesktop/DBus",
            interface="org.freedesktop.DBus",
            member="GetConnectionUnixUser",
            signature="s",
            body=[sender],
        ))
        if reply.message_type == MessageType.ERROR:
            logger.warning(
                "Could not get the uid of %s: %s", sender, reply.error_name
            )
            raise DBusError(ErrorType.ACCESS_DENIED, "Unknown caller")

        return reply.body[0]

    async def _set_config(self, uid: int, config: dict):
        await self._service.set_config(uid, translator.from_dbus_dict(config))
        return "", []

    async def _get_config(self, uid: int):
        config = self._service.get_config(uid)
        return "a{sv}", [translator.to_dbus_dict(config) if config else {}]

    async def _clear_config(self, uid: int):
        await self._service.clear_config(uid)
        return "", []

    async def _get_all_configs(self):
        return "a(qa{sv})", [[
            (uid, translator.to_dbus_dict(config))
            for uid, config in self._service.get_all_configs()
        ]]

    @method(name="SetConfig")
    async def set_config(self, uid: "q", config: "a{sv}"):  # type: ignore # noqa: F722,F821
        """Set split tunneling config

        Answered by `_handle_message`; this only declares the method.

        The reason that the `Variant` datatype is used as value for the dict,
        is because the `SplitTunnelingConfig` dict contains two types of data,
        for `mode` is a string and for `app_paths` and `ip_ranges` are
        an array of strings, so `Variant` allows us to pass different
        datatypes for the value.

        To pass values to this method, the structure should look like this:
        ```
            1000,
            {
                "mode": Variant('s', "exclude"),
                "app_paths": Variant('as', ['/snap/firefox']),
                "ip_ranges": Variant('as', ['192.168.1.1'])
            }
        ```
        If you're testing via D-Feet,
        prefix variants with `GLib.`, ie:
        ```
            1000,
            {
                "mode": GLib.Variant('s', "exclude"),
                "app_paths": GLib.Variant('as', ['/snap/firefox']),
                "ip_ranges": GLib.Variant('as', ['192.168.1.1'])
            }
        ```

        Args:
            SplitTunnelingConfig: A dict object that
            follows the dbus format as follows:
                `a`: means it's an array
                `{}`: when prefixed `a` it transforms into a dict
                `s`: key is a string
                `v`: value is a `Variant`
            uid: `q` is a uint16, which must match the caller's uid
                (root can pass any uid)
        """
        raise DBusError(ErrorType.ACCESS_DENIED, "Access denied")

    @method(name="GetConfig")
    async def get_config(self, uid: "q") -> "a{sv}":  # type: ignore # noqa: F722,F821
        """Returns configuration for specified uid.

        Answered by `_handle_message`; this only declares the method.

        Since we can not return different types of data, we return
        an array with empty data in case no matching value is found.

        Args:
            uid: `q` is a uint16, which must match the caller's uid
                (root can pass any uid)

        Returns:
            a{sv}: An array containing the information
                `a`: means it's an array
                `{}`: when prefixed `a` it transforms into a dict
                `s`: key is a string
                `v`: value is a `Variant`

            It can also return an array with empty values.
        """
        raise DBusError(ErrorType.ACCESS_DENIED, "Access denied")

    @method(name="ClearConfig")
    async def clear_config(self, uid: "q"):  # noqa: F821
        """Clears the config for specified uid.

        Answered by `_handle_message`; this only declares the method.

        Args:
            uid (uint16): uid of the user, which must match the caller's uid
                (root can pass any uid)
        """
        raise DBusError(ErrorType.ACCESS_DENIED, "Access denied")

    @method(name="LogStatus")
    def log_status(self):
        """Logs the service status."""
        self._service.log_status()

    @method(name="GetAllConfigs")
    async def get_all_configs(self) -> "a(qa{sv})":  # type: ignore # noqa: F722
        """Returns all stored configs. Only root can call it.

        Answered by `_handle_message`; this only declares the method.

        Returns:
            list[dict[str, Variant]]: all stored configs
        """
        raise DBusError(ErrorType.ACCESS_DENIED, "Access denied")


async def init_split_tunneling_daemon():
    """Main method that configures the bus.
    """
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    _ = await bus.request_name('me.proton.vpn.split_tunneling')
    bus.export('/me/proton/vpn/split_tunneling', SplitTunnelingDbus(bus))
