"""The ServerSession.Role (attribute 299) a client asks for in CreateObject (#11).

Reported on a CPU 1214C (6ES7 214-1AG40-0XB0) FW V4.7: role 1 is refused while TIA Portal is
online, and keeps TIA Portal out while the client is connected; without the attribute both work.
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.async_connection import S7CommPlusAsyncConnection
from s7commplus.client import S7CommPlusClient
from s7commplus.connection import S7CommPlusConnection
from s7commplus.server import S7CommPlusServer


@pytest.fixture()
def emulator() -> Generator[tuple[S7CommPlusServer, int], None, None]:
    server = S7CommPlusServer()
    server.start(port=0)
    yield server, server.port
    server.stop()


HOSTNAME = bytes.fromhex("a3822a00150a") + b"s7commplus"  # attribute 298, the one before the role
CLIENT_RID = bytes.fromhex("a3822c001280c3c901")  # attribute 300, the one after it

ROLES = [
    (None, ""),
    (1, "a3822b000401"),
    (2, "a3822b000402"),
    (32, "a3822b000420"),
    (0xFFFFFFFF, "a3822b00048fffffff7f"),
]


@pytest.mark.parametrize(("role", "attribute"), ROLES)
def test_sync_create_object_carries_the_requested_role(role: int | None, attribute: str) -> None:
    frame = S7CommPlusConnection("127.0.0.1", session_role=role)._encode_create_object().frame
    assert HOSTNAME + bytes.fromhex(attribute) + CLIENT_RID in frame


@pytest.mark.parametrize(("role", "attribute"), ROLES)
def test_async_create_object_carries_the_requested_role(role: int | None, attribute: str) -> None:
    connection = S7CommPlusAsyncConnection()
    connection._requested_session_role = role
    assert HOSTNAME + bytes.fromhex(attribute) + CLIENT_RID in connection._encode_create_object().frame


@pytest.mark.parametrize("bad", [-1, 0x1_0000_0000, True, "1", 1.0])
def test_sync_client_rejects_a_bad_role_early(bad: Any) -> None:
    with pytest.raises(ValueError, match="session_role"):
        S7CommPlusClient().connect("192.0.2.1", session_role=bad)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [-1, 0x1_0000_0000, True, "1", 1.0])
async def test_async_client_rejects_a_bad_role_early(bad: Any) -> None:
    with pytest.raises(ValueError, match="session_role"):
        await S7CommPlusAsyncClient().connect("192.0.2.1", session_role=bad)


@pytest.mark.parametrize("role", [None, 32])
def test_sync_role_survives_a_reconnect(emulator: tuple[S7CommPlusServer, int], role: int | None) -> None:
    with S7CommPlusClient() as client:
        client.connect("127.0.0.1", port=emulator[1], session_role=role)
        client.reconnect()
        assert client._connection is not None and client._connection._requested_session_role == role
        assert client.connected


@pytest.mark.asyncio
@pytest.mark.parametrize("role", [None, 32])
async def test_async_role_survives_a_reconnect(emulator: tuple[S7CommPlusServer, int], role: int | None) -> None:
    async with S7CommPlusAsyncClient() as client:
        await client.connect("127.0.0.1", port=emulator[1], session_role=role)
        await client.reconnect()
        assert client._connection._requested_session_role == role
        assert client.connected
