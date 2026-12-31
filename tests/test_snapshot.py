"""Data block snapshots and start values: TIA Portal's requests, malformed replies and both clients on the emulator."""

import asyncio
import dataclasses
import os
from collections.abc import Callable, Generator
from typing import Any
from unittest.mock import patch

import pytest

from s7commplus import AsyncClient, Client, DataBlockSnapshot, S7ProtocolError, S7ReturnValueError, S7TimeoutError, Server
from s7commplus.protocol import FunctionCode, Ids
from s7commplus.snapshot import (
    begin_load_payload,
    end_load_payload,
    layout_payloads,
    layout_from_replies,
    part_from_reply,
    part_payload,
    part_size_from_reply,
    part_size_payload,
    part_write_payloads,
)
from s7commplus.v1_session_key.keys import KeyFamily
from tests.test_emulator_reply_integrity_id import CHALLENGE, FINGERPRINTS, SESSION_KEY
from tests.test_s7_tls import _generate_self_signed_cert

QUALIFIER = "000004e88969001200000000896a001300896b00040000"
RETAIN = bytes(range(1, 7))
VOLATILE = bytes(range(0x80, 0x8C))


# TIA Portal V21 with DB 8 of a CPU 1512SP F-1 PN FW V1.8.4, session 0x3D7 (2026-12-30), without the IntegrityId.
@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (part_size_payload(8, 3), "8a0e00082004039376038fffffff79" + QUALIFIER + "0001" + "00000000"),
        (part_payload(8, Ids.DB_VALUE_ACTUAL, 4), "8a0e0008200402937604" + QUALIFIER + "0001" + "00000000"),
        (layout_payloads(8)[1], "8a0e0008200402937606" + QUALIFIER + "0001" + "00000000"),
        (begin_load_payload(0x3D7), "000003d7018e35000100" + QUALIFIER + "00" + "00000000"),
        (end_load_payload(0x3D7), "000003d7018e350000" + QUALIFIER + "00" + "00000000"),
        (
            part_write_payloads(DataBlockSnapshot(8, 0, 0, b"", b"", b""), 900, 60)[3],
            "8a0e0008200402937603" + QUALIFIER + "0001" + "00140000" + "00000000",
        ),
    ],
)
def test_requests_are_those_of_tia(payload: bytes, expected: str) -> None:
    assert payload.hex() == expected


def test_replies() -> None:
    # the layout of the replies in the same capture, with other values
    assert part_from_reply(bytes.fromhex("0000001400030a0b0c5900000000"), 8, 4) == b"\x0a\x0b\x0c"
    assert part_from_reply(bytes.fromhex("0000001400005900000000"), 8, 3) == b""
    assert part_size_from_reply(bytes.fromhex("0000000481785b00000000"), 8, 4) == 248
    type_info = bytes.fromhex("00000012920000080f00000000")
    stamp = bytes.fromhex("0000000581006300000000")
    assert layout_from_replies(type_info, stamp, 8) == (0x92000008, 128)


@pytest.mark.parametrize(
    "reply",
    [
        "",
        "00",
        "0000",
        "000000",
        "00000014",
        "0000001400",
        "0000001400030a0b",
        "0000000401",
        "0001001400010a",
        "0000101400010a",
        "ff",
    ],
)
def test_malformed_replies(reply: str) -> None:
    with pytest.raises(S7ProtocolError, match="Read of the retain values of DB8"):
        part_from_reply(bytes.fromhex(reply), 8, 4)


def test_a_refused_read_names_the_values() -> None:
    # the refusal of a CPU 1511-1 PN FW V2.9.9 for the address [2550, 2]
    with pytest.raises(S7ReturnValueError, match="Read of the volatile values of DB8"):
        part_from_reply(bytes.fromhex("c08c95b08089c5fffd0000004400000000"), 8, 5)


# -- The clients and the emulator --


@pytest.fixture(params=["v1", "v2-tls", "family-00", "family-01"])
def server(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Generator[tuple[Server, dict[str, Any]], None, None]:
    options: dict[str, Any] = {}
    start: dict[str, Any] = {}
    if request.param.startswith("family"):
        from s7commplus.v1_session_key import handshake, legitimation

        # The emulator does not own Siemens' private key: fix the negotiated key.
        monkeypatch.setattr(handshake, "authenticate_real_plc", lambda *args: (bytes(180), SESSION_KEY))
        monkeypatch.setattr(legitimation, "solve_legitimate_challenge_real_plc", lambda *args: bytes(248))
        family = KeyFamily.S7_1500 if request.param == "family-00" else KeyFamily.S7_1200
        srv = Server(public_key_fingerprint=FINGERPRINTS[family], session_challenge=CHALLENGE, session_key=SESSION_KEY)
    else:
        srv = Server()
    cert = _generate_self_signed_cert() if request.param == "v2-tls" else ()
    if cert:
        start = {"use_tls": True, "tls_cert": cert[0], "tls_key": cert[1]}
        options = {"use_tls": True, "tls_ca": cert[0]}
    optimized = srv.register_raw_db(8, bytearray(RETAIN + VOLATILE))
    optimized.name = "Recipe"
    optimized.retain_size = len(RETAIN)
    srv.register_raw_db(11, bytearray(b"\x01\x02\x03\x04")).start_values = b"\x0a\x0b\x0c\x0d"
    srv.start(port=0, **start)
    yield srv, {"port": srv.port, **options}
    srv.stop()
    for path in cert:
        os.unlink(path)


def _data(server: Server, number: int) -> bytes:
    db = server.get_db(number)
    assert db is not None
    return bytes(db.data)


def test_sync_client(server: tuple[Server, dict[str, Any]]) -> None:
    emulator, options = server
    with Client() as client:
        client.connect("127.0.0.1", session_role=1, **options)
        snapshot = client.take_snapshot(8)
        assert (snapshot.classic, snapshot.retain, snapshot.volatile) == (b"", RETAIN, VOLATILE)
        client.db_write(8, 0, bytes(18))
        assert _data(emulator, 8) == bytes(18)
        client.load_snapshot(DataBlockSnapshot(**dataclasses.asdict(snapshot)))
        assert _data(emulator, 8) == RETAIN + VOLATILE
        client.reset_to_start_values(8)
        assert _data(emulator, 8) == bytes(18)
        assert client.take_snapshot(11).classic == b"\x01\x02\x03\x04"
        client.reset_to_start_values(11)
        assert _data(emulator, 11) == b"\x0a\x0b\x0c\x0d"
        # the session goes on
        assert client.db_read(11, 0, 2) == b"\x0a\x0b"


def test_async_client(server: tuple[Server, dict[str, Any]]) -> None:
    emulator, options = server

    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", session_role=1, **options)
            snapshot = await client.take_snapshot(8)
            assert (snapshot.classic, snapshot.retain, snapshot.volatile) == (b"", RETAIN, VOLATILE)
            await client.db_write(8, 0, bytes(18))
            await client.load_snapshot(snapshot)
            assert _data(emulator, 8) == RETAIN + VOLATILE
            await client.reset_to_start_values(11)
            assert _data(emulator, 11) == b"\x0a\x0b\x0c\x0d"

    asyncio.run(run())


@pytest.fixture()
def plain() -> Generator[tuple[Server, Client], None, None]:
    srv = Server()
    db = srv.register_raw_db(8, bytearray(RETAIN + VOLATILE))
    db.name, db.retain_size = "Recipe", len(RETAIN)
    srv.start(port=0)
    client = Client()
    client.connect("127.0.0.1", port=srv.port, session_role=1)
    yield srv, client
    client.disconnect()
    srv.stop()


def _functions(client: Client, action: Callable[[], object]) -> list[int]:
    """The function codes of the requests that `action` sends, whether or not it raises."""
    connection = client._connection
    assert connection is not None
    with patch.object(connection, "send_request", wraps=connection.send_request) as send:
        try:
            action()
        finally:
            sent = [call.args[0] for call in send.call_args_list]
            client.__dict__["sent"] = sent
    return sent


def test_a_block_is_found_by_name(plain: tuple[Server, Client]) -> None:
    client = plain[1]
    assert client.take_snapshot("Recipe") == client.take_snapshot(8)
    client.reset_to_start_values("Recipe")
    assert _data(plain[0], 8) == bytes(18)
    with pytest.raises(KeyError):
        client.take_snapshot("Missing")
    with pytest.raises(ValueError):
        client.reset_to_start_values(0)
    with pytest.raises(S7ReturnValueError):
        client.take_snapshot(9)


@pytest.mark.parametrize("role", [None, 2])
def test_a_load_without_the_engineering_role_writes_nothing(plain: tuple[Server, Client], role: int | None) -> None:
    emulator = plain[0]
    with Client() as client:
        client.connect("127.0.0.1", port=emulator.port, session_role=role)
        with pytest.raises(S7ReturnValueError, match="SERVICE_NOT_ALLOWED") as raised:
            _functions(client, lambda: client.reset_to_start_values(8))
        assert "session_role=1" in raised.value.__notes__[0]
        assert FunctionCode.SET_VAR_SUBSTREAMED not in client.__dict__["sent"]

    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=emulator.port, session_role=role)
            with pytest.raises(S7ReturnValueError, match="SERVICE_NOT_ALLOWED") as raised:
                await client.reset_to_start_values(8)
            assert "session_role=1" in raised.value.__notes__[0]

    asyncio.run(run())
    assert _data(emulator, 8) == RETAIN + VOLATILE


def test_a_load_is_bracketed_and_checked_before_it_writes(plain: tuple[Server, Client]) -> None:
    client = plain[1]
    snapshot = client.take_snapshot(8)
    read, write, bracket = FunctionCode.GET_VAR_SUBSTREAMED, FunctionCode.SET_VAR_SUBSTREAMED, FunctionCode.SET_VARIABLE
    assert _functions(client, lambda: client.load_snapshot(snapshot)) == [bracket, *[read] * 5, *[write] * 3, bracket]


@pytest.mark.parametrize("change", [{"layout_stamp": 1}, {"type_info_rid": 1}, {"retain": b"\x00"}, {"classic": b"\x00"}])
def test_a_changed_layout_writes_nothing(plain: tuple[Server, Client], change: dict[str, Any]) -> None:
    emulator, client = plain
    snapshot = dataclasses.replace(client.take_snapshot(8), **change)
    client.db_write(8, 0, bytes(18))
    with pytest.raises(ValueError, match="nothing was written"):
        _functions(client, lambda: client.load_snapshot(snapshot))
    sent = client.__dict__["sent"]
    assert FunctionCode.SET_VAR_SUBSTREAMED not in sent
    assert (sent[0], sent[-1]) == (FunctionCode.SET_VARIABLE, FunctionCode.SET_VARIABLE)
    assert _data(emulator, 8) == bytes(18)


def test_a_block_too_large_for_one_request_sends_nothing(plain: tuple[Server, Client]) -> None:
    emulator, client = plain
    emulator.register_raw_db(20, bytearray(2000))
    snapshot = client.take_snapshot(20)
    assert len(snapshot.classic) == 2000
    with pytest.raises(ValueError, match="2000 bytes of classic values of DB20"):
        _functions(client, lambda: client.load_snapshot(snapshot))
    assert client.__dict__["sent"] == []
    client.max_request_bytes = 0
    client.load_snapshot(snapshot)


def test_a_refused_write_ends_the_load(plain: tuple[Server, Client]) -> None:
    emulator, client = plain
    snapshot = client.take_snapshot(8)
    db = emulator.get_db(8)
    assert db is not None
    db.read_only = True
    with pytest.raises(S7ReturnValueError, match="Write of the classic values of DB8") as raised:
        _functions(client, lambda: client.load_snapshot(snapshot))
    assert raised.value.__notes__ == ["The classic values of DB8 may have been written"]
    assert client.__dict__["sent"][-2:] == [FunctionCode.SET_VAR_SUBSTREAMED, FunctionCode.SET_VARIABLE]


def test_a_lost_reply_is_not_hidden_by_ending_the_load(plain: tuple[Server, Client]) -> None:
    client = plain[1]
    snapshot = client.take_snapshot(8)
    connection = client._connection
    assert connection is not None
    send = connection.send_request
    writes = 0

    def failing(function_code: int, *args: Any, **kwargs: Any) -> bytes:
        nonlocal writes
        if function_code == FunctionCode.SET_VAR_SUBSTREAMED:
            writes += 1
        if writes == 2:
            raise S7TimeoutError(f"no reply to 0x{function_code:X}")
        return send(function_code, *args, **kwargs)

    with patch.object(connection, "send_request", failing):
        with pytest.raises(S7TimeoutError, match="0x57C") as raised:
            client.load_snapshot(snapshot)
    assert raised.value.__notes__ == ["The classic and retain values of DB8 may have been written"]
    assert writes == 2
