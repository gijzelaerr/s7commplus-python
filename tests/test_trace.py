"""Trace jobs, saved trace measurements and block watches: layouts, malformed replies and both clients on the emulator."""

import asyncio
import datetime
import struct
from collections.abc import Generator
from dataclasses import replace

import pytest

from s7commplus import (
    AsyncClient,
    BlockWatchResult,
    Client,
    S7ReturnValueError,
    S7TimeoutError,
    Server,
    StoredTrace,
    Trace,
)
from s7commplus.trace import (
    create_trace_payload,
    create_watch_payload,
    create_watch_subscription_payload,
    encode_stored_traces,
    encode_traces,
    parse_stored_traces,
    parse_traces,
)

# What a CPU 1511-1 PN FW V2.9.9 without traces answers to an EXPLORE of RID 7 (lab, 2027-01-02)
NO_TRACES_1511 = "00000000012da10000000795163000a3816900150a5469734a6f62436f6e74a200000000"
CREATED = datetime.datetime(2027, 1, 2, 3, 4, 5, 678901, tzinfo=datetime.timezone.utc)
TRACE = Trace(0x70000001, "Motor", True, True, CREATED, 1000, b"req", b"trg", b"int", b"me", b"\x0c" + bytes(18), b"samples")
STORED = StoredTrace(0x71000002, "Motor", CREATED, None, 3, 1000, b"req", b"trg", b"int", b"res", b"samples")


def test_traces_of_a_real_plc_without_any() -> None:
    assert parse_traces(bytes.fromhex(NO_TRACES_1511)) == ()


def test_traces_round_trip() -> None:
    other = Trace(0x70000003, "", None, None, None, None, b"", b"", b"")
    assert parse_traces(encode_traces([TRACE, other])) == (TRACE, other)
    assert parse_stored_traces(encode_stored_traces([STORED])) == (STORED,)
    with pytest.raises(ValueError):
        parse_traces(encode_traces([TRACE])[:-20])
    with pytest.raises(ValueError):
        parse_stored_traces(encode_traces([TRACE]))  # another container


@pytest.mark.parametrize(
    "result, completed",
    [
        ("0c" + "00" * 15 + "010101", True),
        ("0c" + "00" * 15 + "010100", False),
        ("0b" + "00" * 15 + "010101", False),
        ("0c" + "00" * 15 + "0101", False),
        ("", False),
    ],
)
def test_completed(result: str, completed: bool) -> None:
    assert replace(TRACE, result=bytes.fromhex(result)).completed is completed


def test_block_watch_points() -> None:
    result = BlockWatchResult(1, 1, True, bytes.fromhex("80000003 00000002 00000000"))
    assert [result.rlo(offset) for offset in (0, 4, 8)] == [True, False, None]
    assert [result.executions(offset) for offset in (0, 4, 8)] == [3, 2, 0]
    for offset in (-1, 9):
        with pytest.raises(ValueError):
            result.rlo(offset)


def test_create_payloads() -> None:
    assert create_trace_payload("T", b"\x01", b"\x02", b"\x03", 300, b"\x04", permanent=False).hex() == (
        "00000007" "000400" "00000000" "a1000000d3" "bf4a" "20" "00"
        "a38169001501" "54" "a395050014000101" "a395060014000102" "a3bb5f0004822c" "a3bf4c0014000103"
        "a3bb600014000104" "a39501000100" "a2" "00000000"
    )  # fmt: skip
    assert create_watch_payload(0x3D7, "W", b"\x01", b"\x02").hex() == (
        "000003d7" "000400" "00000000" "a1000000d3" "9515" "0000"
        "a38169001501" "57" "a395050014000101" "a395060014000102" "a39503000100" "a2" "00000000"
    )  # fmt: skip
    subscription = create_watch_subscription_payload(0x701, 0x3D7, 0x70000001, "W")
    assert subscription.startswith(bytes.fromhex("00000701 000400 00000000 a17fffc001 8769 0000"))
    assert struct.pack(">I", 0x70000001) + bytes.fromhex("a2a200000000") == subscription[-10:]
    for bad in (
        (b"", b"x", b"x", 1),
        (b"x", b"", b"x", 1),
        (b"x", b"x", b"", 1),
        (b"x", b"x", b"x", -1),
        (b"x", b"x", b"x", 1 << 32),
    ):
        with pytest.raises(ValueError):
            create_trace_payload("T", *bad)
    with pytest.raises(ValueError):
        create_watch_payload(1, "W", b"x", b"")


@pytest.fixture()
def server() -> Generator[Server, None, None]:
    srv = Server()
    srv.stored_traces[STORED.object_id] = STORED
    srv.start(port=0)
    yield srv
    srv.stop()


def test_sync_client(server: Server) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.get_traces() == ()
        trace_id = client.create_trace("Motor", b"req", b"trg", b"int", 1000, enabled=False)
        (trace,) = client.get_traces()
        assert (trace.object_id, trace.name, trace.request, trace.enabled, trace.completed) == (
            trace_id,
            "Motor",
            b"req",
            False,
            False,
        )
        client.set_trace_enabled(trace_id, True)
        (trace,) = client.get_traces(with_results=True)
        assert trace.enabled and trace.completed and trace.samples == server.trace_samples
        with pytest.raises(KeyError):
            client.delete_trace(trace_id + 1)
        client.delete_trace(trace_id)
        assert client.get_traces() == ()

        assert client.get_stored_traces(with_results=True) == (STORED,)
        with pytest.raises(KeyError):
            client.delete_stored_trace(1)
        client.delete_stored_trace(STORED.object_id)
        assert client.get_stored_traces() == ()

        watch = client.create_block_watch("FB1", b"req", b"trg")
        for number in (1, 2, 3):
            result = client.receive_block_watch_result(watch, timeout=5)
            assert result == BlockWatchResult(watch, number, True, server.block_watch_data)
        client.delete_block_watch(watch)
        with pytest.raises(KeyError):
            client.receive_block_watch_result(watch)
        with pytest.raises(KeyError):
            client.delete_block_watch(watch)
        assert client.get_traces() == ()  # the session goes on


def test_block_watch_ends_with_the_session(server: Server) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        watch = client.create_block_watch("FB1", b"req", b"trg")
        client.reconnect()
        assert client.resubscribe().failed == {}
        with pytest.raises(KeyError):
            client.receive_block_watch_result(watch)


def test_refused_block_watch_is_removed(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        deleted = []
        delete = client._delete_job_object
        monkeypatch.setattr(client, "_delete_job_object", lambda rid, what: (deleted.append(rid), delete(rid, what)))

        def refuse(reference: int) -> None:
            raise S7ReturnValueError("refused", 1, b"")

        monkeypatch.setattr(client, "_add_block_watch_credit", refuse)
        with pytest.raises(S7ReturnValueError):
            client.create_block_watch("FB1", b"req", b"trg")
        assert len(deleted) == 2
        assert client._subscriptions.subscription_ids == ()


def test_async_client(server: Server) -> None:
    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=server.port)
            trace_id = await client.create_trace("Motor", b"req", b"trg", b"int", 1000)
            (trace,) = await client.get_traces(with_results=True)
            assert trace.object_id == trace_id and trace.completed
            await client.delete_trace(trace_id)
            await client.delete_stored_trace(STORED.object_id)
            assert await client.get_traces() == await client.get_stored_traces() == ()
            watch = await client.create_block_watch("FB1", b"req", b"trg")
            assert (await client.receive_block_watch_result(watch, timeout=5)).rlo(0) is True
            server.block_watch_data = b""
            await client.receive_block_watch_result(watch, timeout=5)
            await client.delete_block_watch(watch)
            with pytest.raises(KeyError):
                await client.receive_block_watch_result(watch)

    asyncio.run(run())


def test_block_watch_without_report_times_out(server: Server) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        watch = client.create_block_watch("FB1", b"req", b"trg")
        client._set_job_variable(client._block_watches[watch][0], 2687, b"\x00\x01\x00", "Stop")
        client.receive_block_watch_result(watch, timeout=5)
        with pytest.raises(S7TimeoutError):
            client.receive_block_watch_result(watch, timeout=0.2)
