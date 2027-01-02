"""A split read has several requests on their way at once; what it sends, and what a bad reply leaves behind."""

from __future__ import annotations

import asyncio
import inspect
import struct
from typing import Any, Optional

import pytest

from s7commplus._session_core import SessionCore
from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.async_connection import S7CommPlusAsyncConnection
from s7commplus.client import S7CommPlusClient
from s7commplus.connection import S7CommPlusConnection, _frame_request
from s7commplus.error import S7Error, S7IntegrityError, S7ProtocolError, S7TimeoutError
from s7commplus.protocol import FunctionCode, Opcode, ProtocolVersion
from s7commplus.server import S7CommPlusServer
from tests.conftest import get_free_tcp_port
from tests.test_s7_tls import _generate_self_signed_cert

READ = FunctionCode.GET_MULTI_VARIABLES
KEY = bytes(range(32))
SESSIONS = {"v2": (ProtocolVersion.V2, None), "keyed": (ProtocolVersion.V3, KEY)}

kinds = pytest.mark.parametrize("kind", ["sync", "async"])
sessions = pytest.mark.parametrize("session", list(SESSIONS))


class _Plc:
    """A connection whose frames go to a script: ``replies`` are what each transport read returns."""

    def __init__(self, kind: str, session: str = "v2") -> None:
        self.version, self.key = SESSIONS[session]
        self.sent: list[bytes] = []
        self.events: list[str] = []
        self.replies: list[Any] = []
        self.closed = False
        self.conn: Any = S7CommPlusConnection("127.0.0.1") if kind == "sync" else S7CommPlusAsyncConnection()
        conn = self.conn
        conn._connected = True
        conn._session_id = 0x70000123
        conn._sequence_number = 0xFFFE  # wraps within a batch
        conn._protocol_version = self.version
        conn._session_key = self.key
        conn._with_integrity_id = True
        conn._integrity_id_read = 126  # its VLQ grows within a batch
        conn._integrity_id_write = 5
        if kind == "sync":
            conn._send_s7_data = self._send
            conn._iso_conn = self
            conn._close_after_timeout = self._close
        else:

            async def send(frame: bytes) -> None:
                self._send(frame)

            async def receive() -> bytes:
                reply = self.receive_data(0)
                if reply == b"never":
                    await asyncio.sleep(60)
                return reply

            conn._reader = conn._writer = object()
            conn._send_cotp_dt = send
            conn._recv_cotp_raw = receive
            conn._connection_lost = lambda reason: self._close()

    def _send(self, frame: bytes) -> None:
        self.sent.append(frame)
        self.events.append("send")

    def receive_data(self, timeout: float, *, idle_ok: bool = False) -> bytes:
        self.events.append("receive")
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return bytes(reply)

    @property
    def connected(self) -> bool:
        return True

    def _close(self) -> None:
        self.closed = True

    def reply(self, number: int, text: bytes, function: int = READ) -> bytes:
        """The reply to request ``number`` of the session, counted from 0."""
        sequence = (0xFFFE + number) & 0xFFFF
        data = struct.pack(">BHHHHB", Opcode.RESPONSE, 0, function, 0, sequence, 0x34) + self._id() + text
        return _frame_request(data, self.version, self.key)

    def split_reply(self, number: int, text: bytes) -> list[bytes]:
        """The same reply (without a SessionKey) in two PDUs, the trailer after the last."""
        whole = self.reply(number, text)
        data = whole[4:-4]
        head = bytes([0x72, self.version])
        return [
            head + struct.pack(">H", 20) + data[:20],
            head + struct.pack(">H", len(data) - 20) + data[20:] + head + b"\x00\x00",
        ]

    def notification(self) -> bytes:
        return _frame_request(bytes([Opcode.NOTIFICATION]) + bytes(20), self.version, self.key)

    def _id(self) -> bytes:
        return b"\x01" if self.key is not None else b""

    async def call(self, count: int, parallel: int, function: int = READ) -> list[bytes]:
        payloads = [bytes([number]) * 6 for number in range(count)]
        result = self.conn.send_requests(function, payloads, parallel=parallel)
        return await result if inspect.isawaitable(result) else result


TEXTS = [b"reply number %d, long enough to split" % number for number in range(9)]


@kinds
@sessions
async def test_the_frames_are_those_of_one_request_at_a_time(kind: str, session: str) -> None:
    sent = []
    for parallel in (1, 4):
        plc = _Plc(kind, session)
        plc.replies = [plc.reply(number, text) for number, text in enumerate(TEXTS)]
        replies = await plc.call(9, parallel)
        assert [TEXTS[n] in reply for n, reply in enumerate(replies)] == [True] * 9
        assert (plc.conn._integrity_id_read, plc.conn._integrity_id_write, plc.conn._sequence_number) == (135, 5, 7)
        sent.append(plc.sent)
    assert sent[0] == sent[1]
    assert len(set(sent[0])) == 9


@kinds
async def test_at_most_parallel_requests_wait_for_a_reply(kind: str) -> None:
    plc = _Plc(kind)
    plc.replies = [plc.reply(number, TEXTS[number]) for number in range(5)]
    await plc.call(5, 3)
    assert plc.events == ["send"] * 3 + ["receive", "send"] * 2 + ["receive"] * 3


@kinds
async def test_a_notification_between_replies_is_queued(kind: str) -> None:
    plc = _Plc(kind)
    plc.replies = [plc.reply(0, TEXTS[0]), plc.notification(), plc.reply(1, TEXTS[1]), plc.reply(2, TEXTS[2])]
    assert await plc.call(3, 3) == TEXTS[:3]
    assert list(plc.conn._notification_frames) == [plc.notification()]


@kinds
async def test_a_split_reply_between_others(kind: str) -> None:
    plc = _Plc(kind)
    plc.replies = [plc.reply(0, TEXTS[0]), *plc.split_reply(1, TEXTS[1]), plc.reply(2, TEXTS[2])]
    assert await plc.call(3, 3) == TEXTS[:3]


@kinds
@pytest.mark.parametrize("split", [False, True])
async def test_replies_that_arrive_in_one_read(kind: str, split: bool) -> None:
    plc = _Plc(kind)
    first = plc.split_reply(0, TEXTS[0]) if split else [plc.reply(0, TEXTS[0])]
    first[-1] += plc.reply(1, TEXTS[1]) + plc.reply(2, TEXTS[2])
    plc.replies = first
    assert await plc.call(3, 3) == TEXTS[:3]
    assert plc.conn._rx_surplus == b""


@kinds
@pytest.mark.parametrize("failure", ["function", "timeout"])
async def test_a_failed_reply_closes_the_session_while_others_are_due(kind: str, failure: str) -> None:
    plc = _Plc(kind)
    bad = S7TimeoutError("late") if failure == "timeout" else plc.reply(1, b"", FunctionCode.EXPLORE)
    plc.replies = [plc.reply(0, TEXTS[0]), bad, plc.reply(2, TEXTS[2])]
    with pytest.raises(S7TimeoutError if failure == "timeout" else S7ProtocolError):
        await plc.call(3, 3)
    assert plc.closed
    assert plc.conn._replies_due == 0


@kinds
async def test_a_bad_last_reply_leaves_the_session_open(kind: str) -> None:
    plc = _Plc(kind)
    plc.replies = [plc.reply(0, TEXTS[0]), plc.reply(1, b"", FunctionCode.EXPLORE)]
    with pytest.raises(S7ProtocolError):
        await plc.call(2, 2)
    assert not plc.closed


@kinds
async def test_a_tampered_reply_ends_a_keyed_session(kind: str) -> None:
    plc = _Plc(kind, "keyed")
    tampered = bytearray(plc.reply(0, TEXTS[0]))
    tampered[6] ^= 0xFF
    plc.replies = [bytes(tampered), plc.reply(1, TEXTS[1])]
    plc.conn._session_id = 0
    if kind == "sync":
        plc.conn.disconnect = lambda: None
    else:

        async def close() -> None:
            return None

        plc.conn._close = close
    with pytest.raises(S7IntegrityError):
        await plc.call(2, 2)


async def test_replies_left_by_cancelled_batches_are_skipped() -> None:
    # Three cancelled batches leave 24 replies, more than one wait skips otherwise.
    plc = _Plc("async")
    for _ in range(3):
        plc.replies = [b"never"]
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(plc.call(8, 8), 0.01)
    assert not plc.closed
    plc.replies = [plc.reply(number, b"stale") for number in range(24)] + [plc.reply(24, TEXTS[0]), plc.reply(25, TEXTS[1])]
    assert await plc.call(2, 2) == TEXTS[:2]
    assert plc.conn._abandoned_replies == 0


@kinds
async def test_parallel_must_be_positive(kind: str) -> None:
    plc = _Plc(kind)
    with pytest.raises(ValueError, match="parallel"):
        await plc.call(2, 0)
    assert plc.sent == []


def test_both_clients_have_eight_requests_on_their_way() -> None:
    assert S7CommPlusClient().max_parallel == S7CommPlusAsyncClient().max_parallel == 8


@kinds
@pytest.mark.parametrize("tls", [False, True])
async def test_a_large_read_from_the_emulator(kind: str, tls: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    due: list[int] = []
    keep = SessionCore._decode_response

    def decode(self: SessionCore, pending: Any, frame: bytes) -> bytes:
        due.append(self._replies_due)
        return keep(self, pending, frame)

    monkeypatch.setattr(SessionCore, "_decode_response", decode)
    content = bytes(index * 7 & 0xFF for index in range(600))
    server = S7CommPlusServer()
    server.register_raw_db(1, bytearray(content))
    port = get_free_tcp_port()
    connect: dict[str, Any] = {}
    start: dict[str, Any] = {}
    if tls:
        cert, key = _generate_self_signed_cert()
        start = {"use_tls": True, "tls_cert": cert, "tls_key": key}
        connect = {"use_tls": True, "tls_ca": cert}
    server.start(port=port, **start)
    client: Any = S7CommPlusClient() if kind == "sync" else S7CommPlusAsyncClient()

    async def done(result: Any) -> Any:
        return await result if inspect.isawaitable(result) else result

    try:
        await done(client.connect("127.0.0.1", port=port, **connect))
        client.max_items_per_request = 2
        items: list[tuple[int, int, int]] = [(1, offset, 1 + offset % 5) for offset in range(0, 590, 3)]
        due.clear()
        values: Optional[list[bytes]] = await done(client.db_read_multi(items))
        assert values == [content[start : start + size] for _, start, size in items]
        assert max(due) == 7
        assert await done(client.db_read(1, 10, 4)) == content[10:14]
    finally:
        try:
            await done(client.disconnect())
        except S7Error:
            pass
        server.stop()
