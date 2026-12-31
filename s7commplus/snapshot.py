"""Snapshots of a data block's values, and its start values, without I/O.

TIA Portal's "Snapshot of the actual values" and "Load snapshots as actual values" move all values of a data
block at once. The PLC keeps them in up to three parts, each one BLOB, below the block's
``DB_ValueActual`` (`Ids.DB_VALUE_ACTUAL`):

====  ==========================================================================
Part  Values
====  ==========================================================================
3     those with a fixed place in the block: all of a standard-access block's
4     the retentive ones of a block with optimized access
5     the other ones of a block with optimized access
====  ==========================================================================

A GetVarSubStreamed of the address ``[2550, part]`` reads a part and a SetVarSubStreamed of the same address
writes it. ``[2550, part, 0xFFFFFFF9]`` is the size of the part, a UDInt. Two more addresses tell whether the
block still has the layout of the snapshot: ``[2550, 1]``, the RID of its type info, and ``[2550, 6]``, a ULInt
that TIA reads with a snapshot and again before it loads one. It is no time; its meaning is unknown.

The start values are at ``[2548, part]`` in the same form. TIA does not read them there: its "Load start values
as actual values" takes them from the project and writes them as it writes a snapshot.

TIA brackets the writes with two writes of variable 1845 of its own session: False before the first and Null
after the last. The meaning is unverified. It looks like a lock that keeps two engineering stations from
changing the program at once, so the clients send both too. A CPU 1511-1 PN FW V2.9.9 refuses the first one with
SERVICE_NOT_ALLOWED (-107) in a session without a role and accepts it with role 1, which TIA has too; a CPU 1512SP
F-1 PN FW V4.1.6 accepts it with role 1. A CPU 1211C FW V4.7 refuses it with and without role 1, also with TIA's
connection type (2026-12-31).

Source: a TIA Portal V21 capture of both functions with one block, with and without retentive values, on a CPU
1512SP F-1 PN FW V1.8.4 (2026-12-30). A CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW
V4.1.6 (TLS) answer all of these reads with the same layout (2026-12-31). A block too large for one request has
not been captured being loaded, so the clients refuse it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ._handshake import _build_get_var_substreamed_payload, _build_set_variable_payload, _build_set_var_substreamed_payload
from .codec import decode_pvalue_to_bytes, parse_or_raise_for_return_value
from .error import S7ProtocolError, S7ReturnValueError
from .protocol import DataType, Ids, ServiceResult
from .vlq import encode_uint32_vlq

#: The parts of a data block's values, in the order TIA reads and writes them, with the `DataBlockSnapshot` field of each.
PARTS = {3: "classic", 4: "retain", 5: "volatile"}

_TYPE_INFO = 1
_LAYOUT_STAMP = 6
_SIZE = 0xFFFFFFF9


@dataclass(frozen=True)
class DataBlockSnapshot:
    """All values of a data block at one moment, as `S7CommPlusClient.take_snapshot` returns them.

    The values are the PLC's own bytes, which only fit a data block with the same number and layout. To keep a
    snapshot, store its fields; ``DataBlockSnapshot(**fields)`` makes it again.

    Attributes:
        number: The number of the data block.
        type_info_rid: The RID of the block's type info, compared before the snapshot is loaded.
        layout_stamp: A number the PLC keeps for the block's layout, compared before the snapshot is loaded.
        classic: The values with a fixed place in the block: all of them for a block with standard access.
        retain: The retentive values of a block with optimized access.
        volatile: The other values of a block with optimized access.
    """

    number: int
    type_info_rid: int
    layout_stamp: int
    classic: bytes = field(repr=False)
    retain: bytes = field(repr=False)
    volatile: bytes = field(repr=False)

    def part(self, part: int) -> bytes:
        """The values of one of `PARTS`."""
        return bytes(getattr(self, PARTS[part]))


def block_rid(number: int) -> int:
    """The RID of a data block."""
    return Ids.DB_ACCESS_AREA_BASE | number


def layout_payloads(number: int) -> tuple[bytes, bytes]:
    """The GetVarSubStreamed payloads that read a block's type info RID and its layout stamp."""
    rid = block_rid(number)
    return (
        _build_get_var_substreamed_payload(rid, (Ids.DB_VALUE_ACTUAL, _TYPE_INFO)),
        _build_get_var_substreamed_payload(rid, (Ids.DB_VALUE_ACTUAL, _LAYOUT_STAMP)),
    )


def layout_from_replies(type_info: bytes, stamp: bytes, number: int) -> tuple[int, int]:
    """The type info RID and layout stamp from the replies to `layout_payloads`."""
    return (
        int.from_bytes(_value(type_info, DataType.RID, 4, f"Read of the type info of DB{number}"), "big"),
        int.from_bytes(_value(stamp, DataType.ULINT, 8, f"Read of the layout stamp of DB{number}"), "big"),
    )


def part_payload(number: int, values: int, part: int) -> bytes:
    """The GetVarSubStreamed payload that reads one part of `values`, the actual or the start values."""
    return _build_get_var_substreamed_payload(block_rid(number), (values, part))


def part_from_reply(reply: bytes, number: int, part: int) -> bytes:
    """The values in the reply to `part_payload`."""
    return _value(reply, DataType.BLOB, None, f"Read of the {PARTS[part]} values of DB{number}")


def part_size_payload(number: int, part: int) -> bytes:
    """The GetVarSubStreamed payload that reads the size of one part of the actual values."""
    return _build_get_var_substreamed_payload(block_rid(number), (Ids.DB_VALUE_ACTUAL, part, _SIZE))


def part_size_from_reply(reply: bytes, number: int, part: int) -> int:
    """The size in bytes in the reply to `part_size_payload`."""
    return int.from_bytes(_value(reply, DataType.UDINT, 4, f"Read of the size of the {PARTS[part]} values of DB{number}"), "big")


def part_write_payloads(snapshot: DataBlockSnapshot, max_request_bytes: int, overhead: int) -> dict[int, bytes]:
    """The SetVarSubStreamed payload that writes each part of a snapshot; empty parts are written too, as TIA does.

    Raises:
        ValueError: If a part does not fit in one request of `max_request_bytes` (0: no limit).
    """
    payloads: dict[int, bytes] = {}
    for part, name in PARTS.items():
        data = snapshot.part(part)
        value = bytes([0x00, DataType.BLOB, 0x00]) + encode_uint32_vlq(len(data)) + data
        payload = _build_set_var_substreamed_payload(block_rid(snapshot.number), (Ids.DB_VALUE_ACTUAL, part), value)
        if max_request_bytes > 0 and len(payload) + overhead > max_request_bytes:
            raise ValueError(
                f"the {len(data)} bytes of {name} values of DB{snapshot.number} need a {len(payload) + overhead}-byte request, "
                f"over max_request_bytes={max_request_bytes}; loading a block this large is not supported"
            )
        payloads[part] = payload
    return payloads


def begin_load_payload(session_id: int) -> bytes:
    """The SetVariable payload TIA sends before it loads values."""
    return _build_set_variable_payload(session_id, Ids.SESSION_COLLABORATION_TOKEN, bytes([0x00, DataType.BOOL, 0x00]))


def check_load_started(reply: bytes) -> None:
    """Check the reply to `begin_load_payload`.

    Raises:
        S7ReturnValueError: If the PLC refused it; for SERVICE_NOT_ALLOWED with a note on the role the session needs.
    """
    try:
        parse_or_raise_for_return_value(reply, "Start of loading data block values")
    except S7ReturnValueError as error:
        if error.error_code == ServiceResult.SERVICE_NOT_ALLOWED:
            error.add_note(
                "Nothing was written. Loading needs a connection made with connect(session_role=1); "
                "a CPU 1211C FW V4.7 refuses it with that role too"
            )
        raise


def end_load_payload(session_id: int) -> bytes:
    """The SetVariable payload TIA sends after it loaded values."""
    return _build_set_variable_payload(session_id, Ids.SESSION_COLLABORATION_TOKEN, bytes([0x00, DataType.NULL]))


def check_layout(snapshot: DataBlockSnapshot, layout: tuple[int, int], sizes: dict[int, int]) -> None:
    """Check that the block in the PLC still has the layout of the snapshot.

    Raises:
        ValueError: If it has not, so that loading the snapshot would put values in the wrong place.
    """
    expected = {part: len(snapshot.part(part)) for part in PARTS}
    if layout != (snapshot.type_info_rid, snapshot.layout_stamp) or sizes != expected:
        raise ValueError(f"DB{snapshot.number} in the PLC no longer has the layout of the snapshot; nothing was written")


def _value(reply: bytes, datatype: DataType, size: int | None, operation: str) -> bytes:
    """The value bytes of a GetVarSubStreamed reply: a ReturnValue, a zero byte and one scalar PValue.

    Raises:
        S7ReturnValueError: If the PLC refused the read.
        S7ProtocolError: If the reply is malformed.
    """
    try:
        offset = parse_or_raise_for_return_value(reply, operation) + 1
        if len(reply) < offset + 2 or reply[offset - 1] != 0 or reply[offset : offset + 2] != bytes([0x00, datatype]):
            raise ValueError(f"expected a {datatype.name}, got {reply[offset - 1 : offset + 2].hex()}")
        value, consumed = decode_pvalue_to_bytes(reply, offset)
        if offset + consumed > len(reply) or (size is not None and len(value) != size):
            raise ValueError("the value is cut short")
    except (ValueError, IndexError) as error:
        raise S7ProtocolError(f"{operation}: malformed reply: {error}") from error
    return value
