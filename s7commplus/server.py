"""
S7CommPlus server emulator for testing.

Emulates an S7-1200/1500 PLC for integration testing without real hardware.
Handles the S7CommPlus protocol including:
- COTP connection setup (reuses ISOTCPConnection transport)
- CreateObject session handshake
- Explore (browse registered data blocks and variables)
- GetMultiVariables / SetMultiVariables (read/write by address)
- Type info and symbolic (LID) reads/writes for a data block registered with
  ``register_symbolic_db()``, from a layout the caller supplies
- Internal PLC memory model with thread-safe access
- V2 protocol emulation with TLS and IntegrityId tracking

Supports both V1 (no TLS) and V2 (TLS + IntegrityId) emulation.

Usage::

    server = S7CommPlusServer()
    server.register_db(1, {"temperature": ("Real", 0), "pressure": ("Real", 4)})
    server.start(port=11020)

    # V2 server with TLS:
    server = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    server.start(port=11020, use_tls=True, tls_cert="cert.pem", tls_key="key.pem")
"""

import copy
import datetime
import hashlib
import hmac
import logging
import os
import select
import socket
import ssl
import struct
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import IntEnum
from typing import Any, Callable, Optional

from .alarm import AlarmClass, AlarmText, _decode_object, _Object
from .blob_decompressor import compress_blob
from .codec import (
    decode_header,
    decode_pvalue_to_bytes,
    encode_header,
    encode_pvalue_array,
    encode_pvalue_blob,
    encode_pvalue_typed,
    encode_pvalue_sparse_blobs,
    encode_pvalue_sparse_wstrings,
    encode_typed_value,
    parse_create_object_session_id,
    skip_typed_value,
)
from ._tls import _S7_CIPHERS, _derive_oms_secret, _set_s7_groups, _tls_key_log
from .legitimation import build_legacy_response, build_new_response, derive_legitimation_key
from .protocol import (
    OPERATING_STATE_RUN_OBSERVED,
    AccessLevel,
    OPERATING_STATE_STOP_OBSERVED,
    READ_FUNCTION_CODES,
    DataType,
    ElementID,
    FunctionCode,
    Ids,
    LegitimationId,
    ObjectId,
    Opcode,
    OperatingStateRequest,
    ProtocolVersion,
    SoftDataType,
)
from .program_structure import StructureBlock, encode_program_structure
from .trace import StoredTrace, Trace, decode_trace, encode_stored_traces, encode_traces
from .text_library import encode_alarm_texts, encode_text_list_names, encode_text_lists
from .network import (
    NETWORK_PARAMETERS_ATTRIBUTE,
    NETWORK_PARAMETERS_RID,
    STATION_RID,
    NetworkParameters,
    encode_network_parameter_records,
)
from .identification import (
    IM0_BLOCK_TYPE,
    IM1_BLOCK_TYPE,
    IM2_BLOCK_TYPE,
    IM3_BLOCK_TYPE,
    encode_timestamp_pvalue,
    encode_wstring_pvalue,
)
from .typeinfo import CLASS_OMS_TYPE_INFO_CONTAINER, PROCESS_AREAS, extract_type_info_objects, parse_object
from .vlq import (
    decode_int32_vlq,
    decode_uint32_vlq,
    decode_uint64_vlq,
    encode_int32_vlq,
    encode_int64_vlq,
    encode_uint32_vlq,
    encode_uint64_vlq,
)
from .zlib_dicts import ZLIB_DICT_IDENTITIES

logger = logging.getLogger(__name__)

# The ReturnValue a CPU 1211C FW V4.5.2 sent for a GetVarSubStreamed it refused
# before a login: SERVICE_ACCESS_DENIED (-100), generic ACCESS_DENIED (3).
_ACCESS_DENIED_RETURN_VALUE = 0xAFF483000269FF9C

# How a real PLC refuses a wrong legitimation answer over TLS. Legacy exchange: a CPU
# 1512SP F-1 PN FW V4.1.6 configured as V3.0 answered a wrong password with
# SERVICE_SESSION_DELEGITIMATED (22), generic SESSION_DELEGITIMATED (25), on 2026-12-06
# (s7commplus-lean docs/COMPLETENESS.md, H2). The 16 bits after 0x99 differed between
# PLCs (0x06A5 on a CPU 1512C-1 PN, #34), so only the codes are fixed.
_LEGACY_LEGITIMATION_REFUSED = 0x2605990007CD0016
# New exchange: the security subsystem's ACCESS_DENIED, with which a CPU 1211C FW V4.7
# refuses a wrong access-level password and a CPU 1512SP F-1 PN FW V4.1 a wrong UMAC
# password (see _check_legitimation_response in _handshake.py).
_NEW_LEGITIMATION_REFUSED = 0x80008318FFFFFF9C

# ServerSession.Role (299) = UDInt 1, an engineering station, in a CreateObject request.
_ENGINEERING_ROLE = bytes.fromhex("a3822b000401")
# How a CPU 1511-1 PN FW V2.9.9 refuses to start loading data block values in a session without
# that role: SERVICE_NOT_ALLOWED (-107), generic SERVICE_NOT_ALLOWED (20), on 2026-12-31.
_LOAD_REFUSED = 0xA605940009A3FF95


@dataclass
class _SessionLegitimation:
    """One session's protection level and legitimation state."""

    level: int
    challenge: Optional[bytes] = None
    #: The TLS OMS exporter secret, rolled with every new-style answer.
    oms_secret: Optional[bytes] = None


# -- Data subscriptions --
#
# A real PLC answers the session CreateObject with two object ids: the session and its
# subscription container (a CPU 1215C FW V4.2: `02 8735 8728`, session 0x3B5 and container
# 0x3A8, tests/test_s7_real_s7_1200_handshake.py). A subscription is a CreateObject of a
# Subscription object (class 1001) in that container; the PLC then pushes Notification PDUs
# (opcode 0x33) with the values of its items: an initial one, then one per sample in which
# a value changed. The notification layout follows the TIA Portal capture of a data
# subscription in GH-710 (test_parses_tia_portal_watch_notification_from_issue_710 in
# tests/test_s7_subscription.py):
#
#   33 | subscription id u32 | 04 00 00 00 00 00 | credit tick | sequence VLQ | change counter |
#   92 reference-id u32 PValue ... | 00 | 00 00 00 00
#
# No capture shows these, so they follow the client (marked "uncaptured" where decided): the
# reply to the subscription CreateObject after its return value and object id, the credit tick
# under a finite credit limit, the record of an item the emulator cannot serve, sending only the
# items that changed, and the absence of a reply to the credit SetVariable.

#: The three reserved UInt16s after the subscription id: `04 00 00 00 00 00` in every captured
#: notification (GH-710 and the TIA Portal golden frames of 2026-09-15).
_NOTIFICATION_RESERVED = bytes.fromhex("040000000000")
#: Item record of a value: 0x92, the reference id (UInt32) and the PValue (GH-710).
_NOTIFICATION_VALUE = 0x92
#: Item record of an item without a value: the status, then the reference id (UInt32). PLCSIM
#: Advanced (CPU 1511, FW V2.9) answers an item it refuses with 0x13 and never sends it a value
#: (`SubscriptionItem.from_tag`); the record layout is the client parser's, uncaptured.
_NOTIFICATION_ITEM_ERROR = 0x13
#: Data subscriptions have function class 0, alarm subscriptions 2 (`build_subscription_request`,
#: `build_alarm_subscription_request`).
_DATA_SUBSCRIPTION_FUNCTION_CLASS = 0
#: Return value of a CreateObject in a container this session does not have: OBJECT_NOT_FOUND
#: (-12), generic INVALID_ARGUMENT_VALUE (43), the value in `ReturnValue`'s docstring. A real
#: PLC answers a create after its container was deleted with OBJECT_NOT_FOUND
#: (`S7CommPlusClient.delete_subscription`); this 64-bit value is not from that capture.
_OBJECT_NOT_FOUND = 0x8020AB001992FFF4
#: Return value of a subscription the emulator does not serve (an alarm subscription, a
#: malformed reference list): CLASS_NOT_SUPPORTED_FROM_CLASS_FACTORY (-15). Not a captured value.
_SUBSCRIPTION_REFUSED = 0x800000000000FFF1
#: The first id the emulator gives a subscription container or subscription. The PLCSIM capture
#: of 2026-09-15 numbers the session (0x7000103D), its container (0x7000103E) and two
#: subscriptions (0x7000103F, 0x70001040) from one counter in this range.
_FIRST_OBJECT_ID = 0x70000001


@dataclass(frozen=True)
class _SubscriptionItem:
    """One item of a subscription's reference list: its reference id and address."""

    reference_id: int
    access_area: int
    lids: tuple[int, ...]


@dataclass(frozen=True)
class _SubscriptionRequest:
    """What a subscription CreateObject asks for (see `_parse_subscription_request`)."""

    container_id: int
    function_class: int
    change_counter: int
    cycle_ms: int
    credit_limit: int
    items: tuple[_SubscriptionItem, ...]


@dataclass
class _Subscription:
    """A live subscription of one session and what the emulator has sent for it."""

    subscription_id: int
    change_counter: int
    cycle_s: float
    #: The credit tick after which sending pauses until the client grants more; below 1: no limit.
    credit_limit: int
    items: tuple[_SubscriptionItem, ...]
    next_due: float
    sequence: int = 0
    credit_tick: int = 0
    #: The PValue last sent per reference id; None for an item sent as an error.
    sent: dict[int, Optional[bytes]] = field(default_factory=dict)


@dataclass
class _BlockWatch:
    """A block watch job of one session; the subscription and its reference object are 0 until they are made."""

    job_id: int
    subscription_id: int = 0
    reference_id: int = 0
    enabled: bool = False
    credit: int = 0
    sequence: int = 0


@dataclass
class _SessionObjects:
    """The subscription containers and subscriptions of one connection's session."""

    containers: set[int] = field(default_factory=set)
    subscriptions: dict[int, _Subscription] = field(default_factory=dict)
    block_watches: list[_BlockWatch] = field(default_factory=list)

    def next_due(self) -> Optional[float]:
        """When the next subscription samples its items (``time.monotonic()``), or None without one."""
        if any(watch.enabled and watch.credit for watch in self.block_watches):
            return 0.0
        return min((subscription.next_due for subscription in self.subscriptions.values()), default=None)


def _parse_subscription_request(request_data: bytes) -> Optional[_SubscriptionRequest]:
    """Parse a CreateObject payload that creates a Subscription object; None for any other.

    The layout is `build_subscription_request`'s, which matches the C# reference driver's
    trace and the TIA Portal capture of 2026-09-15: the container id (UInt32), ``00 04 00``,
    four zero bytes, the IntegrityId (a VLQ, absent on a plain V1 session), then the object:
    0xA1, a relation id (UInt32), the class, two VLQs and the attributes.

    Raises:
        ValueError: A Subscription object whose attributes or reference list are malformed.
    """
    if len(request_data) < 12 or request_data[4:11] != bytes([0x00, DataType.UDINT, 0x00]) + bytes(4):
        return None
    container_id = struct.unpack_from(">I", request_data, 0)[0]
    starts = [11] if request_data[11] == ElementID.START_OF_OBJECT else []
    try:
        starts.append(11 + decode_uint32_vlq(request_data, 11)[1])
    except (ValueError, IndexError):
        pass
    for start in starts:
        if start + 6 > len(request_data) or request_data[start] != ElementID.START_OF_OBJECT:
            continue
        try:
            class_id, consumed = decode_uint32_vlq(request_data, start + 5)
        except (ValueError, IndexError):
            continue
        if class_id == Ids.CLASS_SUBSCRIPTION:
            return _parse_subscription_object(container_id, request_data, start + 5 + consumed)
    return None


def _parse_subscription_object(container_id: int, data: bytes, offset: int) -> _SubscriptionRequest:
    """Parse a Subscription object's attributes, from just after its class id."""
    try:
        for _ in range(2):  # class flags, attribute id
            offset += decode_uint32_vlq(data, offset)[1]
        attributes: dict[int, bytes] = {}
        references: Optional[list[int]] = None
        while offset < len(data) and data[offset] == ElementID.ATTRIBUTE:
            attribute, consumed = decode_uint32_vlq(data, offset + 1)
            offset += 1 + consumed
            flags, datatype = data[offset], data[offset + 1]
            offset += 2
            if attribute == Ids.SUBSCRIPTION_REFERENCE_LIST:
                if datatype != DataType.UDINT:
                    raise ValueError("the reference list is not a UDInt array")
                count, consumed = decode_uint32_vlq(data, offset)
                offset += consumed
                references = []
                for _ in range(count):
                    value, consumed = decode_uint32_vlq(data, offset)
                    offset += consumed
                    references.append(value)
                continue
            end = skip_typed_value(data, offset, datatype, flags)
            if end == offset and datatype != DataType.NULL:
                raise ValueError(f"cannot skip subscription attribute {attribute}")
            attributes[attribute] = bytes(data[offset:end])
            offset = end
        if references is None or len(references) < 3:
            raise ValueError("the subscription has no reference list")
        items: list[_SubscriptionItem] = []
        index = 3
        for _ in range(references[2]):
            lid_count = (references[index] & 0xFFFF) - 1  # the access sub-area counts as one
            lids = references[index + 6 : index + 6 + lid_count]
            if lid_count < 1 or len(lids) != lid_count:
                raise ValueError("a subscription reference list item is truncated")
            items.append(_SubscriptionItem(references[index + 1], references[index + 3], tuple(lids)))
            index += 6 + lid_count
        function_class = attributes.get(Ids.SUBSCRIPTION_FUNCTION_CLASS_ID, b"\x00")
        credit_limit = attributes.get(Ids.SUBSCRIPTION_CREDIT_LIMIT, b"\xff\xff")
        cycle_ms = decode_uint32_vlq(attributes.get(Ids.SUBSCRIPTION_CYCLE_TIME, b"\x00"), 0)[0]
    except (IndexError, struct.error) as exc:
        raise ValueError("truncated subscription request") from exc
    return _SubscriptionRequest(
        container_id=container_id,
        function_class=function_class[0] if function_class else 0,
        change_counter=(references[0] >> 16) & 0xFF,
        cycle_ms=cycle_ms,
        credit_limit=struct.unpack(">h", credit_limit)[0] if len(credit_limit) == 2 else -1,
        items=tuple(items),
    )


def _ascii(text: str, width: int) -> bytes:
    """An I&M text field: ASCII, padded with spaces to ``width``."""
    return text.encode("ascii").ljust(width, b" ")[:width]


def im_record(block_type: int, body: bytes) -> bytes:
    """A PROFINET I&M record: block type, length (counted from the version) and version 1.0, then ``body``."""
    return struct.pack(">HH", block_type, len(body) + 2) + b"\x01\x00" + body


def default_identification_records(
    order_number: str = "6ES7 215-1AG40-0XB0",
    serial_number: str = "S C-EMULATOR0001",
    hardware_revision: int = 5,
    firmware: tuple[int, int, int] = (4, 2, 0),
    plant_designation: str = "Plant",
    location: str = "Location",
    installation_date: str = "2026-01-01 00:00",
    additional_information: str = "Emulator",
) -> dict[int, bytes]:
    """The I&M0 to I&M3 records the emulator returns, keyed by their address on object 49.

    The layout follows the records a CPU 1211C and a CPU 1512SP F-1 PN sent to
    TIA Portal V21. The default order number and firmware match the emulator's
    device string.
    """
    im0 = (
        b"\x00\x2a"  # vendor: Siemens
        + _ascii(order_number, 20)
        + _ascii(serial_number, 16)
        + struct.pack(">H", hardware_revision)
        + b"V"
        + bytes(firmware)
        + b"\x00\x00\x00\x00\x00\x00\x01\x01\x00\x0e"  # revision counter, profile, profile type, I&M version 1.1, I&M1-3 supported
    )
    return {
        Ids.IM0_DATA: im_record(IM0_BLOCK_TYPE, im0),
        Ids.IM1_DATA: im_record(IM1_BLOCK_TYPE, _ascii(plant_designation, 32) + _ascii(location, 22)),
        Ids.IM2_DATA: im_record(IM2_BLOCK_TYPE, _ascii(installation_date, 16)),
        Ids.IM3_DATA: im_record(IM3_BLOCK_TYPE, _ascii(additional_information, 54)),
    }


class CPUState(IntEnum):
    """Emulated CPU operational state."""

    UNKNOWN = 0
    STOP = 1
    RUN = 2


# The array element a STRING and a WSTRING are read as (see DataBlock.read_symbol).
_STRING_READ_ELEMENTS = {DataType.S7STRING: DataType.USINT, DataType.WSTRING: DataType.UINT}

# Mapping from SoftDataType to wire DataType and byte size
_SOFT_TO_WIRE: dict[int, tuple[int, int]] = {
    SoftDataType.BOOL: (DataType.BOOL, 1),
    SoftDataType.BYTE: (DataType.BYTE, 1),
    SoftDataType.CHAR: (DataType.BYTE, 1),
    SoftDataType.WORD: (DataType.WORD, 2),
    SoftDataType.INT: (DataType.INT, 2),
    SoftDataType.DWORD: (DataType.DWORD, 4),
    SoftDataType.DINT: (DataType.DINT, 4),
    SoftDataType.REAL: (DataType.REAL, 4),
    SoftDataType.LREAL: (DataType.LREAL, 8),
    SoftDataType.USINT: (DataType.USINT, 1),
    SoftDataType.UINT: (DataType.UINT, 2),
    SoftDataType.UDINT: (DataType.UDINT, 4),
    SoftDataType.SINT: (DataType.SINT, 1),
    SoftDataType.ULINT: (DataType.ULINT, 8),
    SoftDataType.LINT: (DataType.LINT, 8),
    SoftDataType.LWORD: (DataType.LWORD, 8),
    SoftDataType.STRING: (DataType.S7STRING, 256),
    SoftDataType.WSTRING: (DataType.WSTRING, 512),
}

# Map string type names to SoftDataType values
_TYPE_NAME_MAP: dict[str, int] = {
    "Bool": SoftDataType.BOOL,
    "Byte": SoftDataType.BYTE,
    "Char": SoftDataType.CHAR,
    "Word": SoftDataType.WORD,
    "Int": SoftDataType.INT,
    "DWord": SoftDataType.DWORD,
    "DInt": SoftDataType.DINT,
    "Real": SoftDataType.REAL,
    "LReal": SoftDataType.LREAL,
    "USInt": SoftDataType.USINT,
    "UInt": SoftDataType.UINT,
    "UDInt": SoftDataType.UDINT,
    "SInt": SoftDataType.SINT,
    "ULInt": SoftDataType.ULINT,
    "LInt": SoftDataType.LINT,
    "LWord": SoftDataType.LWORD,
    "String": SoftDataType.STRING,
    "WString": SoftDataType.WSTRING,
}


class DBVariable:
    """A variable in a data block."""

    def __init__(self, name: str, soft_datatype: int, byte_offset: int, bit_offset: int = 0):
        self.name = name
        self.soft_datatype = soft_datatype
        self.byte_offset = byte_offset
        #: The bit of a Bool within its byte, 0 to 7; 0 for every other type.
        self.bit_offset = bit_offset
        #: The SymbolCRC the generated type info carries for the variable. A PLC sends one per
        #: member, but how it computes it is unknown, so the emulator sends 0 unless this is set.
        self.symbol_crc = 0

        wire_info = _SOFT_TO_WIRE.get(soft_datatype, (DataType.BYTE, 1))
        self.wire_datatype = wire_info[0]
        self.byte_size = wire_info[1]

    def __repr__(self) -> str:
        bit = f".{self.bit_offset}" if self.soft_datatype == SoftDataType.BOOL else ""
        return f"DBVariable({self.name!r}, type={self.soft_datatype}, offset={self.byte_offset}{bit})"


# The type info the emulator generates for the variables of a register_db() block, in the
# layout a CPU 1512C-1 PN (6ES7 512-1CK01-0AB0, FW V2.9) sends for a standard-access DB:
# see tests/fixtures/s7_1500_db_alltypes_std.py and tests/test_register_db_type_info.py,
# which rebuilds that capture from these pieces.
#
# The type-info RID of DB n (0x92000029 for DB41; also so for DB83, DB84, DB105 and DB107
# in the captures of tests/test_typeinfo.py).
_TYPE_INFO_RID_BASE = 0x92000000
# The first member's LID; the others follow in declaration order (every capture).
_FIRST_MEMBER_LID = 9
# The OMS type-info container as it opens: RelationId 537, ClassId 534, ClassFlags 0x30, and
# an empty ObjectVariableTypeName.
_TYPE_INFO_CONTAINER_START = bytes.fromhex("a10000021984163000a38169001500")
# A type object opens with its RelationId, ClassId 511 (TypeInfo) and ClassFlags 0x20.
_TYPE_OBJECT_CLASS = bytes.fromhex("837f2000")
# The first vartype block starts with this FirstId (LE u32 0x80000002 in every capture).
_VARTYPE_FIRST_ID = bytes.fromhex("02000080")
# The longest vartype block in the captures is 228 bytes, and the two that would have
# reached 240 were split there. Where between 229 and 239 a PLC splits is not known.
_MAX_VARTYPE_BLOCK = 228
# Element and offset-info layout of a standard-access member: AttributeFlags 0x8AC0
# (POffsetInfoType 8, Std) for a scalar and 0x9AC0 (9, String) for a String or WString;
# BitoffsetinfoFlags 0x08 (classic). A Bool's bit goes into the BitoffsetinfoFlags twice:
# bits 4..6 hold its standard-access bit and bits 0..2 its optimized bit. An S7-1500
# (FW V2.9) sends 0x08, 0x19 .. 0x7F for the Bools of a standard DB at 36.0..36.7.
_STD_SCALAR_FLAGS = 0x8AC0
_STD_STRING_FLAGS = 0x9AC0
_STD_BITOFFSET_FLAGS = 0x08
# The declared length of the String and WString register_db() serves: String[254] and
# WString[254], sent as 254 and 256 (vString and vWString in the capture).
_STRING_LENGTH = 254


def _vartype_element(lid: int, var: DBVariable) -> bytes:
    """The vartype-list element describing ``var`` in a standard-access DB."""
    if var.soft_datatype in (SoftDataType.STRING, SoftDataType.WSTRING):
        flags = _STD_STRING_FLAGS
        offset_info = struct.pack("<HHII", _STRING_LENGTH, _STRING_LENGTH + 2, var.byte_offset, var.byte_offset)
    else:
        flags = _STD_SCALAR_FLAGS
        offset_info = struct.pack("<HH", var.byte_offset, var.byte_offset)
    bit_flags = _STD_BITOFFSET_FLAGS | (var.bit_offset << 4) | var.bit_offset
    return (
        struct.pack("<II", lid, var.symbol_crc) + bytes([var.soft_datatype]) + struct.pack(">HB", flags, bit_flags) + offset_info
    )


def _blocked_list(tag: int, entries: Sequence[bytes], max_block: int, first: bytes = b"") -> bytes:
    """A vartype or varname list: blocks of whole entries, each after its BE u16 length, then a zero length.

    ``first`` opens the first block and counts toward its length. A block takes entries
    while it stays within ``max_block`` bytes, and at least one.
    """
    out = bytearray([tag])
    block = bytearray(first)
    count = 0
    for entry in entries:
        if count and len(block) + len(entry) > max_block:
            out += struct.pack(">H", len(block)) + block
            block, count = bytearray(), 0
        block += entry
        count += 1
    if count:
        out += struct.pack(">H", len(block)) + block
    return bytes(out + b"\x00\x00")


def _type_object(rid: int, members: Sequence[tuple[str, bytes]], size: int, modification_time: int, attribute_410: int) -> bytes:
    """A type object of the OMS type-info container, for a standard-access DB.

    Args:
        rid: Its RelationId, the type-info RID a read of the DB's LID 1 returns.
        members: Per member, in declaration order, its name and its vartype-list element.
        size: The DB's size in bytes, sent as TI_TCOM_SIZE (1502) and in the struct 611.
        modification_time: VARIABLE_TYPE_STRUCT_MODIFICATION_TIME (529), a ULINT. The
            captured values do not look like times; the clients only compare them.
        attribute_410: Attribute 410, a ULINT of unknown meaning (in the captures, nanoseconds
            since 1970 around the time the program was downloaded).
    """

    def attribute(attribute_id: int, value: bytes) -> bytes:
        return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute_id) + value

    def ulint(value: int) -> bytes:
        return bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(value)

    def udint(value: int) -> bytes:
        return bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(value)

    # Attribute ids, types and the values other than size and the two ULINTs as in every capture.
    sizes = bytes([0x00, DataType.STRUCT]) + struct.pack(">I", 1542)
    sizes += encode_uint32_vlq(1543) + udint(size) + encode_uint32_vlq(1544) + udint(0) + encode_uint32_vlq(1545) + udint(4)
    obj = bytearray([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + _TYPE_OBJECT_CLASS
    obj += attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, bytes([0x00, DataType.WSTRING, 0x00]))
    obj += attribute(392, bytes([0x00, DataType.DWORD]) + struct.pack(">I", 0x80000003))
    obj += attribute(404, udint(0))
    obj += attribute(Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME, ulint(modification_time))
    obj += attribute(1502, udint(size))  # typeinfo.TI_TCOM_SIZE
    obj += attribute(1503, bytes([0x00, DataType.DINT]) + encode_int32_vlq(1))
    obj += attribute(611, sizes + b"\x00")
    obj += attribute(410, ulint(attribute_410))
    obj += attribute(412, bytes([0x00, DataType.WORD]) + struct.pack(">H", 1))
    obj += attribute(413, udint(0))
    obj += _blocked_list(ElementID.VARTYPE_LIST, [element for _, element in members], _MAX_VARTYPE_BLOCK, _VARTYPE_FIRST_ID)
    names = [bytes([len(raw)]) + raw + b"\x00" for raw in (name.encode("utf-8") for name, _ in members)]
    obj += _blocked_list(ElementID.VARNAME_LIST, names, 0xFFFF)  # one block in every capture, up to 286 bytes
    obj += bytes([ElementID.TERMINATING_OBJECT])
    return bytes(obj)


# When an emulated block was last changed: 2026-01-01 00:00:00 UTC, in nanoseconds since 1970.
_DEFAULT_BLOCK_TIME_NS = 1_767_225_600 * 10**9

# The IdentES document of an emulated DB, in the shape of the IdentES preset dictionary.
_DEFAULT_IDENT_ES = (
    '<IdentES version="1.0"><CoreSubtype>DB</CoreSubtype><ObjectTypeInfo>DataBlockData</ObjectTypeInfo>'
    '<DatablockType type="SharedDB" oftype="Undef" ofnumber="0" /><OnlySymbolicAccess>True</OnlySymbolicAccess>'
    '<HeaderData Version="0.1" /><IsSystem>false</IsSystem></IdentES>'
)

# IdentES preset dictionary the emulator compresses with, and the version an S7-1500 puts before the stream.
_IDENT_ES_DICTIONARY = 0x5814B03B
_IDENT_ES_VERSION = bytes.fromhex("98000002")


class DataBlock:
    """An emulated PLC data block with named variables."""

    def __init__(self, number: int, size: int = 1024):
        self.number = number
        self.data = bytearray(size)
        self.variables: dict[str, DBVariable] = {}
        self.lock = threading.Lock()
        self.read_only = False
        # Assign a unique object ID for the S7CommPlus object tree
        self.object_id = 0x00010000 | (number & 0xFFFF)
        # Symbolic access, set by S7CommPlusServer.register_symbolic_db(): the type-info RID a LID=1
        # read returns, and per LID path the wire datatype, byte offset, bit offset and size.
        self.type_info_rid: Optional[int] = None
        self.symbols: dict[tuple[int, ...], tuple[DataType, int, int, int]] = {}
        # What an EXPLORE of the block's own RID reports (Client.block_properties()). Times are
        # nanoseconds since 1970-01-01 UTC; texts are keyed by Windows LCID, e.g. 1033 for en-US.
        self.name = f"DB{number}"
        self.load_memory: Optional[int] = None  # None: the size of the data plus 4096
        self.code_modified_ns = _DEFAULT_BLOCK_TIME_NS
        self.interface_modified_ns = _DEFAULT_BLOCK_TIME_NS
        self.data_modified_ns = _DEFAULT_BLOCK_TIME_NS
        self.last_loaded_ns = _DEFAULT_BLOCK_TIME_NS + 60 * 10**9
        self.titles: dict[int, str] = {}
        self.comments: dict[int, str] = {}
        #: The IdentES document sent as attribute 2449, or None to leave the attribute out.
        self.ident_es: Optional[str] = _DEFAULT_IDENT_ES
        #: The folders TIA Portal shows the block in, the outermost first.
        self.folder: tuple[str, ...] = ()
        #: The start values `Client.reset_to_start_values` writes; None: a zero for every byte.
        self.start_values: Optional[bytes] = None
        #: Where :attr:`data` holds the values of a block with optimized access: the first ``retain_size`` bytes
        #: are retentive and the rest are not. None: a block with standard access.
        self.retain_size: Optional[int] = None
        #: The number a PLC keeps for the layout of the block (see `s7commplus.snapshot`).
        self.layout_stamp = 0x0F10_0000_0000_0000 | number

    def add_variable(self, name: str, type_name: str, byte_offset: int, bit_offset: int = 0) -> None:
        """Register a named variable in this data block.

        Unless the block was registered with :meth:`S7CommPlusServer.register_symbolic_db`,
        its variables are what ``browse()`` lists for it and what reads and writes by
        name reach, in the order they were added.

        Args:
            name: Variable name (e.g. "temperature"), at most 255 bytes in UTF-8
            type_name: PLC type name (e.g. "Real", "Int", "Bool"), one of those
                :meth:`S7CommPlusServer.register_db` lists
            byte_offset: Byte offset within the data block, 0 to 65535
            bit_offset: For a Bool, its bit in that byte, 0 to 7

        Raises:
            ValueError: An unknown type name, a bit offset other than 0 for any
                other type, or a name or offset the type info cannot carry.
        """
        soft_type = _TYPE_NAME_MAP.get(type_name)
        if soft_type is None:
            raise ValueError(f"Unknown type name: {type_name!r}; supported are {', '.join(_TYPE_NAME_MAP)}")
        if not 0 <= bit_offset <= (7 if soft_type == SoftDataType.BOOL else 0):
            raise ValueError(f"{name!r}: bit offset {bit_offset} is not valid for a {type_name}")
        if not 0 <= byte_offset <= 0xFFFF:
            raise ValueError(f"{name!r}: byte offset {byte_offset} is outside 0..65535")
        if len(name.encode("utf-8")) > 255:
            raise ValueError(f"{name!r}: a name takes at most 255 bytes in UTF-8")
        self.variables[name] = DBVariable(name, soft_type, byte_offset, bit_offset)

    @property
    def generated_type_info_rid(self) -> Optional[int]:
        """The type-info RID of the type info generated from :attr:`variables`.

        None when there is none: the block has no variables, or it was registered with
        :meth:`S7CommPlusServer.register_symbolic_db`, whose type info is captured.
        """
        if self.type_info_rid is not None or not self.variables:
            return None
        return _TYPE_INFO_RID_BASE | (self.number & 0xFFFF)

    def type_info_object(self) -> Optional[bytes]:
        """The type object of the OMS type-info container generated from :attr:`variables`.

        It has the layout an S7-1500 (FW V2.9) sends for a standard-access DB: one member
        per variable, in the order they were added, with LIDs from 9. Its size is that of
        the variables, rounded up to an even number of bytes, as TIA Portal lays out a
        standard-access DB; :attr:`interface_modified_ns` stands in for the two ULINT
        attributes whose meaning is not known. None if the block has no generated type info
        (see :attr:`generated_type_info_rid`).
        """
        rid = self.generated_type_info_rid
        if rid is None:
            return None
        variables = list(self.variables.values())
        members = [(var.name, _vartype_element(lid, var)) for lid, var in enumerate(variables, _FIRST_MEMBER_LID)]
        end = max(var.byte_offset + (1 if var.soft_datatype == SoftDataType.BOOL else var.byte_size) for var in variables)
        return _type_object(rid, members, end + end % 2, self.interface_modified_ns, self.interface_modified_ns)

    def _symbol_table(self) -> dict[tuple[int, ...], tuple[DataType, int, int, int]]:
        """Per LID path, the wire datatype, byte offset, bit offset and size of each symbol."""
        if self.generated_type_info_rid is None:
            return self.symbols
        return {
            (lid,): (DataType(var.wire_datatype), var.byte_offset, var.bit_offset, var.byte_size)
            for lid, var in enumerate(list(self.variables.values()), _FIRST_MEMBER_LID)
        }

    def read(self, offset: int, size: int) -> bytes:
        """Read bytes from the data block.

        Raises:
            IndexError: If the range is not wholly inside the block.
        """
        with self.lock:
            self._check_range(offset, size)
            return bytes(self.data[offset : offset + size])

    def write(self, offset: int, data: bytes) -> None:
        """Write bytes to the data block.

        Raises:
            IndexError: If the range is not wholly inside the block. Nothing is written.
        """
        with self.lock:
            self._check_range(offset, len(data))
            self.data[offset : offset + len(data)] = data

    def _check_range(self, offset: int, size: int) -> None:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise IndexError(f"DB{self.number}: bytes {offset}..{offset + size} are outside the block ({len(self.data)} bytes)")

    def _part_range(self, part: int) -> range:
        """The bytes of :attr:`data` in one part of the values (see `s7commplus.snapshot.PARTS`)."""
        size = len(self.data)
        if self.retain_size is None:
            return range(size) if part == 3 else range(0)
        return {4: range(self.retain_size), 5: range(self.retain_size, size)}.get(part, range(0))

    def read_part(self, address: tuple[int, ...]) -> Optional[bytes]:
        """The PValue at an address below the actual or start values, or None when there is none."""
        type_info_rid = self.type_info_rid if self.type_info_rid is not None else self.generated_type_info_rid
        match address:
            case (Ids.DB_VALUE_ACTUAL, 1):
                return bytes([0x00, DataType.RID]) + struct.pack(">I", type_info_rid or _TYPE_INFO_RID_BASE | self.number)
            case (Ids.DB_VALUE_ACTUAL, 6):
                return bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(self.layout_stamp)
            case (Ids.DB_VALUE_ACTUAL | Ids.DB_VALUE_INITIAL, (3 | 4 | 5) as part, 0xFFFFFFF9):
                return bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(len(self._part_range(part)))
            case (Ids.DB_VALUE_ACTUAL | Ids.DB_VALUE_INITIAL as values, (3 | 4 | 5) as part):
                where = self._part_range(part)
                start = self.start_values if self.start_values is not None else bytes(len(self.data))
                with self.lock:
                    data = bytes(self.data if values == Ids.DB_VALUE_ACTUAL else start)[where.start : where.stop]
                return bytes([0x00, DataType.BLOB, 0x00]) + encode_uint32_vlq(len(data)) + data
        return None

    def write_part(self, address: tuple[int, ...], data: bytes) -> bool:
        """Write one part of the actual values; False, without writing, when the address or the size is wrong."""
        if self.read_only or len(address) != 2 or address[0] != Ids.DB_VALUE_ACTUAL or address[1] not in (3, 4, 5):
            return False
        where = self._part_range(address[1])
        if len(data) != len(where):
            return False
        with self.lock:
            self.data[where.start : where.stop] = data
        return True

    def read_variable(self, name: str) -> tuple[int, bytes]:
        """Read a named variable.

        Returns:
            Tuple of (wire_datatype, raw_bytes)
        """
        var = self.variables.get(name)
        if var is None:
            raise KeyError(f"Variable not found: {name!r}")
        raw = self.read(var.byte_offset, var.byte_size)
        return var.wire_datatype, raw

    def write_variable(self, name: str, data: bytes) -> None:
        """Write a named variable."""
        var = self.variables.get(name)
        if var is None:
            raise KeyError(f"Variable not found: {name!r}")
        self.write(var.byte_offset, data)

    def read_symbol(self, lids: tuple[int, ...]) -> Optional[bytes]:
        """The PValue a symbolic read of ``lids`` returns, or None when this block has no such symbol."""
        # Unverified: no capture shows the PValue types of these replies (RID for LID 1, the symbol's
        # own type otherwise); the clients use only the value bytes. A STRING or WSTRING goes out as
        # a PLC sends it: a USINT or UINT array of [max length, length, characters...] (s7commplus-lean
        # Tests.lean, testArrayFlag80: a CPU 1512SP F-1 PN FW V1.8.4, which also sets flag 0x80).
        type_info_rid = self.type_info_rid if self.type_info_rid is not None else self.generated_type_info_rid
        if lids == (1,) and type_info_rid is not None:
            return encode_pvalue_typed(DataType.RID, struct.pack(">I", type_info_rid))
        symbol = self._symbol_table().get(lids)
        if symbol is None:
            return None
        datatype, byte_offset, bit_offset, size = symbol
        raw = self.read(byte_offset, size)
        if datatype == DataType.BOOL:
            raw = bytes([(raw[0] >> bit_offset) & 1])
        elif datatype in _STRING_READ_ELEMENTS:
            return encode_pvalue_array(_STRING_READ_ELEMENTS[datatype], raw)
        return encode_pvalue_typed(datatype, raw)

    def write_symbol(self, lids: tuple[int, ...], data: bytes) -> bool:
        """Write the symbol ``lids``. False, with nothing written, when there is none or ``data`` is the wrong size."""
        symbol = self._symbol_table().get(lids)
        if symbol is None or len(data) != symbol[3]:
            return False
        datatype, byte_offset, bit_offset, _size = symbol
        if datatype != DataType.BOOL:
            self.write(byte_offset, data)
            return True
        with self.lock:  # one read-modify-write, so a concurrent write to a neighbouring bit is not lost
            mask = 1 << bit_offset
            self.data[byte_offset] = self.data[byte_offset] | mask if data[0] else self.data[byte_offset] & ~mask
        return True


#: Takes over a connection the emulator does not serve itself: the client socket,
#: with nothing read from it yet, and the client address. See ``classic_handler``.
ConnectionHandler = Callable[[socket.socket, tuple[str, int]], None]


def forward_to(host: str, port: int) -> ConnectionHandler:
    """A ``classic_handler`` that relays each connection to ``host:port``.

    Use it to put another server, such as a classic S7 server listening on a
    local port, behind the same port as the S7CommPlus emulator. The relay
    copies bytes both ways until either side closes, so the other server sees
    the connection from its first byte.
    """

    def relay(client: socket.socket, address: tuple[str, int]) -> None:
        with socket.create_connection((host, port)) as upstream:
            client.settimeout(None)
            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            back = threading.Thread(target=_pump, args=(upstream, client), daemon=True, name=f"s7commplus-relay-{address}")
            back.start()
            _pump(client, upstream)
            back.join()

    return relay


def _pump(source: socket.socket, sink: socket.socket) -> None:
    """Copy bytes from source to sink until source closes, then shut down both directions."""
    try:
        while chunk := source.recv(65536):
            sink.sendall(chunk)
    except OSError:
        pass
    finally:
        for sock in (sink, source):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


# The CPU objects whose variables a GetMultiVariables can read, and what they return by default: the values of a
# TIA Portal V21 capture of a CPU 1512SP F-1 PN FW V1.8.4 (2026-12-30).
_CPU_OBJECTS = (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.NATIVE_THE_CARD_READER_WRITER_RID, Ids.NATIVE_THE_CPU_EXEC_UNIT_RID)
_CPU_VARIABLES: dict[tuple[int, int], int] = {
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_LOAD_MEMORY_SIZE): 12_593_152,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_LOAD_MEMORY_USED): 451_247,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_RETAIN_MEMORY_SIZE): 90_784,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_RETAIN_MEMORY_USED): 1_820,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_WORK_MEMORY_SIZE): 1_355_776,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_WORK_MEMORY_USED): 49_535,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_CODE_MEMORY_SIZE): 307_200,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_CODE_MEMORY_USED): 10_287,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_DATA_MEMORY_SIZE): 1_048_576,
    (Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_DATA_MEMORY_USED): 39_248,
    (Ids.NATIVE_THE_CARD_READER_WRITER_RID, Ids.CARD_READER_WRITER_CARD_SIZE): 12_593_152,
    (Ids.NATIVE_THE_CARD_READER_WRITER_RID, Ids.CARD_READER_WRITER_CARD_USED): 1_661_440,
    (Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, Ids.CPU_EXEC_UNIT_CYCLE_MONITORING_TIME): 150_000_000,
    (Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, Ids.CPU_EXEC_UNIT_MINIMUM_CYCLE_TIME): 1_000_000,
    (Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, Ids.CPU_EXEC_UNIT_LONGEST_CYCLE_TIME): 6_255_244,
    (Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, Ids.CPU_EXEC_UNIT_SHORTEST_CYCLE_TIME): 1_737_031,
    (Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, Ids.CPU_EXEC_UNIT_CURRENT_CYCLE_TIME): 2_434_351,
}

#: What a CPU 1511-1 PN FW V2.9.9 lets its clients ask for (attribute 1037 and 1081 of RID 201), by array and element.
_COMMUNICATION_LIMITS: dict[tuple[int, int], int] = {
    (Ids.SYSTEM_LIMITS, 0): 250,
    (Ids.SYSTEM_LIMITS, 1): 2000,
    (Ids.SYSTEM_LIMITS, 2): 524_288,
    (Ids.SYSTEM_LIMITS, 1000): 100,
    (Ids.SYSTEM_LIMITS, 1001): 100,
    (Ids.FREE_ITEMS, 0): 250,
    (Ids.FREE_ITEMS, 1): 2000,
    (Ids.FREE_ITEMS, 2): 524_288,
}

#: The text lists of the emulator by language, then number, then value: made up, in the shape of TIA's system text lists.
_DEFAULT_TEXT_LISTS: dict[int, dict[int, dict[int, str]]] = {
    0: {2: {0: "-"}},
    1031: {2: {1: "STOP", 2: "RUN"}, 300: {0: "geschlossen", 1: "offen"}},
    1033: {2: {1: "STOP", 2: "RUN"}, 300: {0: "closed", 1: "open"}},
}

#: The alarm texts of the emulator by language, then `Alarm.cpu_alarm_id`: one made-up alarm of an FB2.
_DEFAULT_ALARM_TEXTS = {
    1031: {0x8A37_0002_0001_0000: AlarmText(1031, "Ventil @1%d@", "Ventil @1%d@ ist @2%t#300K@", ("",) * 9)},
    1033: {0x8A37_0002_0001_0000: AlarmText(1033, "Valve @1%d@", "Valve @1%d@ is @2%t#300K@", ("",) * 9)},
}


class S7CommPlusServer:
    """S7CommPlus PLC emulator for testing.

    Emulates an S7-1200/1500 PLC with:
    - Internal data block storage with named variables
    - S7CommPlus protocol handling (V1, V2, and V3)
    - V2 TLS and V3 HMAC support with IntegrityId tracking
    - Multi-client support (threaded)
    - CPU state management
    - Data subscriptions, notified when a sampled value changes
    """

    #: Seconds a client socket waits for data before the request loop gives up on it.
    _client_timeout: float = 5.0

    def __init__(
        self,
        protocol_version: int = ProtocolVersion.V1,
        public_key_fingerprint: Optional[str] = None,
        session_challenge: Optional[bytes] = None,
        session_key: Optional[bytes] = None,
        renewal_session_keys: Sequence[bytes] = (),
        rst_after_symbolic_read: bool = False,
        v1_integrity_id_after_body: bool = True,
        max_response_pdu: Optional[int] = None,
        max_request_bytes: Optional[int] = None,
        device_string: Optional[str] = None,
        protection_level: Optional[int] = None,
        password: Optional[str] = None,
        username: str = "",
        legitimated_level: int = AccessLevel.NONE,
        classic_handler: Optional[ConnectionHandler] = None,
    ) -> None:
        """Create the emulator.

        Args:
            classic_handler: Takes over each connection whose COTP Connection Request
                asks for a two-byte (classic rack/slot) called TSAP, as a real
                S7-1200/1500 answers classic S7 and S7CommPlus on the same port. It
                is called on the connection's own thread with the client socket,
                from which nothing has been read yet, and the client address. The
                socket comes with the emulator's 5 second receive timeout set; it is
                closed when the handler returns, and shut down by :meth:`stop`. :func:`forward_to` relays such
                connections to another server. Without a handler the emulator
                serves every connection as S7CommPlus, as before.
        """
        self._classic_handler = classic_handler
        self._data_blocks: dict[int, DataBlock] = {}
        self._program_objects: dict[int, tuple[int, Optional[str], Optional[int], int]] = {}
        self._type_info_reply: Optional[bytes] = None  # set by register_symbolic_db()
        self._explore_documents: dict[int, list[tuple[int, bytes]]] = {}
        self._cpu_state = CPUState.RUN
        self._protocol_version = protocol_version

        #: What GetVarSubStreamed on object 49 returns per I&M address: the record with
        #: its PROFINET block header. Tests may replace or remove records.
        self.identification_records: dict[int, bytes] = default_identification_records()
        #: The module name returned for theCPUcommon's ObjectVariableTypeName (233).
        self.module_name: Optional[str] = "PLC_1"
        #: The station name the CPU object (RID 0x30) carries in its ObjectVariableTypeName; None leaves it out.
        self.station_name: Optional[str] = "PLC_1"
        #: The network parameters of interface X1 (RID 0x4D); None makes the object unknown.
        self.network_parameters: Optional[NetworkParameters] = NetworkParameters(
            "192.168.0.1", "255.255.255.0", "0.0.0.0", "plc_1"
        )
        #: Identification and clock addresses this emulator refuses with ACCESS_DENIED,
        #: as a protected PLC does before a login.
        self.refused_reads: set[int] = set()
        #: The clock (``Ids.CPU_COMMON_TIME``) in nanoseconds since 1970 UTC; a SetVariable changes it.
        self.plc_time_ns: int = 1_796_000_000 * 1_000_000_000
        #: The memory sizes and cycle times (ns) that reads of the CPU objects return, by (object, variable):
        #: those of a CPU 1512SP F-1 PN FW V1.8.4. A variable that is removed is refused.
        self.cpu_variables: dict[tuple[int, int], int] = dict(_CPU_VARIABLES)
        #: The communication limits, by (array, element) of RID 201: those of a CPU 1511-1 PN FW V2.9.9.
        self.communication_limits: dict[tuple[int, int], int] = dict(_COMMUNICATION_LIMITS)
        #: The text lists by language (LCID, 0 for no language), then number, then value. Its languages are the project's.
        self.text_lists: dict[int, dict[int, dict[int, str]]] = copy.deepcopy(_DEFAULT_TEXT_LISTS)
        #: The numbers of the text lists that have a name.
        self.text_list_names: dict[str, int] = {"SYSTEM_SDiagS7P_CPUTextLib": 2}
        #: The configured alarm texts by language, then `Alarm.cpu_alarm_id`.
        self.alarm_texts: dict[int, dict[int, AlarmText]] = copy.deepcopy(_DEFAULT_ALARM_TEXTS)
        #: The alarm classes the program lists.
        self.alarm_classes: tuple[AlarmClass, ...] = (AlarmClass(34, "No Acknowledgement", 0, False),)
        #: The trace jobs by object id. One that is enabled has recorded :attr:`trace_samples` at once.
        self.traces: dict[int, Trace] = {}
        self.trace_samples: bytes = b"\x00\x01\x02\x03"
        #: The trace measurements on the memory card by object id.
        self.stored_traces: dict[int, StoredTrace] = {}
        #: The values a block watch reports, whatever it asked for.
        self.block_watch_data: bytes = bytes.fromhex("80000001 00000002 00000000")
        self._next_session_id = 1
        self._engineering_sessions: set[int] = set()  # those that asked for ServerSession.Role 1
        # Subscription containers and subscriptions, numbered apart from the sessions.
        self._next_object_id = _FIRST_OBJECT_ID

        self._server_socket: Optional[socket.socket] = None
        self._port = 0
        self._server_thread: Optional[threading.Thread] = None
        self._client_threads: list[threading.Thread] = []
        self._running = False
        self._lock = threading.Lock()
        self._event_callback: Optional[Callable[..., None]] = None
        #: Sockets the classic handler holds; stop() shuts them down.
        self._handed_off: set[socket.socket] = set()

        # TLS configuration (V2)
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._tls_files: tuple[str, str, Optional[str]] = ("", "", None)
        self._use_tls: bool = False

        # SessionKey handshake emulation — when both are set, the server
        # emits them in the CreateObject response and accepts the subsequent
        # SetMultiVariables (SecurityKey + ServerSessionVersion echo) and
        # the post-auth legitimation flow (GetVarSubStreamed 303 / SetVarSubStreamed 1846).
        self._public_key_fingerprint = public_key_fingerprint
        self._session_challenge = session_challenge
        if session_key is not None and len(session_key) < 24:
            raise ValueError("session_key must contain at least 24 bytes")
        # An emulator cannot recover the client's random key from a blob
        # encrypted for a real Siemens PLC. Tests may therefore provide the
        # negotiated key explicitly to exercise V3 framing end to end.
        self._session_key = session_key
        self._accepted_session_key_setups = 0
        # The same goes for a renewal: tests provide the keys it will negotiate, in
        # order. Without one, a renewal is refused. The key is shared by all
        # connections, so a renewal only suits a server with one client.
        self._renewal_session_keys = list(renewal_session_keys)
        self._pending_session_key: Optional[bytes] = None
        self._accepted_session_key_renewals = 0

        # When True, the server closes the TCP connection after responding
        # to a GetMultiVariables request (emulating firmware like S7-1200
        # FW V4.1 that RSTs the session after a symbolic read).
        self._rst_after_symbolic_read = rst_after_symbolic_read

        # V1 SessionKey PLCs seen so far (S7-1200 FW V4.2, S7-1500 FW 2.6,
        # PLCSIM) put the response IntegrityId after the body of reads and
        # around the legitimation write; the client's default V1 profile
        # expects that. False leads every response with it instead, the layout
        # that connect(legacy_s7_1500=False) expects. No V1 SessionKey PLC has
        # been seen using it, so it exists to test that client profile.
        self._v1_integrity_id_after_body = v1_integrity_id_after_body

        # When set, a response after session setup whose application data is longer
        # than this is split over several PDUs with the trailer only after the last,
        # as a PLC splits a large response (V3: see _protect_v3_fragments).
        if max_response_pdu is not None and max_response_pdu <= 0:
            raise ValueError("max_response_pdu must be positive")
        self._max_response_pdu = max_response_pdu

        # When set, the server closes the connection on a request frame longer
        # than this many bytes, as PLCSIM Advanced does past about 1 KB. The frame
        # is counted as the clients' max_request_bytes counts it: from the frame
        # header to the trailer, after TLS decryption, including any V3 HMAC.
        # Tests use it to catch a request the client failed to split.
        if max_request_bytes is not None and max_request_bytes <= 0:
            raise ValueError("max_request_bytes must be positive")
        self._max_request_bytes = max_request_bytes

        # Password protection as a real PLC reports and checks it over TLS (V2/V3);
        # see docs/server-emulator.rst. All of it is opt-in: without these arguments the
        # emulator answers as before.
        #
        # ``device_string`` is the PAOM string (``1;6ES7 512-1DK01-0AB0 ;V2.9``) a
        # real PLC sends in its ServerSessionVersion Struct, element 319. The client
        # reads the order number and firmware from it, and picks the legacy or the
        # new legitimation exchange by the firmware. Without it the
        # ServerSessionVersion stays a bare UDInt, which carries no device string.
        self._device_string = device_string
        # ``protection_level`` is what a read of the session's effective protection
        # level (``Ids.EFFECTIVE_PROTECTION_LEVEL``) returns (see ``AccessLevel``).
        # Without it that read is not answered with a level.
        if protection_level is not None and not 0 <= protection_level <= 0xFFFFFFFF:
            raise ValueError("protection_level must be a UDInt")
        self._protection_level = protection_level
        # ``password`` (and for the new exchange with a user, ``username``) is the one
        # a legitimation answer must match. A matching answer lowers the session's
        # level to ``legitimated_level``; a CPU 1512SP F-1 PN went from 3 to 0 on the
        # right password of its local user. Each session starts at ``protection_level``.
        if password is not None and protection_level is None:
            raise ValueError("password needs a protection_level to report")
        self._password = password
        self._username = username
        self._legitimated_level = legitimated_level
        self._legitimation: dict[int, _SessionLegitimation] = {}

    @property
    def port(self) -> int:
        """The TCP port the server listens on while it runs, else 0.

        With ``start(port=0)`` the OS picks a free port at bind time, so tests
        can run emulators side by side without choosing ports in advance.
        """
        return self._port

    @property
    def cpu_state(self) -> CPUState:
        return self._cpu_state

    @cpu_state.setter
    def cpu_state(self, state: CPUState) -> None:
        self._cpu_state = state

    def register_db(
        self,
        db_number: int,
        variables: Mapping[str, tuple[str, int] | tuple[str, int, int]],
        size: int = 1024,
        *,
        read_only: bool = False,
    ) -> DataBlock:
        """Register a data block with named variables.

        ``browse()`` lists the variables, and reads and writes by name reach them: the
        emulator generates the block's type info from them, in the layout an S7-1500
        sends for a standard-access DB (see :meth:`DataBlock.type_info_object`). A
        block without variables is not browsable, as before.

        Args:
            db_number: Data block number (e.g. 1 for DB1)
            variables: Dict mapping variable name to (type_name, byte_offset) or, for a
                Bool, (type_name, byte_offset, bit_offset), e.g.
                {"temperature": ("Real", 0), "count": ("Int", 4), "running": ("Bool", 6, 3)}.
                The types are Bool, Byte, Char, Word, Int, DWord, DInt, Real, LReal,
                USInt, UInt, UDInt, SInt, ULInt, LInt, LWord, String (a String[254],
                256 bytes) and WString (a WString[254], 512 bytes).
            size: Data block size in bytes
            read_only: Refuse every client write to the block with an item error

        Returns:
            The created DataBlock

        Raises:
            ValueError: An unknown type name, a bit offset on a type other than Bool, or
                a block whose type info would share its RID with a type object of the
                type-info reply registered with :meth:`register_symbolic_db`.

        Example::

            server.register_db(1, {
                "temperature": ("Real", 0),
                "pressure": ("Real", 4),
                "running": ("Bool", 8),
                "alarm": ("Bool", 8, 1),
                "count": ("DInt", 10),
            })
        """
        db = DataBlock(db_number, size)
        for name, (type_name, offset, *bit) in variables.items():
            if len(bit) > 1:
                raise ValueError(f"{name!r}: expected (type_name, byte_offset) or (type_name, byte_offset, bit_offset)")
            db.add_variable(name, type_name, offset, *bit)
        rid = db.generated_type_info_rid
        if rid is not None and rid in _captured_type_rids(self._type_info_reply):
            raise ValueError(f"The registered type-info reply already holds type object 0x{rid:08X} of DB{db_number}")
        db.read_only = read_only
        self._data_blocks[db_number] = db
        return db

    def register_raw_db(self, db_number: int, data: bytearray, *, read_only: bool = False) -> DataBlock:
        """Register a data block with raw data (no named variables).

        Args:
            db_number: Data block number
            data: Initial data block content
            read_only: Refuse every client write to the block with an item error

        Returns:
            The created DataBlock
        """
        db = DataBlock(db_number, len(data))
        db.data = data
        db.read_only = read_only
        self._data_blocks[db_number] = db
        return db

    def register_symbolic_db(
        self,
        db_number: int,
        data: bytearray,
        type_info_rid: int,
        type_info_reply: bytes,
        symbols: Mapping[tuple[int, ...], tuple[str, int, int]],
        *,
        read_only: bool = False,
    ) -> DataBlock:
        """Register a data block that browse() and symbolic reads and writes can reach.

        The emulator does not lay out the block itself: the caller supplies both the
        type info and where each symbol lives, normally taken from one real PLC.

        Args:
            db_number: Data block number.
            data: Initial data block content.
            type_info_rid: The type-info RID a symbolic read of LID 1 returns.
            type_info_reply: The body of the reply (after the response header) to an
                EXPLORE of the OMS type-info container, sent as it is. A server has
                one, so a second symbolic DB must bring the same reply.
            symbols: Per LID path after the DB (``(0x28, 1)`` for access id ``28.1``),
                the type name (``"Bool"``, ``"Int"``, ...), byte offset and bit offset.
                A Bool reads and writes its one bit; any other type its whole bytes.
            read_only: Refuse every client write to the block with an item error.

        Returns:
            The created DataBlock

        Raises:
            ValueError: An unknown type name, or a type-info reply other than the one
                already registered.
        """
        if self._type_info_reply is not None and self._type_info_reply != type_info_reply:
            raise ValueError("This server already serves a different type-info reply")
        resolved: dict[tuple[int, ...], tuple[DataType, int, int, int]] = {}
        for lids, (type_name, byte_offset, bit_offset) in symbols.items():
            soft_type = _TYPE_NAME_MAP.get(type_name)
            if soft_type is None:
                raise ValueError(f"Unknown type name: {type_name!r}")
            wire_type, size = _SOFT_TO_WIRE[soft_type]
            resolved[tuple(lids)] = (DataType(wire_type), byte_offset, bit_offset, size)
        db = self.register_raw_db(db_number, data, read_only=read_only)
        db.type_info_rid = type_info_rid
        db.symbols = resolved
        self._type_info_reply = type_info_reply
        return db

    def register_program_object(
        self, rid: int, class_id: int, name: Optional[str] = None, number: Optional[int] = None, class_flags: int = 0
    ) -> None:
        """Register a program object other than a data block, such as an FB, an OB or a UDT.

        EXPLORE replies list it after the data blocks, with its name as the only
        attribute, and an EXPLORE of its RID succeeds. It holds no data.

        Args:
            rid: Relation ID of the object, e.g. ``0x8A120001`` for FB 1.
            class_id: ClassId of the object, e.g. `Ids.FB_CLASS_RID`.
            name: ObjectVariableTypeName; None sends the object without a name, as a PLC
                does for some system objects.
            number: Block.BlockNumber, sent as a UInt as an S7-1500 sends it; None leaves it out.
            class_flags: ClassFlags of the object, e.g. ``0x40000020`` for a failsafe block of an S7-1500F.

        Raises:
            ValueError: If the object is a data block; register those with :meth:`register_db`.

        Example::

            server.register_program_object(0x8A120001, Ids.FB_CLASS_RID, "FB1")
        """
        if class_id == Ids.DB_CLASS_RID:
            raise ValueError("Data blocks must be registered with register_db() instead")
        self._program_objects[rid] = (class_id, name, number, class_flags)

    def add_explore_document(self, rid: int, attribute: int, dictionary: int, xml: str) -> None:
        """Attach an XML document, compressed against a preset dictionary, to an object in the EXPLORE reply of the program.

        An EXPLORE of the program then lists `rid` with its documents as attributes, whatever
        attributes the request asked for: the line comments as a sparse BLOB array, the others
        as BLOBs. The object must be a registered data block or program object, or a process
        area, which the program then lists too: the EXPLORE of another object, such as the
        program, which lists every other object, cannot carry documents.

        Example::

            server.add_explore_document(0x8A0E0001, Ids.DATA_INTERFACE_LINE_COMMENTS, 0x3C55436A, line_comments_xml)

        Args:
            rid: Relation ID of the object, e.g. ``0x8A0E0001`` for DB 1 or `Ids.NATIVE_THE_I_AREA_RID`.
            attribute: Attribute ID to send the document as, e.g. `Ids.DATA_INTERFACE_LINE_COMMENTS`.
            dictionary: Adler-32 of the preset dictionary, a key of `s7commplus.zlib_dicts.ZLIB_DICTIONARIES`.
            xml: The document.

        Raises:
            ValueError: If `rid` is none of these objects, or `dictionary` is not a preset dictionary.
        """
        is_db = rid & 0xFFFF0000 == Ids.DB_ACCESS_AREA_BASE and rid & 0xFFFF in self._data_blocks
        if not (is_db or rid in self._program_objects or any(rid == area for _, area, _ in PROCESS_AREAS)):
            raise ValueError(f"Object 0x{rid:08X} is not a registered data block or program object, nor a process area")
        if dictionary not in ZLIB_DICT_IDENTITIES:
            raise ValueError(f"0x{dictionary:08X} is not a preset dictionary")
        self._explore_documents.setdefault(rid, []).append((attribute, compress_blob(xml, ZLIB_DICT_IDENTITIES[dictionary])))

    def get_db(self, db_number: int) -> Optional[DataBlock]:
        """Get a registered data block."""
        return self._data_blocks.get(db_number)

    def start(
        self,
        host: str = "0.0.0.0",
        port: int = 11020,
        use_tls: bool = False,
        tls_cert: Optional[str] = None,
        tls_key: Optional[str] = None,
        tls_ca: Optional[str] = None,
    ) -> None:
        """Start the server.

        Args:
            host: Bind address
            port: TCP port to listen on; 0 lets the OS pick one (see :attr:`port`)
            use_tls: Whether to wrap client sockets with TLS after InitSSL
            tls_cert: Path to server TLS certificate (PEM)
            tls_key: Path to server private key (PEM)
            tls_ca: Path to CA certificate for client verification (PEM)
        """
        if self._running:
            raise RuntimeError("Server is already running")

        self._use_tls = use_tls
        if use_tls:
            if not tls_cert or not tls_key:
                raise ValueError("TLS requires tls_cert and tls_key")
            self._tls_files = (tls_cert, tls_key, tls_ca)
            self._ssl_context = self._new_ssl_context()

        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            exclusive: Optional[int] = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if exclusive is not None:
                # On Windows SO_REUSEADDR lets a second socket bind a port that
                # is already listening, so two emulators would share one port and
                # clients could reach the wrong one. Windows rebinds a port in
                # TIME_WAIT without SO_REUSEADDR anyway.
                server_socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            else:
                server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.settimeout(1.0)
            server_socket.bind((host, port))
            server_socket.listen(5)
        except OSError:
            server_socket.close()
            raise
        self._server_socket = server_socket
        self._port = server_socket.getsockname()[1]

        self._running = True
        self._server_thread = threading.Thread(target=self._server_loop, daemon=True, name="s7commplus-server")
        self._server_thread.start()
        logger.info(f"S7CommPlus server started on {host}:{self._port} (TLS={use_tls}, V{self._protocol_version})")

    def _new_ssl_context(self) -> ssl.SSLContext:
        """A server TLS context for the certificate, key and CA given to :meth:`start`."""
        tls_cert, tls_key, tls_ca = self._tls_files
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(_S7_CIPHERS)
        _set_s7_groups(context)
        context.load_cert_chain(tls_cert, tls_key)
        if tls_ca:
            context.load_verify_locations(tls_ca)
            context.verify_mode = ssl.CERT_REQUIRED
        else:
            context.verify_mode = ssl.CERT_NONE
        return context

    def _tls_handshake_with_oms_secret(self, sock: socket.socket) -> tuple[Any, Any, Any, Optional[bytes]]:
        """The TLS handshake of one connection, plus its OMS exporter secret when a ``password`` is set.

        The new legitimation answer is encrypted with that secret. CPython's ssl
        cannot export it, so, as the clients do, the handshake runs on a context of
        its own whose key log holds this session only.
        """
        if self._password is None:
            return (*self._server_tls_handshake(sock), None)
        context = self._new_ssl_context()
        with _tls_key_log(context) as keylog_path:
            ssl_obj, in_bio, out_bio = self._server_tls_handshake(sock, context)
            return ssl_obj, in_bio, out_bio, _derive_oms_secret(ssl_obj, keylog_path)

    def stop(self) -> None:
        """Stop the server."""
        self._running = False

        if self._server_socket:
            try:
                self._server_socket.close()
            except Exception:
                pass
            self._server_socket = None
        self._port = 0

        if self._server_thread:
            self._server_thread.join(timeout=5.0)
            self._server_thread = None

        with self._lock:
            handed_off = list(self._handed_off)
        for sock in handed_off:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        for t in self._client_threads:
            t.join(timeout=2.0)
        self._client_threads.clear()

        logger.info("S7CommPlus server stopped")

    def _server_loop(self) -> None:
        """Main server accept loop."""
        while self._running:
            try:
                if self._server_socket is None:
                    break
                client_sock, address = self._server_socket.accept()
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                logger.info(f"Client connected from {address}")
                t = threading.Thread(
                    target=self._handle_client,
                    args=(client_sock, address),
                    daemon=True,
                    name=f"s7commplus-client-{address}",
                )
                self._client_threads.append(t)
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break

    def _handle_client(self, client_sock: socket.socket, address: tuple[str, int]) -> None:
        """Handle a single client connection."""
        # The session this connection created, whose protection state goes with it.
        legitimation_session: Optional[int] = None
        try:
            client_sock.settimeout(self._client_timeout)

            if self._classic_handler is not None:
                called_tsap = self._peek_called_tsap(client_sock)
                if called_tsap is not None and len(called_tsap) == 2:
                    logger.info(f"Handing classic S7 client {address} (TSAP {called_tsap.hex()}) to the classic handler")
                    with self._lock:
                        self._handed_off.add(client_sock)
                    try:
                        self._classic_handler(client_sock, address)
                    finally:
                        with self._lock:
                            self._handed_off.discard(client_sock)
                    return

            # Step 1: COTP handshake
            if not self._handle_cotp_connect(client_sock):
                return

            # Step 2: S7CommPlus session
            session_id = 0
            # Per-client IntegrityId tracking (V2+)
            integrity_id_read = 0
            integrity_id_write = 0
            # Per-client TLS state (None until activated). Like a real S7-1500, TLS records
            # are tunneled inside COTP DT frames — the TPKT/COTP headers stay unencrypted.
            tls: dict[str, Any] = {"obj": None, "in": None, "out": None}
            oms_secret: Optional[bytes] = None
            # The session's subscription containers and subscriptions, and the frame version
            # its notifications use: that of its replies.
            objects = _SessionObjects()
            notification_version = self._protocol_version

            def recv_app_frame() -> Optional[bytes]:
                if tls["obj"] is None:
                    return self._recv_s7commplus_frame(client_sock)
                # Records received earlier come first: a COTP data unit can hold more than one,
                # such as the client's Finished and its first request.
                while True:
                    try:
                        return bytes(tls["obj"].read(65536))
                    except ssl.SSLWantReadError:
                        more = self._recv_s7commplus_frame(client_sock)
                        if more is None:
                            return None
                        tls["in"].write(more)

            def send_app_frame(data: bytes, frame_version: int, split: bool) -> None:
                size = len(data) or 1
                if split and self._max_response_pdu is not None:
                    size = self._max_response_pdu
                pieces = [data[start : start + size] for start in range(0, len(data), size)] or [b""]
                if frame_version == ProtocolVersion.V3:
                    if self._session_key is None:
                        raise ConnectionError("V3 response requested without a session key")
                    bodies = self._protect_v3_fragments(self._session_key, pieces)
                else:
                    bodies = pieces
                frames = [encode_header(frame_version, len(body)) + body for body in bodies]
                frames[-1] += struct.pack(">BBH", 0x72, frame_version, 0x0000)
                for frame in frames:
                    if tls["obj"] is None:
                        self._send_cotp_dt_raw(client_sock, frame)
                    else:
                        tls["obj"].write(frame)
                        out = tls["out"].read()
                        if out:
                            self._send_cotp_dt_raw(client_sock, out)

            def send_notifications() -> None:
                for notification in self._due_notifications(objects, time.monotonic()):
                    send_app_frame(notification, notification_version, False)

            def request_waiting() -> bool:
                """Wait until a request arrives or a subscription falls due; True for a request."""
                due = objects.next_due()
                if due is None or (tls["obj"] is not None and (tls["obj"].pending() or tls["in"].pending)):
                    return True
                timeout = min(max(due - time.monotonic(), 0.0), self._client_timeout)
                readable, _, _ = select.select([client_sock], [], [], timeout)
                return bool(readable)

            while self._running:
                try:
                    if not request_waiting():
                        send_notifications()
                        continue
                    data = recv_app_frame()
                    if data is None:
                        break
                    if self._max_request_bytes is not None and len(data) > self._max_request_bytes:
                        logger.warning(
                            f"Closing connection to {address}: {len(data)}-byte request exceeds {self._max_request_bytes} bytes"
                        )
                        break

                    request_version, data_length, hdr_consumed = decode_header(data)
                    if request_version == ProtocolVersion.V3:
                        if self._session_key is None:
                            raise ConnectionError("V3 request received without a session key")
                        protected = data[hdr_consumed : hdr_consumed + data_length]
                        request_data = self._verify_v3_data(protected, self._session_key)
                        # _process_request consumes a normal S7CommPlus frame.
                        data = encode_header(request_version, len(request_data)) + request_data

                    # Decode the request function code once (used for TLS + IntegrityId).
                    func_code = None
                    session_setup_write = False
                    try:
                        _, _, hdr_consumed = decode_header(data)
                        payload = data[hdr_consumed:]
                        if len(payload) >= 14:
                            func_code = struct.unpack_from(">H", payload, 3)[0]
                            if func_code == FunctionCode.SET_MULTI_VARIABLES:
                                session_setup_write = self._is_session_setup_write(payload[14:])
                    except (ValueError, struct.error):
                        pass

                    # The clients read the session-setup replies (InitSSL, CreateObject,
                    # the session setup write) as one PDU, so only later responses are split.
                    split_response = (
                        session_id != 0
                        and func_code not in (FunctionCode.INIT_SSL, FunctionCode.CREATE_OBJECT)
                        and not session_setup_write
                    )

                    # The CreateObject that opens the session; later ones create subscriptions.
                    opens_session = func_code == FunctionCode.CREATE_OBJECT and session_id == 0
                    response, rst = self._process_request(
                        data, session_id, integrity_id_read, integrity_id_write, objects=objects
                    )
                    if response is not None:
                        if session_id == 0 and len(response) >= 14:
                            session_id = struct.unpack_from(">I", response, 9)[0]
                        if opens_session and self._protection_level is not None:
                            object_ids, _, _ = parse_create_object_session_id(response[10:])
                            if object_ids:
                                legitimation_session = object_ids[0]
                                if oms_secret is not None:
                                    self._session_legitimation(legitimation_session).oms_secret = oms_secret
                        if request_version == ProtocolVersion.V3 and func_code is not None:
                            counter = integrity_id_read if func_code in READ_FUNCTION_CODES else integrity_id_write
                            response = self._keyed_response(data, response, func_code, counter)
                        notification_version = (
                            request_version if request_version == ProtocolVersion.V3 else self._protocol_version
                        )
                        send_app_frame(response, notification_version, split_response)
                        if self._pending_session_key is not None:
                            # The reply went out under the old key; the next request uses the new one.
                            self._session_key, self._pending_session_key = self._pending_session_key, None
                    # Notifications follow the reply, so a new subscription's initial values
                    # come right after its CreateObject reply.
                    send_notifications()

                    if rst:
                        logger.debug(f"RST emulation: closing connection to {address}")
                        break

                    # Activate TLS right after the InitSSL response, tunneled inside COTP.
                    if (
                        tls["obj"] is None
                        and self._use_tls
                        and self._ssl_context is not None
                        and func_code == FunctionCode.INIT_SSL
                    ):
                        tls["obj"], tls["in"], tls["out"], oms_secret = self._tls_handshake_with_oms_secret(client_sock)
                        logger.debug(f"TLS activated (COTP-tunneled) for client {address}")

                    # Update IntegrityId counters based on function code (V2+).
                    if (
                        (self._protocol_version >= ProtocolVersion.V2 or request_version == ProtocolVersion.V3)
                        and session_id != 0
                        and func_code is not None
                    ):
                        if func_code in READ_FUNCTION_CODES:
                            integrity_id_read = (integrity_id_read + 1) & 0xFFFFFFFF
                        elif func_code != FunctionCode.INIT_SSL and not opens_session:
                            # A subscription CreateObject uses the write counter, as the clients do.
                            integrity_id_write = (integrity_id_write + 1) & 0xFFFFFFFF

                except socket.timeout:
                    continue
                except (ConnectionError, OSError):
                    break

        except Exception as e:
            logger.debug(f"Client handler error: {e}")
        finally:
            if legitimation_session is not None:
                with self._lock:
                    self._legitimation.pop(legitimation_session, None)
            try:
                client_sock.close()
            except Exception:
                pass
            logger.info(f"Client disconnected: {address}")

    def _keyed_response(self, request: bytes, response: bytes, func_code: int, counter: int) -> bytes:
        """Put the IntegrityId into the reply to a request of a SessionKey (V3) session.

        ``request`` is the request frame without its V3 envelope, ``response`` the reply
        from :meth:`_process_request`, and ``counter`` the client's counter for the
        function as the emulator tracks it. Where the id goes depends on the key family
        and function; its value is what a real PLC sends (``_reply_integrity_id``).
        """
        response_integrity_id = counter
        # Answer with the id a real PLC sends: the request's id plus its sequence number
        # (_reply_integrity_id). A request without an id keeps the emulator's counter, as
        # before. So does PLCSIM's key family (03): no capture fixes its values, and this
        # emulator leads its write replies with the id where PLCSIM puts it after the body
        # (_integrity_id_follows_body), so the clients read the id as the return value,
        # which only the counter's 0 on a session's first write passes.
        replied = _keyed_reply_integrity_id(request)
        if replied is not None and self._key_family() != _PLCSIM_KEY_FAMILY:
            response_integrity_id = replied
        v1_after_body = self._protocol_version == ProtocolVersion.V1 and self._v1_integrity_id_after_body
        if v1_after_body and self._is_s7_1500_key() and func_code in _FAMILY_00_FILLED_REPLIES:
            # A CPU 1512SP F-1 PN FW V1.8.4 and a CPU 1511-1 PN FW V2.9.9 (key family 00)
            # end every captured GetMultiVariables, SetMultiVariables, SetVariable and
            # GetVarSubstreamed reply with the IntegrityId and four zero bytes, after the
            # body, which starts with the return value (2026-12-06, s7commplus-lean
            # docs/plans/implementation.md, "Captured on 2026-12-06"). A CPU 1512SP F-1 PN
            # FW V2.6 answered a write with `00 14 00000000` (_integrity_id_follows_body).
            # The SetVariable reply already ends with its fill; the others end with the
            # legacy zero id, which the id and the fill replace.
            if func_code == FunctionCode.SET_VARIABLE:
                response = response[:-4] + encode_uint32_vlq(response_integrity_id) + response[-4:]
            else:
                response = response[:-1] + encode_uint32_vlq(response_integrity_id) + bytes(4)
        elif v1_after_body and func_code in (
            FunctionCode.GET_MULTI_VARIABLES,
            FunctionCode.GET_VAR_SUBSTREAMED,
        ):
            # V1 SessionKey PLCs (S7-1200 FW V4.2, S7-1500 FW 2.6,
            # PLCSIM) put the IntegrityId after the body, in place
            # of the legacy zero id.
            response = response[:-1] + encode_uint32_vlq(response_integrity_id)
        elif v1_after_body and func_code == FunctionCode.SET_VAR_SUBSTREAMED:
            # The legitimation write ends with a four-byte fill; the
            # IntegrityId goes before it (as the real PLC and the
            # HarpoS7 capture do).
            response = response[:-4] + encode_uint32_vlq(response_integrity_id) + response[-4:]
        elif v1_after_body and func_code == FunctionCode.SET_MULTI_VARIABLES and self._is_s7_1200_key():
            # A CPU 1214C FW V4.2 (key family 01) starts its SetMultiVariables
            # reply with the return value and sends the IntegrityId after the
            # body, in place of the legacy zero id, then four zero bytes:
            # `00 00 06 00000000` for a write that landed (#136). A CPU 1211C
            # FW V4.5.2 ends its write replies the same way (2026-12-06,
            # s7commplus-lean docs/plans/implementation.md).
            response = response[:-1] + encode_uint32_vlq(response_integrity_id) + bytes(4)
        elif v1_after_body and func_code == FunctionCode.SET_VARIABLE and self._is_s7_1200_key():
            # A CPU 1211C FW V4.5.2 (key family 01) sends the return value, the
            # IntegrityId and a four-byte fill.
            response = response[:-4] + encode_uint32_vlq(response_integrity_id) + response[-4:]
        elif v1_after_body and func_code == FunctionCode.EXPLORE:
            # The client keeps legacy EXPLORE payloads whole because the
            # IntegrityId follows the body (v1_session_key/ARCHITECTURE.md).
            # Its exact position is unverified on real V1 firmware.
            response = response + encode_uint32_vlq(response_integrity_id)
        elif v1_after_body and func_code == FunctionCode.CREATE_OBJECT and (self._is_s7_1500_key() or self._is_s7_1200_key()):
            # A CreateObject in a keyed session creates a subscription. Both key families
            # carry a write-class reply's IntegrityId after the body (_integrity_id_follows_body:
            # a CPU 1512SP F-1 PN FW V2.6 for family 00, a CPU 1215C FW V4.2 starting its
            # CreateObject reply with the return value for family 01), and the clients keep
            # this reply whole and read the return value first. No keyed subscription
            # CreateObject reply is captured, so the id goes before the four-byte fill, as in
            # the families' write replies.
            response = response[:-4] + encode_uint32_vlq(response_integrity_id) + response[-4:]
        else:
            response = response[:10] + encode_uint32_vlq(response_integrity_id) + response[10:]
        return response

    @staticmethod
    def _protect_v3_fragments(session_key: bytes, pieces: list[bytes]) -> list[bytes]:
        """Prefix each fragment of one V3 response with its HMAC.

        The first fragment carries a standard HMAC. Each later one carries the
        digest of both HMAC SHA-256 states finalized and then continued over its
        data: the legacy continuation that ``_fragment_hmac`` verifies in the V1
        SessionKey profile, which every V3 session of this emulator uses. A
        response sent as one fragment keeps its standard HMAC.
        """
        from ._fragment_hmac import _continue_sha256

        key = session_key[:24]
        first = pieces[0]
        inner = hashlib.sha256(bytes(value ^ 0x36 for value in key.ljust(64, b"\0")) + first).digest()
        outer = hmac.new(key, first, hashlib.sha256).digest()
        # Message byte counts include the 64-byte HMAC pads; the outer hash takes
        # one 32-byte inner digest per fragment.
        inner_count, outer_count = 64 + len(first), 64 + 32
        protected = [bytes([len(outer)]) + outer + first]
        for piece in pieces[1:]:
            inner_count += len(piece)
            outer_count += 32
            inner = _continue_sha256(inner, piece, inner_count)
            outer = _continue_sha256(outer, inner, outer_count)
            protected.append(bytes([len(outer)]) + outer + piece)
        return protected

    @staticmethod
    def _verify_v3_data(protected: bytes, session_key: bytes) -> bytes:
        """Verify and remove a V3 HMAC prefix from application data."""
        if not protected:
            raise ConnectionError("Empty V3 frame")
        digest_length = protected[0]
        if digest_length != hashlib.sha256().digest_size or len(protected) < 1 + digest_length:
            raise ConnectionError(f"Invalid V3 HMAC length: {digest_length}")
        received_digest = protected[1 : 1 + digest_length]
        application_data = protected[1 + digest_length :]
        expected_digest = hmac.new(session_key[:24], application_data, hashlib.sha256).digest()
        if not hmac.compare_digest(received_digest, expected_digest):
            raise ConnectionError("Invalid V3 HMAC")
        return bytes(application_data)

    def _server_tls_handshake(self, sock: socket.socket, context: Optional[ssl.SSLContext] = None) -> tuple[Any, Any, Any]:
        """Perform the server-side TLS handshake, tunneling records through COTP DT frames.

        Between records it waits for as long as the server runs, not just the
        socket timeout: closing the socket while the client still owes its
        Finished makes that Finished draw a reset, and the client then fails
        on its first request after the handshake (CI runners can stall that long).
        """
        context = context or self._ssl_context
        assert context is not None
        in_bio = ssl.MemoryBIO()
        out_bio = ssl.MemoryBIO()
        ssl_obj = context.wrap_bio(in_bio, out_bio, server_side=True)
        while True:
            try:
                ssl_obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                out = out_bio.read()
                if out:
                    self._send_cotp_dt_raw(sock, out)
                while self._running and not select.select([sock], [], [], 0.5)[0]:
                    pass
                rec = self._recv_s7commplus_frame(sock)
                if rec is None:
                    raise ConnectionError("client closed during TLS handshake")
                in_bio.write(rec)
        out = out_bio.read()
        if out:
            self._send_cotp_dt_raw(sock, out)
        return ssl_obj, in_bio, out_bio

    def _peek_called_tsap(self, sock: socket.socket) -> Optional[bytes]:
        """The called TSAP of the COTP Connection Request waiting on ``sock``, without reading it.

        Returns None when the first frame is not a Connection Request with a called
        TSAP, or does not arrive in time; the normal handshake then deals with it.
        """
        deadline = time.monotonic() + self._client_timeout
        need = 4
        while True:
            data = sock.recv(need, socket.MSG_PEEK)
            if not data:
                return None
            if len(data) < need:
                # MSG_PEEK returns what has arrived so far without waiting for the rest.
                if time.monotonic() >= deadline:
                    return None
                time.sleep(0.005)
                continue
            if need > 4:
                break
            version, _, length = struct.unpack(">BBH", data)
            if version != 3 or length < 4 + 7:
                return None
            need = length
        payload = data[4:]
        if payload[1] != 0xE0:  # COTP CR
            return None
        end = min(1 + payload[0], len(payload))
        offset = 7  # length indicator, PDU type, destination and source references, class
        while offset + 2 <= end:
            code, size = payload[offset], payload[offset + 1]
            value = payload[offset + 2 : offset + 2 + size]
            if len(value) != size:
                return None
            if code == 0xC2:  # called TSAP
                return bytes(value)
            offset += 2 + size
        return None

    def _handle_cotp_connect(self, sock: socket.socket) -> bool:
        """Handle COTP Connection Request / Confirm."""
        try:
            # Receive TPKT header
            tpkt_header = self._recv_exact(sock, 4)
            version, _, length = struct.unpack(">BBH", tpkt_header)
            if version != 3:
                return False

            # Receive COTP CR
            payload = self._recv_exact(sock, length - 4)
            if len(payload) < 7:
                return False

            _pdu_len, pdu_type = payload[0], payload[1]
            if pdu_type != 0xE0:  # COTP CR
                return False

            # Parse source ref from CR
            src_ref = struct.unpack_from(">H", payload, 4)[0]

            # Build COTP CC response
            cc_pdu = struct.pack(
                ">BBHHB",
                6,  # PDU length
                0xD0,  # COTP CC
                src_ref,  # Destination ref (client's src ref)
                0x0001,  # Source ref (our ref)
                0x00,  # Class 0
            )

            # Add PDU size parameter
            pdu_size_param = struct.pack(">BBB", 0xC0, 1, 0x0A)  # 1024 bytes
            cc_pdu = struct.pack(">B", 6 + len(pdu_size_param)) + cc_pdu[1:] + pdu_size_param

            # Send TPKT + CC
            tpkt = struct.pack(">BBH", 3, 0, 4 + len(cc_pdu)) + cc_pdu
            sock.sendall(tpkt)

            logger.debug("COTP connection established")
            return True

        except Exception as e:
            logger.debug(f"COTP handshake failed: {e}")
            return False

    def _recv_s7commplus_frame(self, sock: socket.socket) -> Optional[bytes]:
        """Receive a TPKT/COTP/S7CommPlus frame, return the S7CommPlus payload."""
        try:
            # TPKT header
            tpkt_header = self._recv_exact(sock, 4)
            version, _, length = struct.unpack(">BBH", tpkt_header)
            if version != 3 or length <= 4:
                return None

            # Remaining data
            payload = self._recv_exact(sock, length - 4)

            # Skip COTP DT header (3 bytes: length, type 0xF0, EOT)
            if len(payload) < 3 or payload[1] != 0xF0:
                return None

            return payload[3:]  # S7CommPlus data

        except Exception:
            return None

    def _send_cotp_dt_raw(self, sock: socket.socket, data: bytes) -> None:
        """Send raw bytes wrapped in a COTP DT + TPKT frame (no TLS, no S7CommPlus header).

        Carries either a plaintext S7CommPlus frame or, once TLS is active, a TLS record.
        """
        cotp_dt = struct.pack(">BBB", 2, 0xF0, 0x80) + data
        tpkt = struct.pack(">BBH", 3, 0, 4 + len(cotp_dt)) + cotp_dt
        sock.sendall(tpkt)

    def _process_request(
        self,
        data: bytes,
        session_id: int,
        integrity_id_read: int = 0,
        integrity_id_write: int = 0,
        *,
        objects: Optional[_SessionObjects] = None,
    ) -> tuple[Optional[bytes], bool]:
        """Process an S7CommPlus request and return (response, rst_after_send).

        When *rst_after_send* is ``True`` the caller must close the TCP
        socket immediately after transmitting the response — this emulates
        firmware that sends a TCP RST after certain operations.

        In a V2 session the reply's IntegrityId is the request's id plus its
        sequence number (see ``_reply_integrity_id``). *integrity_id_read* and
        *integrity_id_write* are the client's counters as the emulator tracks
        them; a reply to a request that carries no IntegrityId, and every V3
        reply, still carries the one for its function.

        *objects* holds the connection's subscription containers and subscriptions; the
        session CreateObject adds a container, a subscription CreateObject a subscription.
        Without it a subscription is answered but not kept. The credit SetVariable of a
        live subscription is answered with no reply (``None``).
        """
        if len(data) < 4:
            return None, False

        # Parse S7CommPlus frame header
        try:
            version, data_length, consumed = decode_header(data)
        except ValueError:
            return None, False

        # Use data_length to exclude any trailer
        payload = data[consumed : consumed + data_length]
        if len(payload) < 14:
            return None, False

        # Parse request header
        opcode = payload[0]
        if opcode != Opcode.REQUEST:
            return None, False

        function_code = struct.unpack_from(">H", payload, 3)[0]
        seq_num = struct.unpack_from(">H", payload, 7)[0]
        req_session_id = struct.unpack_from(">I", payload, 9)[0]

        # The request header is 14 bytes (opcode + reserved + function + reserved
        # + seqnr + SessionId + transport).  For V2+ the IntegrityId travels at the
        # *end* of the payload (just before the trailing UInt32), where the request
        # parsers harmlessly ignore it -- so the data simply starts after the header.
        request_data = payload[14:]

        if function_code == FunctionCode.INIT_SSL:
            response = self._handle_init_ssl(seq_num)
            rst = False
        elif function_code == FunctionCode.CREATE_OBJECT:
            response = self._handle_create_object_request(seq_num, request_data, objects)
            rst = False
        elif function_code == FunctionCode.DELETE_OBJECT:
            if len(request_data) >= 4:
                deleted = struct.unpack_from(">I", request_data, 0)[0]
                self.traces.pop(deleted, None)
                self.stored_traces.pop(deleted, None)
            if objects is not None:
                self._delete_session_object(request_data, objects)
            response = self._handle_delete_object(seq_num, req_session_id)
            rst = False
        elif function_code == FunctionCode.EXPLORE:
            response = self._handle_explore(seq_num, req_session_id, request_data)
            rst = False
        elif function_code == FunctionCode.GET_MULTI_VARIABLES:
            response = self._handle_get_multi_variables(seq_num, req_session_id, request_data)
            rst = self._rst_after_symbolic_read and session_id != 0
        elif function_code == FunctionCode.SET_VARIABLE:
            if objects is not None and self._apply_subscription_credit(request_data, objects):
                return None, False
            self._set_job_variable(request_data, objects)
            response = self._handle_set_variable(seq_num, req_session_id, request_data)
            rst = False
        elif function_code == FunctionCode.SET_MULTI_VARIABLES:
            response = self._handle_set_multi_variables(seq_num, req_session_id, request_data)
            rst = False
        elif function_code == FunctionCode.GET_VAR_SUBSTREAMED:
            response = self._handle_get_var_substreamed(seq_num, req_session_id, request_data)
            rst = False
        elif function_code == FunctionCode.SET_VAR_SUBSTREAMED:
            response = self._handle_set_var_substreamed(seq_num, req_session_id, request_data)
            rst = False
        elif function_code == FunctionCode.SET_VARIABLE:
            response = self._handle_set_variable(seq_num, req_session_id, request_data)
            rst = False
        else:
            response = self._build_error_response(seq_num, req_session_id, function_code)
            rst = False

        if self._protocol_version >= ProtocolVersion.V2 and req_session_id != 0:
            integrity_id = integrity_id_read if function_code in READ_FUNCTION_CODES else integrity_id_write
            if (
                self._protocol_version == ProtocolVersion.V2
                and session_id != 0
                and not (function_code == FunctionCode.SET_MULTI_VARIABLES and self._is_session_setup_write(request_data))
            ):
                # Over TLS the clients send IntegrityIds after the session setup; answer as
                # a PLC does (_reply_integrity_id). The CreateObject that opens the session
                # (sent before this connection has a session), the session setup write and a
                # request without an id carry none: their replies keep the counter, as before.
                replied = _reply_integrity_id(function_code, seq_num, request_data)
                if replied is not None:
                    integrity_id = replied
            response += encode_uint32_vlq(integrity_id)
            if function_code in _V2_FILLED_REPLIES and not self._is_session_setup_write(request_data):
                # Over TLS a real S7-1500 ends its read and write replies with the
                # IntegrityId, then four zero bytes, as requests end.
                response += bytes(_V2_REPLY_FILL)

        return response, rst

    def _build_response_header(self, function_code: int, seq_num: int) -> bytes:
        """Build a 10-byte S7CommPlus data-response header.

        Unlike requests (which carry a 4-byte SessionId, giving a 14-byte
        header), real S7-1500 *responses* omit the SessionId field, so the
        data header is 10 bytes: opcode + reserved + function + reserved +
        seqnr + transport. For V2+, _process_request appends the IntegrityId
        at the *end* of the payload, not in the header.

        Args:
            function_code: Response function code
            seq_num: Sequence number echoed from request

        Returns:
            Response header bytes (10 bytes)
        """
        return struct.pack(
            ">BHHHHB",
            Opcode.RESPONSE,
            0x0000,
            function_code,
            0x0000,
            seq_num,
            0x00,
        )

    def _handle_init_ssl(self, seq_num: int) -> bytes:
        """Handle InitSSL -- respond to SSL initialization (V1 emulation, no real TLS)."""
        response = bytearray()
        response += self._build_response_header(FunctionCode.INIT_SSL, seq_num)
        response += encode_uint32_vlq(0)  # Return code: success
        response += struct.pack(">I", 0)
        return bytes(response)

    def _handle_create_object_request(self, seq_num: int, request_data: bytes, objects: Optional[_SessionObjects]) -> bytes:
        """Handle CreateObject: a subscription in the session's container, else a new session.

        A new session goes through `_handle_create_object`, with the signature it always
        had (subclasses override it, e.g. s7commplus-lean's TLS integration server); the
        container is taken from its reply's second object id.
        """
        job_reply = self._create_job(seq_num, request_data, objects)
        if job_reply is not None:
            return job_reply
        try:
            subscription = _parse_subscription_request(request_data)
        except ValueError as exc:
            logger.warning(f"CreateObject: refusing a malformed subscription: {exc}")
            return self._create_object_reply(seq_num, _SUBSCRIPTION_REFUSED, [])
        if subscription is not None:
            return self._handle_create_subscription(seq_num, subscription, objects)
        response = self._handle_create_object(seq_num, request_data)
        object_ids, _, _ = parse_create_object_session_id(response[10:])
        if object_ids and _ENGINEERING_ROLE in request_data:
            self._engineering_sessions.add(object_ids[0])
        if objects is not None:
            if len(object_ids) > 1:
                objects.containers.add(object_ids[1])
        return response

    def _create_job(self, seq_num: int, request_data: bytes, objects: Optional[_SessionObjects]) -> Optional[bytes]:
        """Create a trace job, a block watch job or the subscription to one; None for any other CreateObject."""
        # After the fixed fields an IntegrityId may come, a VLQ that can hold any byte
        created: Optional[_Object] = None
        for start in range(11, 17):
            if request_data[start : start + 1] != bytes([ElementID.START_OF_OBJECT]):
                continue
            try:
                created, _ = _decode_object(request_data, start)
                break
            except (ValueError, IndexError, struct.error):
                continue
        if created is None:
            return None
        parent = struct.unpack_from(">I", request_data, 0)[0]
        if created.class_id == Ids.TIS_TRACE_JOB_CLASS_RID and parent == Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID:
            trace = decode_trace(created)
            now = datetime.datetime.fromtimestamp(self.plc_time_ns // 10**9, datetime.timezone.utc)
            trace_id = self._allocate_object_id()
            self.traces[trace_id] = replace(
                trace, object_id=trace_id, enabled=False, permanent=trace.permanent is not False, created=now
            )
            return self._create_object_reply(seq_num, 0, [trace_id])
        if objects is None:
            return None
        if created.class_id == Ids.TIS_WATCH_JOB_CLASS_RID:
            job = _BlockWatch(self._allocate_object_id())
            objects.block_watches.append(job)
            return self._create_object_reply(seq_num, 0, [job.job_id])
        if created.class_id == Ids.CLASS_SUBSCRIPTION and created.attributes.get(Ids.SUBSCRIPTION_FUNCTION_CLASS_ID) == 1:
            references = created.attributes.get(Ids.SUBSCRIPTION_REFERENCE_LIST)
            job_id = references[6] if isinstance(references, list) and len(references) == 21 else 0
            for watch in objects.block_watches:
                if watch.job_id == job_id and parent in objects.containers:
                    watch.subscription_id, watch.reference_id = self._allocate_object_id(), self._allocate_object_id()
                    return self._create_object_reply(seq_num, 0, [watch.subscription_id, watch.reference_id])
            return self._create_object_reply(seq_num, _OBJECT_NOT_FOUND, [])
        return None

    def _set_job_variable(self, request_data: bytes, objects: Optional[_SessionObjects]) -> None:
        """Take a SetVariable that enables a job, or gives a block watch credit for its next reports."""
        try:
            object_id = struct.unpack_from(">I", request_data, 0)[0]
            _count, consumed = decode_uint32_vlq(request_data, 4)
            address, address_length = decode_uint32_vlq(request_data, 4 + consumed)
            value = request_data[4 + consumed + address_length + 2]
        except (ValueError, IndexError, struct.error):
            return
        if address == Ids.TIS_JOB_ENABLED_CONFIGURED and object_id in self.traces:
            result, samples = (b"\x0c" + bytes(15) + b"\x01\x01\x01", self.trace_samples) if value else (b"", b"")
            self.traces[object_id] = replace(self.traces[object_id], enabled=bool(value), result=result, samples=samples)
        for watch in objects.block_watches if objects is not None else ():
            if address == Ids.TIS_JOB_ENABLED_CONFIGURED and object_id == watch.job_id:
                watch.enabled = bool(value)
            elif address == Ids.TIS_SUBSCRIPTION_REF_ADD_CREDIT and object_id == watch.reference_id:
                watch.credit += value

    def _block_watch_notifications(self, objects: _SessionObjects) -> list[bytes]:
        """The report of each block watch that has credit for one."""
        notifications = []
        for watch in objects.block_watches:
            if not (watch.enabled and watch.credit):
                continue
            watch.credit -= 1
            watch.sequence += 1
            records = b""
            for reference, value in (
                (9, encode_pvalue_blob(self.block_watch_data)),
                (10, bytes([0x00, DataType.USINT, watch.credit & 0xFF])),
                (11, bytes([0x00, DataType.BOOL, 1])),
            ):
                records += bytes([_NOTIFICATION_VALUE]) + struct.pack(">I", reference) + value
            notification = bytes([Opcode.NOTIFICATION]) + struct.pack(">I", watch.subscription_id) + _NOTIFICATION_RESERVED
            notifications.append(notification + b"\x00" + encode_uint32_vlq(watch.sequence) + b"\x01" + records + bytes(5))
        return notifications

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        """Handle CreateObject -- establish a session, with its subscription container."""
        with self._lock:
            session_id = self._next_session_id
            self._next_session_id += 1
        container_id = self._allocate_object_id()

        # Response header is 10 bytes (no SessionId); real PLCs return
        # the session id in the body as ObjectIds[0].
        response = bytearray()

        response += struct.pack(
            ">BHHHHB",
            Opcode.RESPONSE,
            0x0000,  # Reserved
            FunctionCode.CREATE_OBJECT,
            0x0000,  # Reserved
            seq_num,
            0x00,  # Transport flags
        )

        # Return code: success
        response += encode_uint32_vlq(0)

        # ObjectIds block: a real PLC returns the usable session id here as ObjectIds[0]
        # (NOT in the response header), and its subscription container as ObjectIds[1]
        # (a CPU 1215C FW V4.2: `02 8735 8728`, tests/test_s7_real_s7_1200_handshake.py).
        response += bytes([0x02])  # ObjectId count
        response += encode_uint32_vlq(session_id)
        response += encode_uint32_vlq(container_id)

        # Object with session info
        response += bytes([ElementID.START_OF_OBJECT])
        response += struct.pack(">I", 0x00000001)  # Relation ID
        response += encode_uint32_vlq(0x00000000)  # Class ID
        response += encode_uint32_vlq(0x00000000)  # Class flags
        response += encode_uint32_vlq(0x00000000)  # Attribute ID

        # Session ID attribute (PValue on the wire = flags + datatype + value)
        response += bytes([ElementID.ATTRIBUTE])
        response += encode_uint32_vlq(0x0131)  # ServerSession ID attribute
        response += bytes([0x00]) + encode_typed_value(DataType.UDINT, session_id)

        if self._public_key_fingerprint is not None and self._session_challenge is not None:
            # SessionKey handshake mode: emit public key fingerprint, session
            # challenge, and a Struct-type ServerSessionVersion (matching what
            # real V1-initial S7-1200 PLCs send).
            #
            # Note: we intentionally omit the 0x0132 protocol version attribute
            # here because its numeric value (306 = 0x132) collides with
            # ServerSessionVersion — the client's parser would match the USINT
            # first and never see the Struct. Real PLCs don't emit both.

            # Public key fingerprint (attribute 233) as WString
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(Ids.OBJECT_VARIABLE_TYPE_NAME)
            response += bytes([0x00]) + encode_typed_value(DataType.WSTRING, self._public_key_fingerprint)

            # Session challenge (attribute 303) as USINT array
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(LegitimationId.SERVER_SESSION_REQUEST)
            response += bytes([0x10, DataType.USINT])  # flags=0x10 (array)
            response += encode_uint32_vlq(len(self._session_challenge))
            response += self._session_challenge

            # ServerSessionVersion (306) as Struct — triggers the V1-initial
            # code path in the client (Struct type = v1_session_key required).
            # Minimal struct: Struct(314) with element 319 as empty WString.
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(ObjectId.SERVER_SESSION_VERSION)
            response += self._build_server_session_version_struct()
        elif self._device_string is not None:
            # A real PLC's ServerSessionVersion is a Struct whose element 319 is the
            # device string. 0x0132 is that same attribute, so it is left out.
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(ObjectId.SERVER_SESSION_VERSION)
            response += self._device_session_version(self._device_string)
        else:
            # Simple mode: protocol version + ServerSessionVersion as UDINT.
            # Safe to emit 0x0132 here because there's only one occurrence.
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(0x0132)  # Protocol version attribute
            response += bytes([0x00]) + encode_typed_value(DataType.USINT, self._protocol_version)

            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(ObjectId.SERVER_SESSION_VERSION)
            response += bytes([0x00])  # flags
            response += encode_typed_value(DataType.UDINT, self._protocol_version)

        response += bytes([ElementID.TERMINATING_OBJECT])

        # Trailing zeros
        response += struct.pack(">I", 0)

        return bytes(response)

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        """Build a minimal ServerSessionVersion Struct(314) typed value.

        Matches the wire format a real V1-initial S7-1200 PLC emits:
        flags=0x00, type=STRUCT, structId=UInt32(314), elements..., terminator=0x00.

        Element 319 is the PAOM device string. The client strips it before
        echoing — here we include a short placeholder so the stripping logic
        is exercised.
        """
        buf = bytearray()
        buf += bytes([0x00, DataType.STRUCT])
        buf += struct.pack(">I", 314)  # Struct ID, a fixed 4-byte word

        # Element 315: protocol version as UDINT
        buf += encode_uint32_vlq(315)
        buf += bytes([0x00, DataType.UDINT])
        buf += encode_uint32_vlq(ProtocolVersion.V1)

        # Element 319: PAOM device string as WString (will be stripped by client)
        buf += encode_uint32_vlq(319)
        paom = "1;6ES7 215-1AG40-0XB0 ;V4.2".encode("utf-8")
        buf += bytes([0x00, DataType.WSTRING])
        buf += encode_uint32_vlq(len(paom))
        buf += paom

        # Struct terminator
        buf += bytes([0x00])
        return bytes(buf)

    @staticmethod
    def _device_session_version(device: str) -> bytes:
        """A ServerSessionVersion Struct(314) that holds only the device string (element 319)."""
        paom = device.encode("utf-8")
        buf = bytearray([0x00, DataType.STRUCT])
        buf += struct.pack(">I", 314)
        buf += encode_uint32_vlq(319) + bytes([0x00, DataType.WSTRING]) + encode_uint32_vlq(len(paom)) + paom
        buf += bytes([0x00])
        return bytes(buf)

    def _allocate_object_id(self) -> int:
        """A new id for a subscription container or subscription."""
        with self._lock:
            object_id = self._next_object_id
            self._next_object_id = self._next_object_id + 1 if self._next_object_id < 0xFFFFFFFF else _FIRST_OBJECT_ID
        return object_id

    @staticmethod
    def _create_object_reply(seq_num: int, return_value: int, object_ids: Sequence[int]) -> bytes:
        """A CreateObject reply with no object tree: return value, object ids, four zero bytes.

        Uncaptured for a subscription: the clients read only the return value and the
        object ids. The four zero bytes end it like the emulator's other replies, and give
        the keyed layouts (`_keyed_response`) a fill to put the IntegrityId before.
        """
        response = bytearray()
        response += struct.pack(">BHHHHB", Opcode.RESPONSE, 0, FunctionCode.CREATE_OBJECT, 0, seq_num, 0)
        response += encode_uint64_vlq(return_value)
        response += bytes([len(object_ids)])
        for object_id in object_ids:
            response += encode_uint32_vlq(object_id)
        response += struct.pack(">I", 0)
        return bytes(response)

    def _handle_create_subscription(
        self, seq_num: int, request: _SubscriptionRequest, objects: Optional[_SessionObjects]
    ) -> bytes:
        """Create a data subscription and answer with its object id.

        The subscription samples its items every ``cycle_ms`` (at least 10 ms here) and
        sends a notification when one of them changed, its first with all of them. Without
        ``objects`` (a direct `_process_request` call) the reply is built but nothing is kept.
        """
        if request.function_class != _DATA_SUBSCRIPTION_FUNCTION_CLASS:
            logger.info(f"CreateObject: refusing a subscription of function class {request.function_class}")
            return self._create_object_reply(seq_num, _SUBSCRIPTION_REFUSED, [])
        if objects is not None and request.container_id not in objects.containers:
            return self._create_object_reply(seq_num, _OBJECT_NOT_FOUND, [])
        subscription_id = self._allocate_object_id()
        if objects is not None:
            objects.subscriptions[subscription_id] = _Subscription(
                subscription_id=subscription_id,
                change_counter=request.change_counter,
                cycle_s=max(request.cycle_ms, 10) / 1000,
                credit_limit=request.credit_limit,
                items=request.items,
                next_due=time.monotonic(),
            )
        logger.debug(f"Subscription {subscription_id:#x} created with {len(request.items)} items")
        return self._create_object_reply(seq_num, 0, [subscription_id])

    def _apply_subscription_credit(self, request_data: bytes, objects: _SessionObjects) -> bool:
        """Take a SetVariable of a live subscription's credit limit; False for any other SetVariable.

        The clients send it without waiting for a reply (`send_subscription_credit`), so the
        emulator sends none. Whether a real PLC replies is uncaptured. The value is the new
        credit tick up to which the subscription may send.
        """
        try:
            object_id = struct.unpack_from(">I", request_data, 0)[0]
            subscription = objects.subscriptions.get(object_id)
            if subscription is None:
                return False
            _count, consumed = decode_uint32_vlq(request_data, 4)
            address, address_length = decode_uint32_vlq(request_data, 4 + consumed)
            if address != Ids.SUBSCRIPTION_CREDIT_LIMIT:
                return False
            value, _ = decode_pvalue_to_bytes(request_data, 4 + consumed + address_length)
        except (ValueError, IndexError, struct.error):
            return False
        if len(value) != 2:
            return False
        subscription.credit_limit = struct.unpack(">h", value)[0]
        return True

    def _due_notifications(self, objects: _SessionObjects, now: float) -> list[bytes]:
        """Sample every subscription that is due and return the notifications to send, in order."""
        notifications = self._block_watch_notifications(objects)
        for subscription in list(objects.subscriptions.values()):
            if subscription.next_due > now:
                continue
            subscription.next_due = now + subscription.cycle_s
            notification = self._notification(subscription)
            if notification is not None:
                notifications.append(notification)
        return notifications

    def _notification(self, subscription: _Subscription) -> Optional[bytes]:
        """The notification for one sample of ``subscription``, or None when nothing changed or no credit is left.

        Values are read as a GetMultiVariables reads them (`_read_address`), so a subscription
        serves what a read serves. Only changed items are sent after the first notification
        (uncaptured: GH-710 shows three items in one notification, not whether all were new).
        """
        if 0 < subscription.credit_limit <= 255 and subscription.credit_tick == subscription.credit_limit:
            # Out of credit until the client grants more with a SetVariable. A limit above
            # 255 is never reached by the one-byte tick, so it does not pause (uncaptured).
            return None
        first = subscription.sequence == 0
        records = bytearray()
        for item in subscription.items:
            value = self._read_address(item.access_area, list(item.lids))
            if not first and subscription.sent.get(item.reference_id, b"") == value:
                continue
            subscription.sent[item.reference_id] = value
            if value is None:
                records += bytes([_NOTIFICATION_ITEM_ERROR]) + struct.pack(">I", item.reference_id)
            else:
                records += bytes([_NOTIFICATION_VALUE]) + struct.pack(">I", item.reference_id) + value
        if not records and not first:
            return None
        subscription.sequence = (subscription.sequence + 1) & 0xFFFFFFFF
        if subscription.credit_limit > 0:
            # Uncaptured: the captured notifications (unlimited credit) carry tick 0. The
            # client asks for more credit when the tick nears its limit, so it counts the
            # notifications here, modulo 255 as the client's limit does.
            subscription.credit_tick = subscription.credit_tick % 255 + 1
        return (
            bytes([Opcode.NOTIFICATION])
            + struct.pack(">I", subscription.subscription_id)
            + _NOTIFICATION_RESERVED
            + bytes([subscription.credit_tick])
            + encode_uint32_vlq(subscription.sequence)
            + bytes([subscription.change_counter])
            + bytes(records)
            + b"\x00"
            + bytes(4)
        )

    @staticmethod
    def _delete_session_object(request_data: bytes, objects: _SessionObjects) -> None:
        """Forget the subscription, or the container with all its subscriptions, a DeleteObject names.

        Any other object id, the session's among them, changes nothing here.
        """
        if len(request_data) < 4:
            return
        object_id = struct.unpack_from(">I", request_data, 0)[0]
        objects.block_watches = [
            watch for watch in objects.block_watches if object_id not in (watch.job_id, watch.subscription_id)
        ]
        if objects.subscriptions.pop(object_id, None) is not None:
            logger.debug(f"Subscription {object_id:#x} deleted")
        elif object_id in objects.containers:
            objects.containers.discard(object_id)
            objects.subscriptions.clear()

    def _handle_delete_object(self, seq_num: int, session_id: int) -> bytes:
        """Handle DeleteObject: answered with success (see `_delete_session_object`)."""
        response = bytearray()
        response += self._build_response_header(FunctionCode.DELETE_OBJECT, seq_num)
        response += encode_uint32_vlq(0)  # Return code: success
        response += struct.pack(">I", 0)
        return bytes(response)

    def _handle_explore(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        """Handle Explore -- return the object tree (registered data blocks)."""
        response = bytearray()
        response += self._build_response_header(FunctionCode.EXPLORE, seq_num)

        # The ExploreId is a fixed UInt32 at the start of the request.
        explore_id = struct.unpack_from(">I", request_data)[0] if len(request_data) >= 4 else None
        type_object = self._type_object(explore_id) if explore_id is not None else None
        if type_object is not None:
            return bytes(response) + encode_uint32_vlq(0) + type_object + bytes(4)
        extra_object = self._extra_object(explore_id) if explore_id is not None else None
        if extra_object is not None:
            return bytes(response) + encode_uint32_vlq(0) + extra_object + bytes(4)
        if explore_id is not None and not self._explore_object_exists(explore_id):
            # ReturnValue a real S7-1500 sends for an EXPLORE of an object that does not exist, RID 0 included:
            # error flag (bit 63) set, no error extension (bit 62 clear), error code -12 in the low 16 bits.
            _EXPLORE_NO_SUCH_OBJECT = 0x8020AB001992FFF4
            response += encode_uint64_vlq(_EXPLORE_NO_SUCH_OBJECT)
            response += struct.pack(">I", 0)  # ExploreId, echoed as 0 on error
            response += struct.pack(">I", 0)
            return bytes(response)

        if explore_id == Ids.OBJECT_OMS_TYPE_INFO_CONTAINER:
            type_info = self._type_info_container_reply()
            if type_info is not None:
                return bytes(response) + type_info  # carries its own ReturnValue, objects and trailer

        response += encode_uint32_vlq(0)  # Return code: success

        if explore_id == Ids.NATIVE_THE_CPU_EXEC_UNIT_RID:
            response += self._cpu_exec_unit_object()
            response += struct.pack(">I", 0)
            return bytes(response)

        # A data block's own RID answers with the block and its properties, as an S7-1500 does
        if explore_id is not None and explore_id & 0xFFFF0000 == Ids.DB_ACCESS_AREA_BASE:
            response += self._block_properties_object(self._data_blocks[explore_id & 0xFFFF], _requested_attributes(request_data))
            response += struct.pack(">I", 0)
            return bytes(response)

        if explore_id == STATION_RID:
            response += self._station_object()
            response += struct.pack(">I", 0)
            return bytes(response)

        if explore_id == NETWORK_PARAMETERS_RID and self.network_parameters is not None:
            response += self._network_parameters_object(self.network_parameters)
            response += struct.pack(">I", 0)
            return bytes(response)

        # A registered program object is explored on its own, without the rest of the program
        if explore_id in self._program_objects:
            response += self._program_object(explore_id)
            response += struct.pack(">I", 0)
            return bytes(response)

        requested = _requested_attributes(request_data)
        if explore_id == Ids.ES_INFO_RID and requested is not None and Ids.CONSTANTS_GLOBAL_SYMBOLICS in requested:
            return bytes(response) + self._program_structure_object() + bytes(4)

        # Return list of data blocks as objects using the real S7-1500 IDs:
        # a DataBlock object has ClassId DB_CLASS_RID and a RelationId in the DB area
        # (0x8A0E0000 | number), which is how the client recovers the DB number.
        # Every block is a child of PLCProgram, as in a live S7-1500 reply (_REAL_PROGRAM_TREE in tests/test_s7_unit.py).
        response += _start_of_object(Ids.NATIVE_THE_PLC_PROGRAM_RID, Ids.PLC_PROGRAM_CLASS_RID)
        response += _name_attribute("PLCProgram")
        if requested is not None and Ids.BLOCK_ALARM_DESCRIPTION in requested:
            # An S7-1500 sends this with the blocks that raise alarms; the emulator has no such blocks
            response += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.BLOCK_ALARM_DESCRIPTION)
            response += encode_pvalue_sparse_blobs([_alarm_class_list(self.alarm_classes)])
        for db_num, db in sorted(self._data_blocks.items()):
            response += _start_of_object(Ids.DB_ACCESS_AREA_BASE | (db_num & 0xFFFF), Ids.DB_CLASS_RID)
            response += _name_attribute(db.name)

            # Block_BlockNumber (2521) -- DB number as UDINT
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(Ids.BLOCK_BLOCK_NUMBER)
            response += bytes([0x00, DataType.UDINT])
            response += encode_uint32_vlq(db_num)

            # A DB's type info (7833), only when asked for; real PLCs answering a program-wide EXPLORE
            # with it is not yet confirmed (https://github.com/gijzelaerr/s7commplus-python/issues/297)
            if requested is not None and Ids.DB_TYPE_INFO_RID in requested:
                response += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.DB_TYPE_INFO_RID)
                response += encode_pvalue_typed(
                    DataType.RID,
                    struct.pack(">I", db.type_info_rid if db.type_info_rid is not None else _TYPE_INFO_RID_BASE | db.number),
                )

            # DB size attribute (non-standard, for backward compat)
            response += bytes([ElementID.ATTRIBUTE])
            response += encode_uint32_vlq(0x0002)
            response += bytes([0x00, DataType.UDINT])
            response += encode_uint32_vlq(len(db.data))

            if explore_id == Ids.NATIVE_THE_PLC_PROGRAM_RID:
                response += self._document_attributes(Ids.DB_ACCESS_AREA_BASE | (db_num & 0xFFFF))
            response += bytes([ElementID.TERMINATING_OBJECT])

        # Only the program lists the other blocks and the process areas; the type-info, alarm and area explores never contained them
        if explore_id == Ids.NATIVE_THE_PLC_PROGRAM_RID:
            for rid in self._program_objects:
                response += self._program_object(rid)
            for _, rid, _ in PROCESS_AREAS:
                if rid in self._explore_documents:
                    response += _start_of_object(rid, 0)  # a native object; the clients never read its class
                    response += self._document_attributes(rid)
                    response += bytes([ElementID.TERMINATING_OBJECT])

        response += bytes([ElementID.TERMINATING_OBJECT])  # PLCProgram

        # Final terminator
        response += struct.pack(">I", 0)
        return bytes(response)

    def _type_object(self, rid: int) -> Optional[bytes]:
        """The type object ``rid`` of the type-info container, or None if it holds none.

        An S7-1500 (FW V2.9) and an S7-1200 (FW V4.7) answer the EXPLORE of one type's RID with
        that object. They leave out the attributes that the request does not ask for; the emulator
        sends them all.
        """
        for db in self._data_blocks.values():
            if db.generated_type_info_rid == rid:
                return db.type_info_object()
        if self._type_info_reply is None or rid not in _captured_type_rids(self._type_info_reply):
            return None
        start = self._type_info_reply.index(bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid))
        _, end = parse_object(self._type_info_reply, start)
        return self._type_info_reply[start:end]

    def _type_info_container_reply(self) -> Optional[bytes]:
        """The reply body to an EXPLORE of the OMS type-info container, or None if there is no type info.

        The type objects generated for register_db() blocks go after those of the reply
        register_symbolic_db() registered, inside its container, or alone in a container
        of their own, with the ReturnValue before it and four zero bytes after it, as the
        emulator sends every EXPLORE reply. (A PLC also sends the ExploreId and the session's
        IntegrityId before the objects.) One a captured reply already holds is left out.
        """
        captured = self._type_info_reply
        skip = _captured_type_rids(captured)
        generated = b"".join(
            obj
            for _, db in sorted(self._data_blocks.items())
            if db.generated_type_info_rid not in skip and (obj := db.type_info_object()) is not None
        )
        if captured is None:
            if not generated:
                return None
            return b"\x00" + _TYPE_INFO_CONTAINER_START + generated + bytes([ElementID.TERMINATING_OBJECT]) + bytes(4)
        container_end = _type_info_container_end(captured)
        if not generated or container_end is None:
            return captured
        return captured[:container_end] + generated + captured[container_end:]

    def _block_properties_object(self, db: DataBlock, requested: Optional[frozenset[int]]) -> bytes:
        """A data block with the attributes an S7-1500 sends for an EXPLORE of its RID, those of `requested` only.

        The wire types are those two S7-1500 (FW V2.9 and V3.0) sent. ``requested`` None sends them all,
        and with them attribute 8201, a Timestamp whose meaning is unknown.
        """
        attributes: dict[int, bytes] = {
            Ids.OBJECT_VARIABLE_TYPE_NAME: encode_wstring_pvalue(db.name),
            Ids.BLOCK_BLOCK_NUMBER: bytes([0x00, DataType.UINT]) + struct.pack(">H", db.number),
            Ids.BLOCK_BLOCK_LANGUAGE: bytes([0x00, DataType.UINT]) + struct.pack(">H", 5),  # DB
            Ids.BLOCK_LOAD_MEMORY: bytes([0x00, DataType.UDINT])
            + encode_uint32_vlq(db.load_memory if db.load_memory is not None else len(db.data) + 4096),
            Ids.BLOCK_WORK_MEMORY: bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(len(db.data)),
            Ids.BLOCK_CODE_MODIFIED: bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(db.code_modified_ns),
            Ids.BLOCK_INTERFACE_MODIFIED: bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(db.interface_modified_ns),
            Ids.BLOCK_DATA_MODIFIED: bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(db.data_modified_ns),
            Ids.BLOCK_LAST_LOADED: encode_timestamp_pvalue(db.last_loaded_ns),
            _UNKNOWN_BLOCK_TIMESTAMP: encode_timestamp_pvalue(db.last_loaded_ns + 10**8),
            # a global DB's own type info, as an S7-1500 sends it, unless a captured one is registered
            Ids.DB_TYPE_INFO_RID: encode_pvalue_typed(
                DataType.RID,
                struct.pack(">I", db.type_info_rid if db.type_info_rid is not None else _TYPE_INFO_RID_BASE | db.number),
            ),
        }
        if db.titles:
            attributes[Ids.AS_OBJECT_ES_TITLE] = encode_pvalue_sparse_wstrings({lcid + 1: t for lcid, t in db.titles.items()})
        if db.comments:
            attributes[Ids.AS_OBJECT_ES_COMMENT] = encode_pvalue_sparse_wstrings({lcid + 1: t for lcid, t in db.comments.items()})
        if db.ident_es is not None:
            stream = compress_blob(db.ident_es, ZLIB_DICT_IDENTITIES[_IDENT_ES_DICTIONARY])
            attributes[Ids.BLOCK_IDENT_ES] = encode_pvalue_blob(_IDENT_ES_VERSION + stream)
        obj = bytearray(_start_of_object(Ids.DB_ACCESS_AREA_BASE | db.number, Ids.DB_CLASS_RID))
        for attribute, value in attributes.items():
            if requested is None or attribute in requested:
                obj += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute) + value
        obj += bytes([ElementID.TERMINATING_OBJECT])
        return bytes(obj)

    def _program_object(self, rid: int) -> bytes:
        """A registered program object, with its name and its documents as attributes."""
        class_id, name, number, class_flags = self._program_objects[rid]
        obj = _start_of_object(rid, class_id, class_flags)
        if name is not None:
            obj += _name_attribute(name)
        if number is not None:
            obj += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.BLOCK_BLOCK_NUMBER)
            obj += bytes([0x00, DataType.UINT]) + struct.pack(">H", number)
        return obj + self._document_attributes(rid) + bytes([ElementID.TERMINATING_OBJECT])

    def _document_attributes(self, rid: int) -> bytes:
        """The documents of an object as an S7-1500 sends them: the line comments as a sparse BLOB array, the others as BLOBs."""
        attributes = bytearray()
        line_comments: list[bytes] = []
        for attribute, stream in self._explore_documents.get(rid, ()):
            if attribute == Ids.DATA_INTERFACE_LINE_COMMENTS:
                line_comments.append(stream)
            else:
                attributes += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute) + encode_pvalue_blob(stream)
        if line_comments:
            attributes += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.DATA_INTERFACE_LINE_COMMENTS)
            attributes += encode_pvalue_sparse_blobs(line_comments)
        return bytes(attributes)

    def _cpu_exec_unit_object(self) -> bytes:
        """theCPUexecUnit as PLCSIM Advanced reports it, reduced to its operating state.

        The state code is the DINT member 0xD9E of the Struct attribute 0x8BD
        (struct id 0xD99): 8 in RUN, 4 in STOP. Layout copied from
        tests/fixtures/plcsim_cpu_exec_unit_20261008.py.
        """
        code = {CPUState.RUN: OPERATING_STATE_RUN_OBSERVED, CPUState.STOP: OPERATING_STATE_STOP_OBSERVED}.get(self._cpu_state, 0)
        obj = bytearray([ElementID.START_OF_OBJECT])
        obj += struct.pack(">I", Ids.NATIVE_THE_CPU_EXEC_UNIT_RID)  # Relation ID
        obj += encode_uint32_vlq(0x883)  # Class: CPUexecUnit, as object_model.CLASS_NAMES lists it
        obj += encode_uint32_vlq(0)  # Class flags
        obj += encode_uint32_vlq(0)  # Attribute ID
        obj += bytes([ElementID.ATTRIBUTE])
        obj += encode_uint32_vlq(Ids.CPU_EXEC_UNIT_OPERATING_STATE_STRUCT)
        obj += bytes([0x00, DataType.STRUCT]) + struct.pack(">I", Ids.CPU_EXEC_UNIT_OPERATING_STATE_STRUCT_ID)
        obj += encode_uint32_vlq(Ids.CPU_EXEC_UNIT_OPERATING_STATE)
        obj += bytes([0x00, DataType.DINT]) + encode_int32_vlq(code)
        obj += b"\x00"  # end of struct members
        obj += bytes([ElementID.TERMINATING_OBJECT])
        return bytes(obj)

    def _station_object(self) -> bytes:
        """The CPU object (RID 0x30, class 2166) with the station name and attribute 7921, a type-safe BLOB
        with flags 0 laid out as a CPU 1511-1 PN FW V2.9.9 sends it (its 84 data bytes zeroed here)."""
        obj = _start_of_object(STATION_RID, _CPU_CLASS)
        if self.station_name is not None:
            obj += _name_attribute(self.station_name)
        obj += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(7921) + bytes([0x00, DataType.BLOB])
        obj += encode_uint32_vlq(1848) + bytes(8) + b"\x00"  # root id, modification time, flags 0
        obj += encode_uint32_vlq(1849) + bytes([0x00, DataType.BLOB, 0x00, 0x00])
        obj += encode_uint32_vlq(1850) + bytes([0x00, DataType.BLOB, 0x00, 84]) + bytes(84)
        obj += b"\x00"  # end of the members
        obj += bytes([ElementID.TERMINATING_OBJECT])
        return bytes(obj)

    @staticmethod
    def _network_parameters_object(parameters: NetworkParameters) -> bytes:
        """Interface X1's network parameters (RID 0x4D, class 3589) as a PLC sends them: attribute 3586 a sparse
        array of records (see `s7commplus.network`)."""
        obj = _start_of_object(NETWORK_PARAMETERS_RID, _NETWORK_PARAMETERS_CLASS)
        obj += _name_attribute("Network Parameters")
        obj += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(NETWORK_PARAMETERS_ATTRIBUTE) + bytes([0x40, DataType.BLOB])
        for key, record in encode_network_parameter_records(parameters):
            obj += encode_uint32_vlq(key) + encode_uint32_vlq(0) + encode_uint32_vlq(len(record)) + record
        obj += encode_uint32_vlq(0)
        obj += bytes([ElementID.TERMINATING_OBJECT])
        return bytes(obj)

    def _extra_object(self, rid: int) -> Optional[bytes]:
        """The text container, a library of texts, the system diagnostics' names or the traces, or None if ``rid`` is none of them."""
        language_id = rid & 0xFFFF
        if rid == Ids.NATIVE_THE_TEXT_CONTAINER_RID:
            languages = [language for language in self.text_lists if language]
            value = encode_pvalue_array(DataType.UINT, struct.pack(f">{len(languages)}H", *languages))
            return _object(rid, Ids.TEXT_CONTAINER_CLASS_RID, {Ids.TEXT_CONTAINER_LANGUAGES: value})
        if rid == Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID:
            return encode_traces(self.traces.values())
        if rid == Ids.NATIVE_THE_MEASUREMENT_CONTAINER_RID:
            return encode_stored_traces(self.stored_traces.values())
        if rid == Ids.SYSTEM_DIAGNOSTICS_RID:
            names = encode_pvalue_blob(encode_text_list_names(self.text_list_names))
            return _object(rid, Ids.SYSTEM_DIAGNOSTICS_CLASS_RID, {Ids.SYSTEM_DIAGNOSTICS_TEXT_LIST_NAMES: names})
        if rid == Ids.TEXT_LISTS_BASE_RID + language_id and language_id in self.text_lists:
            tables, texts = encode_text_lists(self.text_lists[language_id])
        elif rid == Ids.ALARM_TEXTS_BASE_RID + language_id and language_id in self.alarm_texts:
            tables, texts = encode_alarm_texts(self.alarm_texts[language_id])
        else:
            return None
        index = bytes((0x10, DataType.BLOB)) + encode_uint32_vlq(len(tables))
        index += b"".join(encode_uint32_vlq(0) + encode_uint32_vlq(len(table)) + table for table in tables)
        attributes: dict[int, bytes] = {
            Ids.TEXT_LIBRARY_OFFSET_AREA: index,
            Ids.TEXT_LIBRARY_STRING_AREA: encode_pvalue_blob(texts),
        }
        return _object(rid, Ids.TEXT_LIBRARY_CLASS_RID, attributes)

    def _program_structure_object(self) -> bytes:
        """EsInfo with the registered data blocks in their folders (see `s7commplus.program_structure`)."""
        document = encode_program_structure(
            [
                StructureBlock(
                    Ids.DB_ACCESS_AREA_BASE | number,
                    db.name,
                    number,
                    "DB",
                    "DB",
                    "DB",
                    f"{datetime.datetime.fromtimestamp(db.code_modified_ns // 10**9, datetime.timezone.utc):%Y-%m-%dT%H:%M:%S}Z",
                    db.folder,
                )
                for number, db in sorted(self._data_blocks.items())
            ]
        )
        attributes: dict[int, bytes] = {Ids.CONSTANTS_GLOBAL_SYMBOLICS: encode_pvalue_blob(document)}
        return _object(Ids.ES_INFO_RID, Ids.ES_INFO_CLASS_RID, attributes)

    def _explore_object_exists(self, explore_id: int) -> bool:
        """Whether an EXPLORE target names an object this emulator has.

        These are the native objects the clients and examples explore, plus one
        object per registered data block or program object. A real PLC rejects any other id.
        """
        if explore_id in self._program_objects or explore_id in (
            Ids.NATIVE_THE_PLC_PROGRAM_RID,
            Ids.NATIVE_THE_ALARM_SUBSYSTEM_RID,
            Ids.NATIVE_THE_CPU_EXEC_UNIT_RID,
            Ids.NATIVE_THE_I_AREA_RID,
            Ids.NATIVE_THE_Q_AREA_RID,
            Ids.NATIVE_THE_M_AREA_RID,
            Ids.NATIVE_THE_S7_COUNTERS_RID,
            Ids.NATIVE_THE_S7_TIMERS_RID,
            Ids.OBJECT_OMS_TYPE_INFO_CONTAINER,
            STATION_RID,
            0x38,  # explored by the SessionKey path of Client.explore()
            0x8A11FFFF,  # DB wildcard explored by the SessionKey path of Client.list_datablocks()
        ):
            return True
        if explore_id == NETWORK_PARAMETERS_RID:
            return self.network_parameters is not None
        return explore_id & 0xFFFF0000 == Ids.DB_ACCESS_AREA_BASE and explore_id & 0xFFFF in self._data_blocks

    def _handle_get_multi_variables(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        """Handle GetMultiVariables -- read variables from data blocks.

        Parses the S7CommPlus request format with ItemAddress structures.
        The server extracts db_number from AccessArea and byte offset/size
        from the LID values.

        Reference: thomas-v2/S7CommPlusDriver/Core/GetMultiVariablesRequest.cs
        """
        response = bytearray()
        response += self._build_response_header(FunctionCode.GET_MULTI_VARIABLES, seq_num)

        object_id = struct.unpack_from(">I", request_data, 0)[0] if len(request_data) >= 4 else 0
        if object_id in _CPU_OBJECTS:
            response += self._cpu_variables_reply(object_id, request_data)
            if self._protocol_version < ProtocolVersion.V2:
                response += encode_uint32_vlq(0)
            return bytes(response)

        # Parse request payload
        addresses, _ = _server_parse_item_addresses(request_data)

        # ReturnValue: success
        response += encode_uint64_vlq(0)

        results = [
            self._read_limit(sub_area, lids) if access_area == Ids.OBJECT_ROOT_RID else self._read_address(access_area, lids)
            for access_area, sub_area, lids in addresses
        ]

        # Value list: ItemNumber (1-based) + PValue, terminated by ItemNumber=0
        for i, data in enumerate(results, 1):
            if data is not None:
                response += encode_uint32_vlq(i)  # ItemNumber
                response += data
            # Errors handled in error list below

        # Terminate value list
        response += encode_uint32_vlq(0)

        # Error list
        for i, data in enumerate(results, 1):
            if data is None:
                response += encode_uint32_vlq(i)  # ErrorItemNumber
                response += encode_uint64_vlq(_ITEM_ERROR)

        # Terminate error list
        response += encode_uint32_vlq(0)

        # V1 responses retain the legacy zero IntegrityId field. V2+ responses
        # receive the current per-client counter in _process_request().
        if self._protocol_version < ProtocolVersion.V2:
            response += encode_uint32_vlq(0)

        return bytes(response)

    def _cpu_variables_reply(self, object_id: int, request_data: bytes) -> bytes:
        """The answer to a GetMultiVariables of variables of one CPU object, from :attr:`cpu_variables`."""
        count, offset = decode_uint32_vlq(request_data, 4)
        offset += 4
        _field_count, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed
        values = errors = b""
        for item in range(1, count + 1):
            variable, consumed = decode_uint32_vlq(request_data, offset)
            offset += consumed
            if (object_id, variable) not in self.cpu_variables:
                errors += encode_uint32_vlq(item) + encode_uint64_vlq(_ITEM_ERROR)
                continue
            number = self.cpu_variables[object_id, variable]
            if object_id == Ids.NATIVE_THE_CPU_EXEC_UNIT_RID:
                value = bytes([0x00, DataType.TIMESPAN]) + encode_int64_vlq(number)
            else:
                value = bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(number)
            values += encode_uint32_vlq(item) + value
        return encode_uint64_vlq(0) + values + b"\x00" + errors + b"\x00"

    def _handle_set_multi_variables(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        """Handle SetMultiVariables -- write variables or accept session setup.

        The session setup write (echoing ServerSessionVersion back to the PLC)
        uses the same function code as DB writes but has a different payload
        format (address = attribute ID 306, not a DB AccessArea). We detect
        this by checking whether the first address looks like a session
        attribute (small VLQ value) rather than a DB address (0x8A0Exxxx).

        Reference: thomas-v2/S7CommPlusDriver/Core/SetMultiVariablesRequest.cs
        """
        response = bytearray()
        response += self._build_response_header(FunctionCode.SET_MULTI_VARIABLES, seq_num)

        if self._is_session_setup_write(request_data):
            return_value = 0
            if self._session_key is not None:
                if self._is_valid_session_key_setup(request_data):
                    with self._lock:
                        self._accepted_session_key_setups += 1
                    logger.debug("SetMultiVariables: accepted authenticated session setup write")
                else:
                    return_value = 1
                    logger.warning("SetMultiVariables: rejected missing or malformed SecurityKey setup")
            else:
                logger.debug("SetMultiVariables: accepting session setup write")
            response += encode_uint64_vlq(return_value)
            response += encode_uint32_vlq(0)  # Empty error list
            if self._protocol_version < ProtocolVersion.V2:
                response += encode_uint32_vlq(0)  # Legacy V1 IntegrityId
            return bytes(response)

        # Parse request payload for DB writes
        addresses, values = _server_parse_write_addresses(request_data)

        # Write data
        errors: list[tuple[int, int]] = []
        for i, ((access_area, lids), data) in enumerate(zip(addresses, values), 1):
            if not self._write_address(access_area, lids, data):
                errors.append((i, _ITEM_ERROR))

        # ReturnValue: success
        response += encode_uint64_vlq(0)

        # Error list
        for err_item, err_code in errors:
            response += encode_uint32_vlq(err_item)
            response += encode_uint64_vlq(err_code)

        # Terminate error list
        response += encode_uint32_vlq(0)

        if self._protocol_version < ProtocolVersion.V2:
            response += encode_uint32_vlq(0)  # Legacy V1 IntegrityId

        return bytes(response)

    def _symbolic_db(self, access_area: int) -> Optional[DataBlock]:
        """The data block an AccessArea names, if it is registered."""
        if access_area & 0xFFFF0000 != Ids.DB_ACCESS_AREA_BASE:
            return None
        return self._data_blocks.get(access_area & 0xFFFF)

    def _read_limit(self, array: int, lids: list[int]) -> Optional[bytes]:
        """The DInt answering a read of one of :attr:`communication_limits`; None for any other element."""
        limit = self.communication_limits.get((array, lids[0])) if len(lids) == 1 else None
        return None if limit is None else bytes([0x00, DataType.DINT]) + encode_int32_vlq(limit)

    def _read_address(self, access_area: int, lids: list[int]) -> Optional[bytes]:
        """The PValue answering one read item: a ClassicBlob range as a BLOB, else a symbol; None if neither."""
        item = _resolve_classic_blob(access_area, lids)
        if item is not None:
            data = self._read_item(item)
            return encode_pvalue_blob(data) if data is not None else None
        db = self._symbolic_db(access_area)
        return db.read_symbol(tuple(lids)) if db is not None else None

    def _write_address(self, access_area: int, lids: list[int], data: bytes) -> bool:
        """Write one item, a ClassicBlob range or else a symbol; False, with nothing written, if neither."""
        item = _resolve_classic_blob(access_area, lids)
        if item is not None:
            return self._write_item(item, data)
        db = self._symbolic_db(access_area)
        return db.write_symbol(tuple(lids), data) if db is not None and not db.read_only else False

    def _read_item(self, item: Optional[tuple[int, int, int]]) -> Optional[bytes]:
        """The bytes one item addresses, or None when the emulator cannot serve it.

        That is an address the parser could not resolve, a data block that is not
        registered, or a range not wholly inside the block. The emulator never
        answers such an item with a value.
        """
        if item is None:
            return None
        db_num, byte_offset, byte_size = item
        db = self._data_blocks.get(db_num)
        if db is None:
            return None
        try:
            return db.read(byte_offset, byte_size)
        except IndexError:
            return None

    def _write_item(self, item: Optional[tuple[int, int, int]], data: bytes) -> bool:
        """Write one item. False, with nothing written, when the emulator cannot serve it.

        That is an item ``_read_item`` would not serve, or a value that is not the
        size its address names. Without the size check the range written would be
        the value's, not the address's.
        """
        if item is None:
            return False
        db_num, byte_offset, byte_size = item
        db = self._data_blocks.get(db_num)
        if db is None or db.read_only or len(data) != byte_size:
            return False
        try:
            db.write(byte_offset, data)
        except IndexError:
            return False
        return True

    @staticmethod
    def _is_session_setup_write(request_data: bytes) -> bool:
        """Check if a SetMultiVariables payload is a session setup write.

        Session setup writes address attribute 306 (ServerSessionVersion) or
        1830 (SessionSetupLegitimation), not a DB AccessArea (0x8A0Exxxx).
        We detect this by reading past InObjectId + ItemCount + AddressCount
        and checking the first address VLQ.
        """
        if len(request_data) < 8:
            return False
        offset = 4  # skip InObjectId (4 bytes fixed)
        _item_count, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed
        _addr_count, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed
        if offset >= len(request_data):
            return False
        first_addr, _ = decode_uint32_vlq(request_data, offset)
        return first_addr in (
            ObjectId.SERVER_SESSION_VERSION,
            LegitimationId.SESSION_SETUP_LEGITIMATION,
        )

    def _is_valid_session_key_setup(self, request_data: bytes) -> bool:
        """Validate the SecurityKey shape and configured public-key descriptor."""
        if self._session_key is None or self._public_key_fingerprint is None:
            return False

        try:
            from .v1_session_key.blob_metadata import get_public_key_flags, get_symmetric_key_flags
            from .v1_session_key.keys import get_public_key, parse_fingerprint
            from .v1_session_key.utils import derive_key_id

            family, _ = parse_fingerprint(self._public_key_fingerprint)
            public_key = get_public_key(self._public_key_fingerprint)
            expected_public_id = int.from_bytes(derive_key_id(public_key), "little")

            offset = 4  # InObjectId

            def read_u32() -> int:
                nonlocal offset
                value, consumed = decode_uint32_vlq(request_data, offset)
                offset += consumed
                return value

            def read_u64() -> int:
                nonlocal offset
                value, consumed = decode_uint64_vlq(request_data, offset)
                offset += consumed
                return value

            def expect_bytes(expected: bytes) -> None:
                nonlocal offset
                end = offset + len(expected)
                if request_data[offset:end] != expected:
                    raise ValueError("unexpected SecurityKey field")
                offset = end

            def read_udint(attribute_id: int) -> int:
                if read_u32() != attribute_id:
                    raise ValueError("unexpected SecurityKey attribute")
                expect_bytes(bytes([0x00, DataType.UDINT]))
                return read_u32()

            def read_key_descriptor() -> tuple[int, int]:
                nonlocal offset
                expect_bytes(bytes([0x00, DataType.STRUCT]))
                if struct.unpack_from(">I", request_data, offset)[0] != Ids.SECURITY_KEY_ID:
                    raise ValueError("unexpected key descriptor type")
                offset += 4
                if read_u32() != 1826:
                    raise ValueError("missing key id")
                expect_bytes(bytes([0x00, DataType.ULINT]))
                key_id = read_u64()
                key_flags = read_udint(1827)
                if read_udint(1828) != 0:
                    raise ValueError("invalid internal key flags")
                expect_bytes(b"\x00")
                return key_id, key_flags

            if read_u32() != 2 or read_u32() != 2:
                return False
            if read_u32() != LegitimationId.SESSION_SETUP_LEGITIMATION:
                return False
            if read_u32() != ObjectId.SERVER_SESSION_VERSION or read_u32() != 1:
                return False

            expect_bytes(bytes([0x00, DataType.STRUCT]))
            if struct.unpack_from(">I", request_data, offset)[0] != Ids.STRUCT_SECURITY_KEY:
                return False
            offset += 4
            if read_udint(1801) != 0:
                return False
            if read_u32() != 1802:
                return False
            expect_bytes(bytes([0x00, DataType.USINT, 0x00]))

            if read_u32() != 1803:
                return False
            public_id, public_flags = read_key_descriptor()
            if read_u32() != 1804:
                return False
            _symmetric_id, symmetric_flags = read_key_descriptor()

            if read_u32() != 1805:
                return False
            expect_bytes(bytes([0x00, DataType.BLOB, 0x00]))
            blob_length = read_u32()
            if blob_length == 0 or offset + blob_length > len(request_data):
                return False
            offset += blob_length
            expect_bytes(b"\x00")

            if read_u32() != 2 or offset + 2 > len(request_data):
                return False
            flags = request_data[offset]
            datatype = request_data[offset + 1]
            offset = skip_typed_value(request_data, offset + 2, datatype, flags)

            return (
                public_id == expected_public_id
                and public_flags == get_public_key_flags(family)
                and symmetric_flags == get_symmetric_key_flags(family) | 0x10000
            )
        except (IndexError, LookupError, ValueError, struct.error):
            return False

    def _handle_get_var_substreamed(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        """Handle GetVarSubStreamed — return legitimation challenge or finalization data.

        The client sends this to read a challenge from address 303
        (ServerSessionRequest) during the post-auth legitimation, and
        to finalize legitimation via object 50 / address 7920.
        """
        value = self._block_part_value(request_data)
        if value is not None:
            return self._get_var_substreamed_reply(seq_num, value)
        value = self._identification_value(request_data)
        if value is not None:
            return self._get_var_substreamed_reply(seq_num, value)
        value = self._protection_value(session_id, request_data)
        if value is not None:
            return self._get_var_substreamed_reply(seq_num, value)
        response = bytearray()
        response += self._build_response_header(FunctionCode.GET_VAR_SUBSTREAMED, seq_num)
        response += encode_uint64_vlq(0)  # ReturnValue: success
        # Byte after the ReturnValue. A golden real PLC GVS response carries a
        # 00 here, so the emulator mirrors it. Not a constant across function
        # codes: independent capture analysis notes a golden SetVarSubStreamed
        # response carries 0x0d there instead.
        response += bytes([0x00])

        # Return the session challenge as a USInt array, matching real PLCs.
        if self._session_challenge is not None:
            response += bytes([0x10, DataType.USINT])
            response += encode_uint32_vlq(len(self._session_challenge))
            response += self._session_challenge
        else:
            response += bytes([0x10, DataType.USINT])
            response += encode_uint32_vlq(0)

        # V1 responses retain the legacy zero IntegrityId field. V2+ responses
        # receive the current per-client counter in _process_request().
        if self._protocol_version < ProtocolVersion.V2:
            response += encode_uint32_vlq(0)
        return bytes(response)

    def _block_part_value(self, request_data: bytes) -> Optional[bytes]:
        """The reply value for a read of a data block's values, ``b""`` for a refused one, or None for any other read."""
        try:
            object_id, address, _ = _substreamed_address(request_data)
        except ValueError:
            return None
        if object_id & 0xFFFF0000 != Ids.DB_ACCESS_AREA_BASE:
            return None
        db = self._data_blocks.get(object_id & 0xFFFF)
        return (db.read_part(address) if db is not None else None) or b""

    def _identification_value(self, request_data: bytes) -> Optional[bytes]:
        """The reply value for an identification or clock read, or None for any other read.

        Returns the encoded PValue, or ``b""`` for a refused or unknown address,
        which :meth:`_get_var_substreamed_reply` answers with ACCESS_DENIED or
        OBJECT_NOT_FOUND.
        """
        try:
            object_id = struct.unpack_from(">I", request_data, 0)[0]
            address, _ = decode_uint32_vlq(request_data, 7)
        except (struct.error, ValueError):
            return None
        if object_id == Ids.NATIVE_THE_IM_DATA_RID:
            if address in self.refused_reads or address not in self.identification_records:
                return b""
            record = self.identification_records[address]
            return bytes([0x00, DataType.BLOB]) + encode_uint32_vlq(0) + encode_uint32_vlq(len(record)) + record
        if object_id == Ids.NATIVE_THE_CPU_COMMON_RID and address in (Ids.OBJECT_VARIABLE_TYPE_NAME, Ids.CPU_COMMON_TIME):
            if address in self.refused_reads:
                return b""
            if address == Ids.CPU_COMMON_TIME:
                return encode_timestamp_pvalue(self.plc_time_ns)
            return b"" if self.module_name is None else encode_wstring_pvalue(self.module_name)
        return None

    def _session_legitimation(self, session_id: int) -> _SessionLegitimation:
        """The protection state of a session, created at ``protection_level`` on first use."""
        assert self._protection_level is not None
        with self._lock:
            return self._legitimation.setdefault(session_id, _SessionLegitimation(self._protection_level))

    def _protection_value(self, session_id: int, request_data: bytes) -> Optional[bytes]:
        """The reply value for a protection-level or challenge read, or None for any other read.

        Only with ``protection_level`` set: the session's level as a UDInt, and with a
        ``password`` a fresh 20-byte challenge (the configured ``session_challenge``,
        if any) for each read of ``ServerSessionRequest``.
        """
        if self._protection_level is None:
            return None
        try:
            address, _ = decode_uint32_vlq(request_data, 7)
        except ValueError:
            return None
        state = self._session_legitimation(session_id)
        if address == Ids.EFFECTIVE_PROTECTION_LEVEL:
            return bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(state.level)
        if address == LegitimationId.SERVER_SESSION_REQUEST and self._password is not None:
            state.challenge = self._session_challenge if self._session_challenge is not None else os.urandom(20)
            return bytes([0x10, DataType.USINT]) + encode_uint32_vlq(len(state.challenge)) + state.challenge
        return None

    def _check_legitimation(self, session_id: int, address: int, request_data: bytes, offset: int) -> int:
        """Check a legitimation answer against ``password``; return the SetVariable's return value.

        A legacy answer (``ServerSessionResponse``) and a new one (``Legitimate``)
        must equal what s7commplus's own client builds for the last challenge of
        the session, the new one with the session's OMS secret and ``username``.
        A right answer lowers the session's level to ``legitimated_level``. A
        wrong, malformed or unexpected answer leaves it and is refused.
        """
        assert self._password is not None
        state = self._session_legitimation(session_id)
        challenge = state.challenge
        state.challenge = None  # each challenge answers once
        expected: Optional[bytes] = None
        if address == LegitimationId.SERVER_SESSION_RESPONSE:
            refused = _LEGACY_LEGITIMATION_REFUSED
            header = bytes([0x10, DataType.USINT])
            if challenge is not None and len(challenge) == 20:
                expected = build_legacy_response(self._password, challenge)
        else:
            refused = _NEW_LEGITIMATION_REFUSED
            header = bytes([0x00, DataType.BLOB, 0x00])
            oms_secret = state.oms_secret
            if oms_secret is not None:
                # The key rolls with every new-style attempt, right or wrong, as the
                # reference driver rolls it (thomas-v2/S7CommPlusDriver,
                # Legitimation/Legitimation.cs, "Roll key" before each answer).
                state.oms_secret = derive_legitimation_key(oms_secret)
                if challenge is not None:
                    expected = build_new_response(self._password, challenge, oms_secret, self._username)
        try:
            if request_data[offset : offset + len(header)] != header:
                raise ValueError("unexpected PValue header")
            size, used = decode_uint32_vlq(request_data, offset + len(header))
            start = offset + len(header) + used
            if start + size > len(request_data):
                raise ValueError("answer runs past the request")
            answer = request_data[start : start + size]
        except ValueError as exc:
            logger.warning("SetVariable: refused a malformed legitimation answer: %s", exc)
            return refused
        if expected is None or not hmac.compare_digest(answer, expected):
            logger.info("SetVariable: refused a legitimation answer, protection level stays %d", state.level)
            return refused
        logger.info("SetVariable: legitimated, protection level %d -> %d", state.level, self._legitimated_level)
        state.level = self._legitimated_level
        return 0

    def _get_var_substreamed_reply(self, seq_num: int, value: bytes) -> bytes:
        """A GetVarSubStreamed reply laid out as the PLCs in the identification captures answer.

        An empty ``value`` is refused with ACCESS_DENIED, the code a CPU 1211C sends
        before a login.
        """
        response = bytearray(self._build_response_header(FunctionCode.GET_VAR_SUBSTREAMED, seq_num))
        if not value:
            response += encode_uint64_vlq(_ACCESS_DENIED_RETURN_VALUE)
        else:
            response += encode_uint64_vlq(0) + b"\x00" + value
        if self._protocol_version < ProtocolVersion.V2:
            response += encode_uint32_vlq(0)
        return bytes(response)

    def _handle_set_var_substreamed(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        """Handle SetVarSubStreamed: a part of a data block's values, or the legitimation response blob.

        The client writes the solved 248-byte blob to address 1846
        (Legitimate). The emulated server accepts any blob without
        cryptographic verification.
        """
        return_value = 0
        try:
            object_id, address, offset = _substreamed_address(request_data)
            if object_id & 0xFFFF0000 == Ids.DB_ACCESS_AREA_BASE:
                db = self._data_blocks.get(object_id & 0xFFFF)
                offset = _object_qualifier_key_offset(request_data, offset)
                offset += decode_uint32_vlq(request_data, offset)[1] + 3  # the key qualifier, its terminator and a UInt16
                data, end = _substreamed_blob(request_data, offset)
                if len(request_data) < end + 4 or db is None or not db.write_part(address, data):
                    return_value = _ACCESS_DENIED_RETURN_VALUE
        except (ValueError, IndexError, struct.error):
            return_value = _ACCESS_DENIED_RETURN_VALUE
        response = bytearray()
        response += self._build_response_header(FunctionCode.SET_VAR_SUBSTREAMED, seq_num)
        response += encode_uint64_vlq(return_value)
        response += struct.pack(">I", 0)
        return bytes(response)

    def _handle_set_variable(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        """Handle SetVariable: session activation, legitimation and operating-state writes.

        A SessionKey renewal is accepted only for the next key in
        ``renewal_session_keys``: the emulator cannot derive the new key from the
        blob, so accepting any other would break the next signed request.

        A write of the CPUexecUnit's ``OperatingStateREQ`` (0x877) flips the
        reported :attr:`cpu_state`; see :meth:`_apply_operating_state_request`.
        """
        try:
            _count, consumed = decode_uint32_vlq(request_data, 4)
            address, address_length = decode_uint32_vlq(request_data, 4 + consumed)
        except ValueError:
            return self._build_error_response(seq_num, session_id, FunctionCode.SET_VARIABLE)
        if address == LegitimationId.SESSION_SETUP_LEGITIMATION and not self._accept_session_key_renewal(request_data):
            return self._build_error_response(seq_num, session_id, FunctionCode.SET_VARIABLE)
        if address == Ids.CPU_EXEC_UNIT_OPERATING_STATE_REQ and not self._apply_operating_state_request(
            request_data, 4 + consumed + address_length
        ):
            return self._build_error_response(seq_num, session_id, FunctionCode.SET_VARIABLE)
        if address == Ids.CPU_COMMON_TIME and _count == 1:
            if address in self.refused_reads or not self._apply_time_write(request_data, 4 + consumed + address_length):
                return self._build_error_response(seq_num, session_id, FunctionCode.SET_VARIABLE)
        return_value = 0
        if address == Ids.SESSION_COLLABORATION_TOKEN and session_id not in self._engineering_sessions:
            return_value = _LOAD_REFUSED
        if self._password is not None and address in (LegitimationId.SERVER_SESSION_RESPONSE, LegitimationId.LEGITIMATE):
            return_value = self._check_legitimation(session_id, address, request_data, 4 + consumed + address_length)
        response = bytearray()
        response += self._build_response_header(FunctionCode.SET_VARIABLE, seq_num)
        response += encode_uint64_vlq(return_value)  # Return code: 0 is success
        response += struct.pack(">I", 0)
        return bytes(response)

    def _apply_operating_state_request(self, request_data: bytes, offset: int) -> bool:
        """Apply a ``STOP``/``RUN`` OperatingStateREQ write to :attr:`cpu_state`; False if it is malformed.

        The value must be a DINT: a CPU 1512C-1 PN (firmware V2.9) accepts that
        and refuses a USINT (see issue #8). Beyond that this mirrors only the
        request/response shape produced by ``_build_set_operating_state_payload``.
        Other values are accepted without changing state.
        """
        try:
            # PValue: flags byte, datatype byte, then the VLQ-encoded value.
            if request_data[offset + 1] != DataType.DINT:
                return False
            state_value, _ = decode_int32_vlq(request_data, offset + 2)
        except (IndexError, ValueError):
            return False
        new_state = {
            int(OperatingStateRequest.STOP): CPUState.STOP,
            int(OperatingStateRequest.RUN): CPUState.RUN,
            int(OperatingStateRequest.RUN_REDUNDANT): CPUState.RUN,
        }.get(state_value)
        if new_state is not None:
            with self._lock:
                self._cpu_state = new_state
            logger.debug("SetVariable: OperatingStateREQ=%d -> cpu_state=%s", state_value, new_state.name)
        return True

    def _apply_time_write(self, request_data: bytes, offset: int) -> bool:
        """Set :attr:`plc_time_ns` from a clock write; False if it is not a Timestamp."""
        if request_data[offset : offset + 2] != bytes([0x00, DataType.TIMESTAMP]) or len(request_data) < offset + 10:
            return False
        self.plc_time_ns = struct.unpack_from(">Q", request_data, offset + 2)[0]
        return True

    def _accept_session_key_renewal(self, request_data: bytes) -> bool:
        """Accept a renewal whose SecurityKey names the next configured key."""
        from .v1_session_key.utils import derive_key_id

        with self._lock:
            if not self._renewal_session_keys:
                return False
            key = self._renewal_session_keys[0]
            if encode_uint64_vlq(int.from_bytes(derive_key_id(key), "little")) not in request_data:
                logger.warning("SetVariable: rejected a SessionKey renewal for an unexpected key")
                return False
            self._renewal_session_keys.pop(0)
            self._pending_session_key = key
            self._accepted_session_key_renewals += 1
        return True

    def _key_family(self) -> Optional[int]:
        """The key family of the configured public key fingerprint, or None without a valid one."""
        if self._public_key_fingerprint is None:
            return None
        from .v1_session_key.keys import parse_fingerprint

        try:
            return int(parse_fingerprint(self._public_key_fingerprint)[0])
        except ValueError:
            return None

    def _is_s7_1200_key(self) -> bool:
        """Whether the configured public key fingerprint is an S7-1200 one (key family 01)."""
        from .v1_session_key.keys import KeyFamily

        return self._key_family() == KeyFamily.S7_1200

    def _is_s7_1500_key(self) -> bool:
        """Whether the configured public key fingerprint is an S7-1500 one (key family 00)."""
        from .v1_session_key.keys import KeyFamily

        return self._key_family() == KeyFamily.S7_1500

    def _build_error_response(self, seq_num: int, session_id: int, function_code: int) -> bytes:
        """Build a generic error response for unsupported function codes."""
        response = bytearray()
        response += self._build_response_header(FunctionCode.ERROR, seq_num)
        response += encode_uint32_vlq(0x04B1)  # Error function code
        response += struct.pack(">I", 0)
        return bytes(response)

    @staticmethod
    def _recv_exact(sock: socket.socket, size: int) -> bytes:
        """Receive exactly the specified number of bytes."""
        data = bytearray()
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError("Connection closed")
            data.extend(chunk)
        return bytes(data)

    def __enter__(self) -> "S7CommPlusServer":
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()


# -- Server-side request parsers --


#: The error the emulator returns for an item it cannot serve.
_ITEM_ERROR = 0x8104

#: V2+ (TLS) replies whose IntegrityId a real PLC follows with four zero bytes, as a
#: request's. Over TLS a CPU 1511-1 PN FW V2.9.9 ended a DB read reply `... 00 00 05 00 00 00 00`
#: and a DB write reply `00 00 06 00 00 00 00` (2026-11-29; recorded in s7commplus-lean
#: tls/LeanS7CommPlusTls/Client.lean, whose TLS client requires the four bytes and also read
#: and wrote a CPU 1512SP F-1 PN FW V3.0.3). Other V2 replies are not changed: no TLS capture.
_V2_FILLED_REPLIES = frozenset({FunctionCode.GET_MULTI_VARIABLES, FunctionCode.SET_MULTI_VARIABLES})
_V2_REPLY_FILL = 4

#: SessionKey replies that key family 00 ends with the IntegrityId and four zero bytes
#: (see `S7CommPlusServer._keyed_response`). Not the legitimation, captured on family 01
#: only, nor DeleteObject or EXPLORE. A subscription CreateObject has its own branch there.
_FAMILY_00_FILLED_REPLIES = frozenset(
    {
        FunctionCode.GET_MULTI_VARIABLES,
        FunctionCode.SET_MULTI_VARIABLES,
        FunctionCode.SET_VARIABLE,
        FunctionCode.GET_VAR_SUBSTREAMED,
    }
)

# -- Reply IntegrityId values --
#
# A real PLC answers a request that carries an IntegrityId with the request's id plus the
# request's sequence number (mod 2**32). s7commplus-lean found this on about 1,500 captured
# keyed replies (s7-testlab, 2026-11-28 to 2026-12-07: Lean, s7commplus and TIA Portal
# sessions with a CPU 1211C FW V4.5.2 (key family 01), a CPU 1512SP F-1 PN FW V2.6.1 and
# V1.8.4 and a CPU 1511-1 PN FW V2.9.9 (key family 00), and the CPU 1214C FW V4.2 fixture),
# for GetMultiVariables, SetMultiVariables, SetVariable, GetVarSubStreamed, EXPLORE (refusals
# included), the family-01 legitimation (SetVarSubStreamed), GetLink and DeleteObject; see
# `replyIntegrityId` in s7commplus-lean LeanS7CommPlus/KeyedSession.lean and its
# docs/plans/implementation.md, "Reply IntegrityId values". Over TLS only a read reply is
# captured (CPU 1511-1 PN FW V2.9.9: read id 1 at sequence 4 answered with 5). The emulator
# applies the same rule where no capture covers a reply: every other TLS reply, CreateObject
# in a session (subscriptions) and the legitimation on key family 00. PLCSIM's key family
# (03) keeps the emulator's counter (see `_keyed_response`).
#
# Requests put their id before a fill at the end: before the last four bytes, or five for
# EXPLORE. Two requests the captures name as exceptions put something else there, and the
# PLC answers what it reads in that place: the session activation (address 323) has its key
# qualifier, the sequence number, before its three-byte fill, and is answered with twice
# the sequence number; the S7-1200 challenge read (the V1 layout, three-byte fill) has its
# request field 1 there, and is answered with one plus the sequence number. Reading the id
# before the last four bytes gives both for the ids the captures cover (the challenge read
# was captured only at read id 0); the activation is also named explicitly.


def _integrity_id_before(request_data: bytes, end: int) -> Optional[int]:
    """The IntegrityId whose VLQ ends at ``end``, read backwards, or None if none ends there.

    A VLQ's last byte has its high bit clear and the bytes before it have it set; the
    shortest form is taken. Every request the clients send has a byte with its high bit
    clear just before the id (an ObjectQualifier's last byte, a request field, a fill or
    the last attribute id); the legitimation write, whose id follows a BLOB, is read
    forwards instead (:func:`_legitimation_integrity_id`).
    """
    if end <= 0 or end > len(request_data) or request_data[end - 1] & 0x80:
        return None
    start = end - 1
    while start > 0 and end - start < 5 and request_data[start - 1] & 0x80:
        start -= 1
    while request_data[start] == 0x80 and start < end - 1:  # no empty leading group
        start += 1
    try:
        value, consumed = decode_uint32_vlq(request_data, start)
    except (ValueError, IndexError):
        return None
    return value if start + consumed == end else None


def _object_qualifier_key_offset(request_data: bytes, offset: int) -> int:
    """Where the KeyQualifier value of the ObjectQualifier at ``offset`` starts (see `encode_object_qualifier`)."""
    if struct.unpack_from(">I", request_data, offset)[0] != Ids.OBJECT_QUALIFIER:
        raise ValueError("not an ObjectQualifier")
    offset += 4
    for attribute, value_width in ((Ids.PARENT_RID, 4), (Ids.COMPOSITION_AID, None)):
        found, consumed = decode_uint32_vlq(request_data, offset)
        if found != attribute:
            raise ValueError("unexpected ObjectQualifier member")
        offset += consumed + 2  # the attribute id, then the PValue flags and type
        if value_width is None:
            offset += decode_uint32_vlq(request_data, offset)[1]
        else:
            offset += value_width
    found, consumed = decode_uint32_vlq(request_data, offset)
    if found != Ids.KEY_QUALIFIER:
        raise ValueError("unexpected ObjectQualifier member")
    return offset + consumed + 2


def _substreamed_address(request_data: bytes) -> tuple[int, tuple[int, ...], int]:
    """The object id and address of a substreamed request, and the offset behind them.

    Raises:
        ValueError: If the request does not start with an object id and a UDInt array.
    """
    if len(request_data) < 6 or request_data[4:6] != bytes([0x20, DataType.UDINT]):
        raise ValueError("not a substreamed request")
    count, consumed = decode_uint32_vlq(request_data, 6)
    offset = 6 + consumed
    address = []
    for _ in range(count):
        item, consumed = decode_uint32_vlq(request_data, offset)
        address.append(item)
        offset += consumed
    return struct.unpack_from(">I", request_data, 0)[0], tuple(address), offset


def _substreamed_blob(request_data: bytes, offset: int) -> tuple[bytes, int]:
    """The BLOB PValue at ``offset`` of a substreamed write, and the offset behind it.

    Raises:
        ValueError: If there is no BLOB, or it is cut short.
    """
    if request_data[offset : offset + 3] != bytes([0x00, DataType.BLOB, 0x00]):
        raise ValueError("not a BLOB")
    length, consumed = decode_uint32_vlq(request_data, offset + 3)
    start = offset + 3 + consumed
    if start + length > len(request_data):
        raise ValueError("the BLOB is cut short")
    return request_data[start : start + length], start + length


def _legitimation_integrity_id(request_data: bytes) -> Optional[int]:
    """The IntegrityId of a SetVarSubStreamed of a BLOB: the legitimation write to address 1846, or data block values.

    Its layout (`_build_v1_legitimation_payload`, s7commplus-lean `legitimatePayload`): the
    object id, ``20 04 01``, the address, an ObjectQualifier, the BLOB, the id and four fill
    bytes. The BLOB's last byte may have its high bit set, so the id is read forwards from
    the BLOB's end. Both clients send a fixed-width key qualifier; a VLQ one is accepted too, also with the
    UInt16 behind it that a write of data block values has (`_build_set_var_substreamed_payload`).
    """
    try:
        _object_id, _address, offset = _substreamed_address(request_data)
        key = _object_qualifier_key_offset(request_data, offset)
        after_vlq = key + decode_uint32_vlq(request_data, key)[1] + 1
        for offset in (key + 4, after_vlq, after_vlq + 2):
            if request_data[offset : offset + 3] == bytes([0x00, DataType.BLOB, 0x00]):
                _blob, start = _substreamed_blob(request_data, offset)
                value, consumed = decode_uint32_vlq(request_data, start)
                return value if start + consumed + 4 == len(request_data) else None
    except (ValueError, IndexError, struct.error):
        return None
    return None


#: PLCSIM's key family (`KeyFamily.PLCSIM`), whose reply ids the emulator does not change.
_PLCSIM_KEY_FAMILY = 0x03

#: The address the session activation writes (`_build_session_activate_payload`).
_SESSION_ACTIVATION_ADDRESS = 323

#: The payload offset of a CreateObject's IntegrityId: after the request set (object id,
#: UDInt 0, four zero bytes), where `build_subscription_request` puts it.
_CREATE_OBJECT_INTEGRITY_OFFSET = 11


def _is_session_activation(request_data: bytes) -> bool:
    """Whether a SetVariable payload is the session activation (USINT 5 to address 323)."""
    try:
        _, consumed = decode_uint32_vlq(request_data, 4)
        address, _ = decode_uint32_vlq(request_data, 4 + consumed)
    except (ValueError, IndexError):
        return False
    return address == _SESSION_ACTIVATION_ADDRESS


def _request_integrity_id(function_code: int, request_data: bytes) -> Optional[int]:
    """The IntegrityId a request carries, or None for a request without one (or too short to hold one)."""
    if function_code == FunctionCode.SET_VAR_SUBSTREAMED:
        return _legitimation_integrity_id(request_data)
    if function_code == FunctionCode.CREATE_OBJECT:
        if len(request_data) <= _CREATE_OBJECT_INTEGRITY_OFFSET:
            return None
        try:
            return decode_uint32_vlq(request_data, _CREATE_OBJECT_INTEGRITY_OFFSET)[0]
        except (ValueError, IndexError):
            return None
    fill = 5 if function_code == FunctionCode.EXPLORE else 4
    return _integrity_id_before(request_data, len(request_data) - fill)


def _keyed_reply_integrity_id(frame: bytes) -> Optional[int]:
    """`_reply_integrity_id` for a whole request frame (its V3 envelope already removed)."""
    try:
        _, data_length, consumed = decode_header(frame)
    except ValueError:
        return None
    payload = frame[consumed : consumed + data_length]
    if len(payload) < 14:
        return None
    function_code = struct.unpack_from(">H", payload, 3)[0]
    sequence_number = struct.unpack_from(">H", payload, 7)[0]
    return _reply_integrity_id(function_code, sequence_number, payload[14:])


def _reply_integrity_id(function_code: int, sequence_number: int, request_data: bytes) -> Optional[int]:
    """The IntegrityId a real PLC puts in its reply to a request, or None if the request carries none.

    ``request_data`` is the request payload after its 14-byte header, IntegrityId included.
    The rule and its two exceptions are described above.
    """
    if function_code == FunctionCode.SET_VARIABLE and _is_session_activation(request_data):
        return (2 * sequence_number) & 0xFFFFFFFF
    request_id = _request_integrity_id(function_code, request_data)
    if request_id is None:
        return None
    return (request_id + sequence_number) & 0xFFFFFFFF


# Attribute 8201: a Timestamp an S7-1500 sends with a block about 0.1 s after its last load. Meaning unknown.
_UNKNOWN_BLOCK_TIMESTAMP = 8201


def _requested_attributes(request_data: bytes) -> Optional[frozenset[int]]:
    """The attribute ids a structured EXPLORE request asks for, or None for all of them.

    Layout as `client._build_explore_request` writes it: ExploreId (UInt32), ExploreRequestId (VLQ),
    three flag bytes, the filter-object count (0), then the count and ids of the attributes (VLQs).
    A request too short to hold the list, such as the SessionKey form, asks for all of them.
    """
    try:
        _, consumed = decode_uint32_vlq(request_data, 4)
        offset = 4 + consumed + 4
        if request_data[offset - 1] != 0:  # filter objects are not parsed
            return None
        count, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed
        ids = []
        for _ in range(count):
            attribute, consumed = decode_uint32_vlq(request_data, offset)
            offset += consumed
            ids.append(attribute)
    except (ValueError, IndexError):
        return None
    return frozenset(ids) if ids else None


def _type_info_container_end(reply: bytes) -> Optional[int]:
    """Where the OMS type-info container in a type-info reply body ends: the offset of its TerminatingObject.

    None if the reply does not parse or holds no such container, as a captured reply cut
    by hand may not.
    """
    try:
        _, offset = decode_uint64_vlq(reply, 0)
        offset = reply.find(ElementID.START_OF_OBJECT, offset)
        if offset < 0:
            return None
        container, end = parse_object(reply, offset)
    except (ValueError, IndexError, struct.error, RecursionError):
        return None
    if container.class_id != CLASS_OMS_TYPE_INFO_CONTAINER or reply[end - 1] != ElementID.TERMINATING_OBJECT:
        return None
    return end - 1


def _captured_type_rids(reply: Optional[bytes]) -> frozenset[int]:
    """The RelationIds of the type objects in a captured type-info reply body."""
    if reply is None:
        return frozenset()
    try:
        return frozenset(obj.relation_id for obj in extract_type_info_objects(reply))
    except (ValueError, RecursionError):
        return frozenset()


# Classes of the CPU object (RID 0x30) and of the network parameters (RID 0x4D) on S7-1200/1500 (lab, issue #298)
_CPU_CLASS = 2166
_NETWORK_PARAMETERS_CLASS = 3589


def _start_of_object(rid: int, class_id: int, class_flags: int = 0) -> bytes:
    """StartOfObject with its RelationId (fixed UInt32), ClassId, ClassFlags and a zero AttributeId."""
    header = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid)
    return header + encode_uint32_vlq(class_id) + encode_uint32_vlq(class_flags) + b"\x00"


def _object(rid: int, class_id: int, attributes: dict[int, bytes]) -> bytes:
    """A whole object with ``attributes``, each an id with its PValue."""
    body = b"".join(bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(number) + value for number, value in attributes.items())
    return _start_of_object(rid, class_id) + body + bytes([ElementID.TERMINATING_OBJECT])


def _alarm_class_list(classes: Sequence[AlarmClass]) -> bytes:
    """The AlarmClassList document an S7-1500 sends, which `parse_alarm_classes` reads."""
    root = ET.Element("AlarmClassList")
    for item in classes:
        element = ET.SubElement(root, "AlarmClass", Name=item.name, Id=str(item.id))
        if item.acknowledge is not None:
            element.set("Ack", str(item.acknowledge).lower())
        if item.priority is not None:
            element.set("Prio", str(item.priority))
        for tag, texts in (("DisplayName", item.display_names), ("ShortName", item.short_names)):
            for language_id, text in texts.items():
                ET.SubElement(element, tag, LCID=str(language_id)).text = text
    document: bytes = ET.tostring(root, encoding="utf-8")
    return document


def _name_attribute(name: str) -> bytes:
    """ObjectVariableTypeName (233) attribute carrying ``name`` as a WSTRING."""
    encoded = name.encode("utf-16-be")
    return (
        bytes([ElementID.ATTRIBUTE])
        + encode_uint32_vlq(Ids.OBJECT_VARIABLE_TYPE_NAME)
        + bytes([0x00, DataType.WSTRING])
        + encode_uint32_vlq(len(encoded))
        + encoded
    )


def _resolve_classic_blob(access_area: int, lids: list[int]) -> Optional[tuple[int, int, int]]:
    """The byte range an ItemAddress names, or None when the emulator cannot resolve it.

    The emulator holds a data block as bytes, so the one path it can serve is a
    ClassicBlob range: the marker, a zero-based byte offset and a size. Any other
    path names something only a real PLC's symbol tree could resolve.

    Args:
        access_area: The item's AccessArea
        lids: The LIDs after the AccessSubArea

    Returns:
        (db_number, byte_offset, byte_size), or None
    """
    if len(lids) != 3 or lids[0] != Ids.LID_OMS_STB_CLASSIC_BLOB:
        return None
    return access_area & 0xFFFF, lids[1], lids[2]


def _server_parse_item_addresses(request_data: bytes) -> tuple[list[tuple[int, int, list[int]]], int]:
    """Parse the ItemAddresses of a GetMultiVariables or SetMultiVariables request payload.

    Both start with a fixed UInt32 (LinkId / InObjectId), ItemCount and FieldCount.

    Returns:
        One (access_area, access_sub_area, LIDs after it) per item, in request order,
        and the offset after the last address. A truncated address keeps the LIDs read.
    """
    offset = 0
    addresses: list[tuple[int, int, list[int]]] = []

    # LinkId / InObjectId (UInt32 fixed)
    if offset + 4 > len(request_data):
        return [], offset
    offset += 4

    # ItemCount (VLQ)
    item_count, consumed = decode_uint32_vlq(request_data, offset)
    offset += consumed

    # FieldCount (VLQ)
    _field_count, consumed = decode_uint32_vlq(request_data, offset)
    offset += consumed

    # Parse each ItemAddress
    for _ in range(item_count):
        if offset >= len(request_data):
            break

        # SymbolCrc
        _symbol_crc, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed

        # AccessArea
        access_area, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed

        # NumberOfLIDs
        num_lids, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed

        # AccessSubArea (first LID)
        access_sub_area, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed

        # Additional LIDs
        lids: list[int] = []
        for _ in range(num_lids - 1):  # -1 because AccessSubArea counts as one
            if offset >= len(request_data):
                break
            lid_val, consumed = decode_uint32_vlq(request_data, offset)
            offset += consumed
            lids.append(lid_val)

        addresses.append((access_area, access_sub_area, lids))

    return addresses, offset


def _server_parse_write_addresses(request_data: bytes) -> tuple[list[tuple[int, list[int]]], list[bytes]]:
    """Parse a SetMultiVariables request payload into its addresses (see above) and raw values."""
    items, offset = _server_parse_item_addresses(request_data)
    addresses = [(access_area, lids) for access_area, _, lids in items]
    if not addresses:
        return [], []

    # Parse value list: ItemNumber (VLQ, 1-based) + PValue
    values: list[bytes] = []
    for _ in range(len(addresses)):
        if offset >= len(request_data):
            break
        item_nr, consumed = decode_uint32_vlq(request_data, offset)
        offset += consumed
        if item_nr == 0:
            break
        raw_bytes, consumed = decode_pvalue_to_bytes(request_data, offset)
        offset += consumed
        values.append(raw_bytes)

    return addresses, values


def _server_parse_read_request(request_data: bytes) -> list[Optional[tuple[int, int, int]]]:
    """Parse a GetMultiVariables request payload on the server side.

    Extracts (db_number, byte_offset, byte_size) for each item from the
    S7CommPlus ItemAddress format.

    Returns:
        One entry per item, in request order: (db_number, byte_offset, byte_size),
        or None for an address the emulator cannot resolve as a ClassicBlob range
    """
    addresses, _ = _server_parse_item_addresses(request_data)
    return [_resolve_classic_blob(access_area, lids) for access_area, _, lids in addresses]


def _server_parse_write_request(request_data: bytes) -> tuple[list[Optional[tuple[int, int, int]]], list[bytes]]:
    """Parse a SetMultiVariables request payload on the server side.

    Returns:
        Tuple of (items, values) where items holds, per item in request order,
        (db_number, byte_offset, byte_size) or None for an address the emulator
        cannot resolve as a ClassicBlob range, and values is list of raw bytes to write
    """
    addresses, values = _server_parse_write_addresses(request_data)
    return [_resolve_classic_blob(access_area, lids) for access_area, lids in addresses], values
