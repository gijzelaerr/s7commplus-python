"""The CPU's identification data and clock, without I/O.

TIA Portal's "Online & diagnostics" pages read the CPU's PROFINET
identification and maintenance (I&M) records with GetVarSubStreamed from
object 49 (``Ids.NATIVE_THE_IM_DATA_RID``), one record per address:

- I&M0 (``Ids.IM0_DATA``): order number, serial number, hardware revision and
  the full firmware version
- I&M1 (``Ids.IM1_DATA``): plant designation and location identifier
- I&M2 (``Ids.IM2_DATA``): installation date
- I&M3 (``Ids.IM3_DATA``): additional information

Each reply is a BLOB holding the record as PROFINET defines it (IEC 61158-6-10):
a block header (type, length, version) followed by fixed-width fields, with the
text fields in ASCII, padded with spaces. The module name the user gave the CPU
in TIA is the ``ObjectVariableTypeName`` (233) of theCPUcommon (50), a WString.

The PLC's clock is ``Ids.CPU_COMMON_TIME`` (2421) on theCPUcommon: a Timestamp,
an unsigned 64-bit count of nanoseconds since 1970-01-01 UTC.

Source: TIA Portal V21 captures of a CPU 1211C FW V4.5.2 and a CPU 1512SP F-1 PN
FW V1.8.4 (2026-12-01).
"""

from __future__ import annotations

import datetime
import logging
import struct
from dataclasses import dataclass
from typing import Optional

from ._handshake import _build_get_var_substreamed_payload, _build_set_variable_payload, _response_pvalue_offset
from .codec import decode_pvalue_to_bytes, parse_or_raise_for_return_value
from .error import S7ProtocolError, S7ReturnValueError
from .protocol import DataType, Ids
from .vlq import encode_uint32_vlq

logger = logging.getLogger(__name__)

# The scalar datatypes these replies carry: the I&M records, the module name and the clock.
_REPLY_TYPES = frozenset({DataType.BLOB, DataType.WSTRING, DataType.TIMESTAMP})

# PROFINET I&M block types (IEC 61158-6-10, BlockType 0x0020-0x0023).
IM0_BLOCK_TYPE = 0x0020
IM1_BLOCK_TYPE = 0x0021
IM2_BLOCK_TYPE = 0x0022
IM3_BLOCK_TYPE = 0x0023

# Every record starts with BlockType (2), BlockLength (2) and BlockVersion (2).
_HEADER = 6

# I&M0 after the header: VendorID (2), OrderID (20), IM_Serial_Number (16),
# IM_Hardware_Revision (2), IM_Software_Revision (prefix character and three
# bytes), IM_Revision_Counter (2), IM_Profile_ID (2), IM_Profile_Specific_Type (2),
# IM_Version (2), IM_Supported (2).
_IM0_ORDER = (_HEADER + 2, 20)
_IM0_SERIAL = (_HEADER + 22, 16)
_IM0_HARDWARE = _HEADER + 38
_IM0_SOFTWARE = _HEADER + 40
_IM0_SIZE = _HEADER + 54
# I&M1: IM_Tag_Function (32), IM_Tag_Location (22).
_IM1_FUNCTION = (_HEADER, 32)
_IM1_LOCATION = (_HEADER + 32, 22)
_IM1_SIZE = _HEADER + 54
# I&M2: IM_Date (16), "YYYY-MM-DD HH:MM".
_IM2_DATE = (_HEADER, 16)
_IM2_SIZE = _HEADER + 16
# I&M3: IM_Descriptor (54).
_IM3_DESCRIPTOR = (_HEADER, 54)
_IM3_SIZE = _HEADER + 54

# Prefixes of IM_Software_Revision that PROFINET allows: V(ersion), R(evision),
# P(rototype), U(nder field test), T(est device).
_SOFTWARE_PREFIXES = frozenset(b"VRPUT")

#: Addresses on ``Ids.NATIVE_THE_IM_DATA_RID`` that ``read_identification()`` reads, in order.
IM_ADDRESSES = (Ids.IM0_DATA, Ids.IM1_DATA, Ids.IM2_DATA, Ids.IM3_DATA)

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_MAX_TIMESTAMP_NS = 2**64 - 1


@dataclass(frozen=True)
class PlcIdentification:
    """What a CPU reports about itself in its I&M records and module name.

    A field is ``None`` when the PLC did not answer the read it comes from:
    some PLCs refuse the I&M1 to I&M3 records and the module name to a session
    without the access level a password grants, and a CPU with no project loaded
    answers the I&M1 to I&M3 reads with empty records. Text fields have their padding
    removed; an empty string means the field is set to blanks in TIA.

    Attributes:
        order_number: Article number, e.g. ``"6ES7 211-1AE40-0XB0"`` (I&M0).
        serial_number: Serial number, e.g. ``"S V-ABC12345"`` (I&M0).
        hardware_revision: Hardware revision, e.g. ``14`` (I&M0).
        firmware: Full firmware version with its prefix, e.g. ``"V4.5.2"`` (I&M0).
        plant_designation: Plant designation (I&M1 tag function).
        location: Location identifier (I&M1 tag location).
        installation_date: Installation date as TIA wrote it, e.g. ``"2026-11-26 11:28"`` (I&M2).
        additional_information: Additional information (I&M3 descriptor).
        module_name: The CPU's name in the TIA project, e.g. ``"PLC_1"``.
    """

    order_number: Optional[str] = None
    serial_number: Optional[str] = None
    hardware_revision: Optional[int] = None
    firmware: Optional[str] = None
    plant_designation: Optional[str] = None
    location: Optional[str] = None
    installation_date: Optional[str] = None
    additional_information: Optional[str] = None
    module_name: Optional[str] = None


def _text(record: bytes, field: tuple[int, int]) -> str:
    start, length = field
    return record[start : start + length].decode("ascii", errors="replace").strip(" \x00")


def _check_record(record: bytes, block_type: int, size: int) -> None:
    if len(record) < size:
        raise ValueError(f"I&M record 0x{block_type:04X} is {len(record)} bytes, expected at least {size}")
    found = struct.unpack_from(">H", record, 0)[0]
    if found != block_type:
        raise ValueError(f"expected I&M block type 0x{block_type:04X}, got 0x{found:04X}")


def parse_im0(record: bytes) -> PlcIdentification:
    """Decode an I&M0 record: order number, serial number, hardware revision and firmware.

    Raises:
        ValueError: If the record is short or not an I&M0 block.
    """
    _check_record(record, IM0_BLOCK_TYPE, _IM0_SIZE)
    hardware = struct.unpack_from(">H", record, _IM0_HARDWARE)[0]
    prefix, major, minor, patch = record[_IM0_SOFTWARE : _IM0_SOFTWARE + 4]
    if prefix not in _SOFTWARE_PREFIXES:
        raise ValueError(f"unknown firmware revision prefix 0x{prefix:02X}")
    return PlcIdentification(
        order_number=_text(record, _IM0_ORDER),
        serial_number=_text(record, _IM0_SERIAL),
        hardware_revision=hardware,
        firmware=f"{chr(prefix)}{major}.{minor}.{patch}",
    )


def parse_im1(record: bytes) -> tuple[str, str]:
    """Decode an I&M1 record into (plant designation, location identifier).

    Raises:
        ValueError: If the record is short or not an I&M1 block.
    """
    _check_record(record, IM1_BLOCK_TYPE, _IM1_SIZE)
    return _text(record, _IM1_FUNCTION), _text(record, _IM1_LOCATION)


def parse_im2(record: bytes) -> str:
    """Decode an I&M2 record into its installation date text.

    Raises:
        ValueError: If the record is short or not an I&M2 block.
    """
    _check_record(record, IM2_BLOCK_TYPE, _IM2_SIZE)
    return _text(record, _IM2_DATE)


def parse_im3(record: bytes) -> str:
    """Decode an I&M3 record into its additional information text.

    Raises:
        ValueError: If the record is short or not an I&M3 block.
    """
    _check_record(record, IM3_BLOCK_TYPE, _IM3_SIZE)
    return _text(record, _IM3_DESCRIPTOR)


def identification_from_records(records: dict[int, bytes], module_name: Optional[str] = None) -> PlcIdentification:
    """Combine the I&M records read, keyed by address, into one :class:`PlcIdentification`.

    A record that is missing leaves its fields ``None``.

    Raises:
        ValueError: If a record is malformed.
    """
    identification = parse_im0(records[Ids.IM0_DATA]) if Ids.IM0_DATA in records else PlcIdentification()
    plant = location = date = additional = None
    if Ids.IM1_DATA in records:
        plant, location = parse_im1(records[Ids.IM1_DATA])
    if Ids.IM2_DATA in records:
        date = parse_im2(records[Ids.IM2_DATA])
    if Ids.IM3_DATA in records:
        additional = parse_im3(records[Ids.IM3_DATA])
    return PlcIdentification(
        order_number=identification.order_number,
        serial_number=identification.serial_number,
        hardware_revision=identification.hardware_revision,
        firmware=identification.firmware,
        plant_designation=plant,
        location=location,
        installation_date=date,
        additional_information=additional,
        module_name=module_name,
    )


def parse_variable_reply(payload: bytes, operation: str) -> tuple[int, bytes]:
    """Decode a GetVarSubStreamed reply into (datatype, raw value bytes).

    The reply is a ReturnValue, an optional zero byte, then one PValue. A BLOB
    comes back as its data, a WString as its UTF-8 bytes and a Timestamp as its
    eight big-endian bytes.

    Raises:
        S7ReturnValueError: If the PLC refused the read.
        ValueError: If the reply is malformed.
    """
    offset = parse_or_raise_for_return_value(payload, operation)
    offset = _response_pvalue_offset(payload, offset, lambda flags, datatype: flags == 0 and datatype in _REPLY_TYPES)
    datatype = payload[offset + 1]
    value, _ = decode_pvalue_to_bytes(payload, offset)
    return datatype, value


def parse_module_name(datatype: int, value: bytes) -> str:
    """Decode the module name read from theCPUcommon's ObjectVariableTypeName.

    Raises:
        ValueError: If it is not a WString.
    """
    if datatype != DataType.WSTRING:
        raise ValueError(f"expected the module name as a WString, got datatype 0x{datatype:02X}")
    return value.decode("utf-8", errors="replace")


def timestamp_to_datetime(datatype: int, value: bytes) -> datetime.datetime:
    """Decode the PLC clock (a Timestamp) into an aware UTC :class:`datetime.datetime`.

    The PLC counts nanoseconds; the result keeps microseconds.

    Raises:
        ValueError: If it is not an eight-byte Timestamp.
    """
    if datatype != DataType.TIMESTAMP or len(value) != 8:
        raise ValueError(f"expected an 8-byte Timestamp, got datatype 0x{datatype:02X} with {len(value)} bytes")
    nanoseconds = int.from_bytes(value, "big")
    return _EPOCH + datetime.timedelta(microseconds=nanoseconds // 1000)


def datetime_to_timestamp(value: datetime.datetime) -> int:
    """Nanoseconds since 1970-01-01 UTC for an aware ``value``.

    Raises:
        ValueError: If ``value`` is naive (its time zone would be a guess) or before 1970.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("the PLC time must be timezone-aware, e.g. datetime.now(timezone.utc)")
    delta = value - _EPOCH
    nanoseconds = (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
    if not 0 <= nanoseconds <= _MAX_TIMESTAMP_NS:
        raise ValueError(f"the PLC time must be from 1970-01-01 UTC on, got {value.isoformat()}")
    return nanoseconds


#: Key of the module-name read in :func:`identification_reads`, beside the I&M addresses.
MODULE_NAME_KEY = Ids.OBJECT_VARIABLE_TYPE_NAME


def identification_reads() -> list[tuple[int, bytes]]:
    """The GetVarSubStreamed payloads that read the identification, keyed by address.

    The four I&M records on object 49 come first, in TIA's order of fields, then
    the module name (``MODULE_NAME_KEY``) on theCPUcommon.
    """
    reads: list[tuple[int, bytes]] = [
        (address, _build_get_var_substreamed_payload(Ids.NATIVE_THE_IM_DATA_RID, address)) for address in IM_ADDRESSES
    ]
    reads.append((MODULE_NAME_KEY, _build_get_var_substreamed_payload(Ids.NATIVE_THE_CPU_COMMON_RID, MODULE_NAME_KEY)))
    return reads


def identification_from_replies(replies: dict[int, bytes]) -> PlcIdentification:
    """Decode the replies to :func:`identification_reads`, keyed the same way.

    A read the PLC refused leaves its fields ``None`` (a CPU 1211C refuses
    some before a password login with ``ACCESS_DENIED``); the refusal is logged.
    An empty I&M1 to I&M3 record also leaves its fields ``None`` (a CPU 1214C
    with no project loaded answers those reads with an empty BLOB); an empty
    I&M0 record is still an error.

    Raises:
        S7ProtocolError: If a reply is malformed or carries an unexpected datatype.
    """
    records: dict[int, bytes] = {}
    module_name: Optional[str] = None
    try:
        for key, reply in replies.items():
            what = "module name" if key == MODULE_NAME_KEY else f"I&M record {key}"
            try:
                datatype, value = parse_variable_reply(reply, f"Read of the {what}")
            except S7ReturnValueError as error:
                logger.info("%s", error)
                continue
            if key == MODULE_NAME_KEY:
                module_name = parse_module_name(datatype, value)
            elif datatype != DataType.BLOB:
                raise ValueError(f"expected the {what} as a BLOB, got datatype 0x{datatype:02X}")
            elif not value and key != Ids.IM0_DATA:
                logger.info("The %s is empty", what)
            else:
                records[key] = value
        return identification_from_records(records, module_name)
    except ValueError as error:
        raise S7ProtocolError(f"Malformed identification reply: {error}") from error


def clock_read_payload() -> bytes:
    """The GetVarSubStreamed payload that reads the PLC clock."""
    return _build_get_var_substreamed_payload(Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_TIME)


def clock_from_reply(reply: bytes) -> datetime.datetime:
    """Decode the reply to :func:`clock_read_payload` into an aware UTC datetime.

    Raises:
        S7ReturnValueError: If the PLC refused the read.
        S7ProtocolError: If the reply is malformed.
    """
    try:
        return timestamp_to_datetime(*parse_variable_reply(reply, "Read of the PLC time"))
    except ValueError as error:
        raise S7ProtocolError(f"Malformed PLC time reply: {error}") from error


def clock_write_payload(value: datetime.datetime) -> bytes:
    """The SetVariable payload that sets the PLC clock to ``value``, as TIA sends it.

    Raises:
        ValueError: If ``value`` is naive or before 1970.
    """
    value_pvalue = encode_timestamp_pvalue(datetime_to_timestamp(value))
    return _build_set_variable_payload(Ids.NATIVE_THE_CPU_COMMON_RID, Ids.CPU_COMMON_TIME, value_pvalue)


def encode_timestamp_pvalue(nanoseconds: int) -> bytes:
    """The PValue of a clock write: flags 0, Timestamp, eight big-endian bytes."""
    return bytes([0x00, DataType.TIMESTAMP]) + struct.pack(">Q", nanoseconds)


def encode_wstring_pvalue(text: str) -> bytes:
    """A scalar WString PValue, as the PLC sends the module name."""
    encoded = text.encode("utf-8")
    return bytes([0x00, DataType.WSTRING]) + encode_uint32_vlq(len(encoded)) + encoded
