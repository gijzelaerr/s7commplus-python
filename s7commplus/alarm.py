"""Alarm models and wire decoders for S7CommPlus notifications."""

from __future__ import annotations

import re
import struct
from collections.abc import Sequence
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, replace
from enum import IntEnum
from typing import TYPE_CHECKING, Any

from .codec import decode_blob_element, decode_header, encode_object_qualifier, parse_or_raise_for_return_value
from .protocol import DataType, ElementID, Ids, Opcode, ProtocolVersion
from .vlq import decode_int32_vlq, decode_int64_vlq, decode_uint32_vlq, decode_uint64_vlq, encode_uint32_vlq

if TYPE_CHECKING:
    from .text_library import TextLists

_ALARM_SUBSCRIPTION_RELATION_ID = 0x7FFFC001
_ALARM_REFERENCE_RELATION_ID = 0x51010001
#: The LCID of texts that hold for every language (Windows' LOCALE_INVARIANT).
_INVARIANT_LANGUAGE = 127
_ASSOCIATED_VALUE_TOKEN = re.compile(r"@(\d{1,9})([BCDIORTWXY]?)(%[^@]+)@", re.ASCII)
#: The bytes of each element type a token can name, as in ``@5W%d@``.
_ELEMENT_SIZES = {"B": 1, "C": 1, "Y": 1, "W": 2, "I": 2, "D": 4, "X": 4, "R": 4, "O": 8}
_TEXT_LIST = re.compile(r"%\d*t#(.+)", re.ASCII | re.DOTALL)
_TEXT_LIST_NUMBER = re.compile(r"(\d{1,9})([BCDIWXYK]?)", re.ASCII)
_HEX_OR_BINARY = re.compile(r"%(\d{0,3})([xXb])", re.ASCII)
_CONVERSION = re.compile(r"%[-+ #0]*\d*(?:\.\d*)?[hlL]?([a-zA-Z])", re.ASCII)
#: How deep texts of text lists may use other text lists, and how many texts one alarm text may look up.
_MAX_TEXT_LIST_DEPTH = 8
_MAX_TEXT_LIST_LOOKUPS = 1000
#: A conversion with a width or precision of four digits or more: no alarm text has one, and a huge one
#: would make a string of that size.
_HUGE_CONVERSION = re.compile(r"%[^%a-zA-Z]*\d{4}", re.ASCII)

_SOFTDATATYPE_BOOL = 0x02000001
_SOFTDATATYPE_BYTE = 0x02000002
_SOFTDATATYPE_CHAR = 0x02000003
_SOFTDATATYPE_WORD = 0x02000004
_SOFTDATATYPE_INT = 0x02000005
_SOFTDATATYPE_DWORD = 0x02000006
_SOFTDATATYPE_DINT = 0x02000007
_SOFTDATATYPE_REAL = 0x02000008
_SOFTDATATYPE_STRING = 0x02000013
_SOFTDATATYPE_LREAL = 0x02000030
_SOFTDATATYPE_USINT = 0x02000034
_SOFTDATATYPE_UINT = 0x02000035
_SOFTDATATYPE_UDINT = 0x02000036
_SOFTDATATYPE_SINT = 0x02000037
_SOFTDATATYPE_WCHAR = 0x0200003D
_SOFTDATATYPE_WSTRING = 0x0200003E
_STRING_TYPE_MIN = 0x020A0000
_STRING_TYPE_MAX = 0x020AFFFF
_WSTRING_TYPE_MIN = 0x020B0000
_WSTRING_TYPE_MAX = 0x020BFFFF


class LanguageId(IntEnum):
    """Windows locale identifiers (LCIDs) commonly supported by Siemens HMIs."""

    CHINESE_TRADITIONAL = 1028
    CZECH = 1029
    DANISH = 1030
    GERMAN_GERMANY = 1031
    GREEK = 1032
    ENGLISH_UNITED_STATES = 1033
    SPANISH_TRADITIONAL = 1034
    FINNISH = 1035
    FRENCH_FRANCE = 1036
    HUNGARIAN = 1038
    ITALIAN_ITALY = 1040
    JAPANESE = 1041
    KOREAN = 1042
    DUTCH_NETHERLANDS = 1043
    POLISH = 1045
    PORTUGUESE_BRAZIL = 1046
    RUSSIAN = 1049
    SWEDISH = 1053
    TURKISH = 1055
    CHINESE_SIMPLIFIED = 2052
    DUTCH_BELGIUM = 2067
    PORTUGUESE_PORTUGAL = 2070


@dataclass(frozen=True)
class AlarmText:
    """The texts for one alarm in one PLC language."""

    language_id: LanguageId | int
    info_text: str = ""
    alarm_text: str = ""
    additional_texts: tuple[str, ...] = ()


@dataclass(frozen=True)
class AlarmHmiInfo:
    """What an alarm tells a display, decoded from `Alarm.hmi_info`.

    The fields after ``priority`` are None when the PLC sends an older layout without them.

    Attributes:
        syntax_id: The layout: 256 up to the priority, 258 and more with every field.
        version: The version of the alarm.
        client_alarm_id: The number TIA Portal gives the alarm.
        priority: The priority of the alarm.
        alarm_class: The id of its class (see `AlarmClass`), e.g. 34 for "No Acknowledgement".
        producer: The kind of producer, e.g. 5 for a motion control alarm.
        group_id: Its acknowledgement group.
        flags: Flags of unknown meaning.
    """

    syntax_id: int
    version: int
    client_alarm_id: int
    priority: int
    alarm_class: int | None = None
    producer: int | None = None
    group_id: int | None = None
    flags: int | None = None


@dataclass(frozen=True)
class AlarmClass:
    """An alarm class of the TIA project.

    Attributes:
        id: The id alarms use for it (`AlarmHmiInfo.alarm_class`).
        name: Its name.
        priority: Its priority; None when the PLC does not say.
        acknowledge: Whether its alarms must be acknowledged; None when the PLC does not say.
        display_names: Its display name in each language, by LCID.
        short_names: Its short name in each language, by LCID.
    """

    id: int
    name: str
    priority: int | None = None
    acknowledge: bool | None = None
    display_names: dict[int, str] = field(default_factory=dict)
    short_names: dict[int, str] = field(default_factory=dict)


#: The classes every TIA project has. A PLC lists only the classes its blocks use.
STANDARD_ALARM_CLASSES = (
    AlarmClass(33, "Acknowledgement", 0, True),
    AlarmClass(34, "No Acknowledgement", 0, False),
)


@dataclass(frozen=True)
class Alarm:
    """Current state of a PLC alarm."""

    cpu_alarm_id: int
    all_states_info: int
    domain: int
    message_type: int
    sequence_counter: int
    name: str = ""
    state: str = "unknown"
    timestamp: int | None = None
    acknowledge_timestamp: int | None = None
    hmi_info: bytes = b""
    associated_values: tuple[bytes, ...] = ()
    texts: dict[int, AlarmText] = field(default_factory=dict)

    @property
    def hmi(self) -> AlarmHmiInfo | None:
        """The priority, alarm class and producer in ``hmi_info``; None when it has another layout."""
        return parse_hmi_info(self.hmi_info)


@dataclass(frozen=True)
class AlarmNotification:
    """An unsolicited S7CommPlus alarm notification."""

    subscription_id: int
    credit_tick: int
    sequence_number: int
    subscription_change_counter: int
    timestamp: int | None
    alarms: tuple[Alarm, ...]


@dataclass
class _Object:
    relation_id: int
    class_id: int
    attributes: dict[int, Any] = field(default_factory=dict)
    children: list[_Object] = field(default_factory=list)


@dataclass(frozen=True)
class _Blob:
    root_id: int
    value: bytes


def _attribute(attribute_id: int, datatype: int, value: bytes, flags: int = 0) -> bytes:
    return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute_id) + bytes([flags, datatype]) + value


def _wstring(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return encode_uint32_vlq(len(encoded)) + encoded


def _udint_array(values: Sequence[int], flags: int = 0x20) -> bytes:
    return (
        bytes([flags, DataType.UDINT]) + encode_uint32_vlq(len(values)) + b"".join(encode_uint32_vlq(value) for value in values)
    )


def _uint_array(values: list[int], flags: int = 0x10) -> bytes:
    return bytes([flags, DataType.UINT]) + encode_uint32_vlq(len(values)) + b"".join(struct.pack(">H", value) for value in values)


def build_alarm_subscription_request(
    subscription_container_id: int,
    language_ids: Sequence[LanguageId | int] | None = None,
    domains: list[int] | None = None,
    credit_limit: int = 10,
    *,
    texts_and_domain_filter: bool = True,
) -> bytes:
    """Build an alarm-subscription CREATE_OBJECT payload.

    With ``texts_and_domain_filter=False`` the alarm reference object leaves out
    ``AlarmDomainFilter`` (7731), ``TextLanguages`` (8181) and ``SendTexts`` (8173).
    A CPU 1214C FW V4.2 refuses the full request with ``INVALID_AID`` and accepts
    this one (#173). Those attributes carry ``domains`` and ``language_ids``, so
    both must be ``None`` then.
    """
    if not -1 <= credit_limit <= 255:
        raise ValueError("credit_limit must be -1 (unlimited) or between 0 and 255")
    if not texts_and_domain_filter and (language_ids is not None or domains is not None):
        raise ValueError(
            "this PLC refuses the alarm domain filter and text languages in an alarm subscription (#173); "
            "pass domains=None and language_ids=None"
        )
    languages = [] if language_ids is None else language_ids
    domain_filter = [0xFFFF] if domains is None else domains
    if any(not 0 <= value <= 0xFFFF for value in domain_filter):
        raise ValueError("alarm domains must be UInt16 values")
    if any(not 0 <= value <= 0xFFFFFFFF for value in languages):
        raise ValueError("language IDs must be UInt32 values")

    payload = bytearray()
    payload += struct.pack(">I", subscription_container_id)
    payload += bytes([0, DataType.UDINT]) + encode_uint32_vlq(0)
    payload += struct.pack(">I", 0)
    payload += bytes([ElementID.START_OF_OBJECT])
    payload += struct.pack(">I", _ALARM_SUBSCRIPTION_RELATION_ID)
    payload += encode_uint32_vlq(Ids.CLASS_SUBSCRIPTION)
    payload += encode_uint32_vlq(0) + encode_uint32_vlq(0)
    payload += _attribute(
        Ids.OBJECT_VARIABLE_TYPE_NAME,
        DataType.WSTRING,
        _wstring(f"Subscription_{_ALARM_SUBSCRIPTION_RELATION_ID}"),
    )
    payload += _attribute(Ids.SUBSCRIPTION_FUNCTION_CLASS_ID, DataType.USINT, b"\x02")
    payload += _attribute(Ids.SUBSCRIPTION_MISSED_SENDINGS, DataType.UINT, struct.pack(">H", 0))
    payload += _attribute(Ids.SUBSCRIPTION_SUBSYSTEM_ERROR, DataType.LINT, encode_uint32_vlq(0))
    payload += _attribute(Ids.SUBSCRIPTION_ROUTE_MODE, DataType.USINT, b"\x02")
    payload += _attribute(Ids.SUBSCRIPTION_ACTIVE, DataType.BOOL, b"\x01")
    payload += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.SUBSCRIPTION_REFERENCE_LIST)
    payload += _udint_array([0x80010000, 0, 0])
    payload += _attribute(Ids.SUBSCRIPTION_CYCLE_TIME, DataType.UDINT, encode_uint32_vlq(0))
    payload += _attribute(Ids.SUBSCRIPTION_DELAY_TIME, DataType.UDINT, encode_uint32_vlq(0))
    payload += _attribute(Ids.SUBSCRIPTION_DISABLED, DataType.USINT, b"\x00")
    payload += _attribute(Ids.SUBSCRIPTION_COUNT, DataType.USINT, b"\x00")
    payload += _attribute(Ids.SUBSCRIPTION_CREDIT_LIMIT, DataType.INT, struct.pack(">h", credit_limit))
    payload += _attribute(Ids.SUBSCRIPTION_TICKS, DataType.UINT, struct.pack(">H", 0xFFFF))

    payload += bytes([ElementID.START_OF_OBJECT])
    payload += struct.pack(">I", _ALARM_REFERENCE_RELATION_ID)
    payload += encode_uint32_vlq(Ids.ALARM_SUBSCRIPTION_REF_CLASS_RID)
    payload += encode_uint32_vlq(0) + encode_uint32_vlq(0)
    payload += _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING, _wstring("S7pDriver_Alarming"))
    payload += _attribute(Ids.SUBSCRIPTION_REFERENCE_TRIGGER_MODE, DataType.USINT, b"\x03")
    payload += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN)
    payload += _uint_array([0] * 10)
    if texts_and_domain_filter:
        payload += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.ALARM_SUBSCRIPTION_REF_ALARM_DOMAIN_FILTER)
        payload += _uint_array(domain_filter, flags=0x20)
        payload += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.ALARM_SUBSCRIPTION_REF_TEXT_LANGUAGES)
        payload += _udint_array(languages)
        payload += _attribute(Ids.ALARM_SUBSCRIPTION_REF_SEND_TEXTS, DataType.BOOL, b"\x01")
    payload += bytes([ElementID.RELATION])
    payload += encode_uint32_vlq(Ids.ALARM_SUBSCRIPTION_REF_ITS_ALARM_SUBSYSTEM)
    payload += struct.pack(">I", Ids.NATIVE_THE_ALARM_SUBSYSTEM_RID)
    payload += bytes([ElementID.TERMINATING_OBJECT, ElementID.TERMINATING_OBJECT])
    payload += struct.pack(">I", 0)
    return bytes(payload)


def build_delete_alarm_subscription_request(subscription_container_id: int, protocol_version: int) -> bytes:
    """Build the DeleteObject payload used for an alarm subscription container."""
    return (
        struct.pack(">I", subscription_container_id)
        + b"\x00"
        + encode_object_qualifier(protocol_version=protocol_version)
        + struct.pack(">I", 0)
    )


def build_alarm_explore_request() -> bytes:
    """Build an EXPLORE request for the current alarm state."""
    attributes = [
        Ids.ALARM_DAI_CPU_ALARM_ID,
        Ids.ALARM_DAI_ALL_STATES_INFO,
        Ids.ALARM_DAI_DOMAIN,
        Ids.ALARM_DAI_COMING,
        Ids.ALARM_DAI_GOING,
        Ids.ALARM_DAI_MESSAGE_TYPE,
        Ids.ALARM_DAI_HMI_INFO,
        Ids.OBJECT_VARIABLE_TYPE_NAME,
        Ids.ALARM_DAI_SEQUENCE_COUNTER,
        Ids.ALARM_DAI_TEXTS,
    ]
    payload = bytearray(struct.pack(">I", Ids.NATIVE_THE_ALARM_SUBSYSTEM_RID))
    payload += encode_uint32_vlq(Ids.ALARM_SUBSYSTEM_UPDATE_RELEVANT_DAI)
    payload += b"\x01\x01\x00\x00"
    payload += encode_uint32_vlq(len(attributes))
    for attribute_id in attributes:
        payload += encode_uint32_vlq(attribute_id)
    payload += struct.pack(">I", 0) + b"\x00"
    return bytes(payload)


def _read_vlq32(data: bytes, offset: int) -> tuple[int, int]:
    value, consumed = decode_uint32_vlq(data, offset)
    return value, offset + consumed


def _read_vlq64(data: bytes, offset: int) -> tuple[int, int]:
    value, consumed = decode_uint64_vlq(data, offset)
    return value, offset + consumed


def _decode_scalar(data: bytes, offset: int, datatype: int) -> tuple[Any, int]:
    if datatype == DataType.NULL:
        return None, offset
    if datatype == DataType.BOOL:
        return bool(data[offset]), offset + 1
    if datatype in (DataType.USINT, DataType.BYTE):
        return data[offset], offset + 1
    if datatype == DataType.SINT:
        return struct.unpack_from(">b", data, offset)[0], offset + 1
    if datatype in (DataType.UINT, DataType.WORD):
        return struct.unpack_from(">H", data, offset)[0], offset + 2
    if datatype == DataType.INT:
        return struct.unpack_from(">h", data, offset)[0], offset + 2
    if datatype in (DataType.UDINT, DataType.AID):
        return _read_vlq32(data, offset)
    if datatype == DataType.DINT:
        value, consumed = decode_int32_vlq(data, offset)
        return value, offset + consumed
    if datatype == DataType.ULINT:
        return _read_vlq64(data, offset)
    if datatype in (DataType.LINT, DataType.TIMESPAN):
        value, consumed = decode_int64_vlq(data, offset)
        return value, offset + consumed
    if datatype in (DataType.DWORD, DataType.RID):
        return struct.unpack_from(">I", data, offset)[0], offset + 4
    if datatype == DataType.LWORD:
        return struct.unpack_from(">Q", data, offset)[0], offset + 8
    if datatype == DataType.REAL:
        return struct.unpack_from(">f", data, offset)[0], offset + 4
    if datatype == DataType.LREAL:
        return struct.unpack_from(">d", data, offset)[0], offset + 8
    if datatype == DataType.TIMESTAMP:
        return struct.unpack_from(">Q", data, offset)[0], offset + 8
    if datatype == DataType.WSTRING:
        size, offset = _read_vlq32(data, offset)
        end = offset + size
        return data[offset:end].decode("utf-8", errors="replace"), end
    if datatype == DataType.BLOB:
        root_id, blob, consumed = decode_blob_element(data, offset)
        return _Blob(root_id, blob), offset + consumed
    if datatype == DataType.STRUCT:
        struct_id = struct.unpack_from(">I", data, offset)[0]
        offset += 4
        members: dict[int, Any] = {0: struct_id}
        while offset < len(data) and data[offset] != 0:
            member_id, offset = _read_vlq32(data, offset)
            value, offset = _decode_value(data, offset)
            members[member_id] = value
        return members, offset + 1
    raise ValueError(f"Unsupported alarm value datatype: {datatype:#x}")


def _decode_value(data: bytes, offset: int) -> tuple[Any, int]:
    if offset + 2 > len(data):
        raise ValueError("Truncated alarm value")
    flags, datatype = data[offset], data[offset + 1]
    offset += 2
    if flags == 0x40:
        values: dict[int, Any] = {}
        key, offset = _read_vlq32(data, offset)
        while key:
            value, offset = _decode_scalar(data, offset, datatype)
            values[key] = value
            key, offset = _read_vlq32(data, offset)
        return values, offset
    if flags in (0x10, 0x20):
        count, offset = _read_vlq32(data, offset)
        array_values: list[Any] = []
        for _ in range(count):
            value, offset = _decode_scalar(data, offset, datatype)
            array_values.append(value)
        return array_values, offset
    return _decode_scalar(data, offset, datatype)


def _decode_object(data: bytes, offset: int) -> tuple[_Object, int]:
    if data[offset] != ElementID.START_OF_OBJECT:
        raise ValueError("Expected S7CommPlus object")
    offset += 1
    relation_id = struct.unpack_from(">I", data, offset)[0]
    offset += 4
    class_id, offset = _read_vlq32(data, offset)
    _, offset = _read_vlq32(data, offset)  # class flags
    _, offset = _read_vlq32(data, offset)  # attribute id
    result = _Object(relation_id, class_id)
    while offset < len(data):
        tag = data[offset]
        if tag == ElementID.TERMINATING_OBJECT:
            return result, offset + 1
        if tag == ElementID.START_OF_OBJECT:
            child, offset = _decode_object(data, offset)
            result.children.append(child)
            continue
        if tag == ElementID.ATTRIBUTE:
            attribute_id, value_offset = _read_vlq32(data, offset + 1)
            value, offset = _decode_value(data, value_offset)
            result.attributes[attribute_id] = value
            continue
        if tag == ElementID.RELATION:
            _, offset = _read_vlq32(data, offset + 1)
            offset += 4
            continue
        raise ValueError(f"Unsupported object element: {tag:#x}")
    raise ValueError("Unterminated S7CommPlus object")


def _decode_objects(data: bytes, offset: int) -> tuple[list[_Object], int]:
    objects = []
    while offset < len(data) and data[offset] == ElementID.START_OF_OBJECT:
        obj, offset = _decode_object(data, offset)
        objects.append(obj)
    return objects, offset


def explored_object(response: bytes, relation_id: int) -> _Object:
    """The object ``relation_id`` in an EXPLORE reply, with its attributes and the objects in it.

    Raises:
        ValueError: If the reply holds no such object, or is truncated or malformed.
    """
    # The IntegrityId before the objects can hold any byte, so look for the start of the object with its RID
    start = response.find(bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", relation_id))
    if start < 0:
        raise ValueError(f"EXPLORE reply holds no object 0x{relation_id:08X}")
    try:
        return _decode_object(response, start)[0]
    except (struct.error, IndexError, RecursionError) as exc:
        raise ValueError(f"EXPLORE reply is truncated or malformed: {exc}") from exc


def _decode_associated_value(blob: _Blob) -> object | None:
    """Decode an alarm SD value using its Softdatatype root ID."""
    root_id, value = blob.root_id, blob.value
    try:
        if root_id == _SOFTDATATYPE_STRING or _STRING_TYPE_MIN <= root_id <= _STRING_TYPE_MAX:
            size = value[1]
            return value[2 : 2 + size].decode("latin-1", errors="replace")
        if root_id == _SOFTDATATYPE_WSTRING or _WSTRING_TYPE_MIN <= root_id <= _WSTRING_TYPE_MAX:
            size = struct.unpack_from(">H", value, 2)[0]
            return value[4 : 4 + 2 * size].decode("utf-16-be", errors="replace")
        if root_id == _SOFTDATATYPE_BOOL:
            return bool(value[0])
        if root_id in (_SOFTDATATYPE_BYTE, _SOFTDATATYPE_USINT):
            return value[0]
        if root_id == _SOFTDATATYPE_CHAR:
            return value[:1].decode("latin-1", errors="replace")
        if root_id == _SOFTDATATYPE_SINT:
            return int(struct.unpack(">b", value)[0])
        if root_id in (_SOFTDATATYPE_WORD, _SOFTDATATYPE_UINT):
            return int(struct.unpack(">H", value)[0])
        if root_id == _SOFTDATATYPE_INT:
            return int(struct.unpack(">h", value)[0])
        if root_id in (_SOFTDATATYPE_DWORD, _SOFTDATATYPE_UDINT):
            return int(struct.unpack(">I", value)[0])
        if root_id == _SOFTDATATYPE_DINT:
            return int(struct.unpack(">i", value)[0])
        if root_id == _SOFTDATATYPE_REAL:
            return float(struct.unpack(">f", value)[0])
        if root_id == _SOFTDATATYPE_LREAL:
            return float(struct.unpack(">d", value)[0])
        if root_id == _SOFTDATATYPE_WCHAR:
            return value[:2].decode("utf-16-be", errors="replace")
    except (IndexError, struct.error):
        return None
    return None


def parse_hmi_info(data: bytes) -> AlarmHmiInfo | None:
    """Decode the HmiInfo of an alarm (attribute 7813); None when it is cut short or has an unknown layout.

    Source: the field list of dotnetprojects/S7CommPlusDriver, ``Alarming``. The alarm descriptions a CPU 1511-1 PN FW V2.9.9
    and a CPU 1512SP F-1 PN FW V4.1.6 hold (attribute 7859) end with the same fields, and their class and producer are the
    ones in the XML of the same alarms. No lab CPU had an active alarm to compare with.
    """
    if len(data) < 9:
        return None
    syntax_id, version, client_alarm_id, priority = struct.unpack_from(">HHIB", data)
    if syntax_id < 256:
        return None
    if syntax_id < 258:
        return AlarmHmiInfo(syntax_id, version, client_alarm_id, priority)
    if len(data) < 17:
        return None
    return AlarmHmiInfo(syntax_id, version, client_alarm_id, priority, *struct.unpack_from(">HBBB", data, 12))


class _AssociatedValues:
    """The associated values of an alarm as the tokens in its texts name them.

    An alarm of a Program_Alarm has one typed value per number, as in ``@1%d@``. A system diagnostics alarm has one block of
    bytes instead: untyped BLOBs, of which the second holds them, and ``@3W%d@`` is its third word.
    """

    def __init__(self, values: Sequence[_Blob]) -> None:
        self._values = values
        untyped = len(values) > 1 and not any(value.root_id for value in values)
        self._packed = values[1].value if untyped else None

    def get(self, index: int, element: str) -> Any:
        """Value ``index``: bytes for an integer or an element of the packed values, else a float, a string or None."""
        size = _ELEMENT_SIZES.get(element)
        if self._packed is not None:
            raw = self._packed[(index - 1) * size : index * size] if size and index > 0 else b""
            return raw if size and len(raw) == size else None
        value = _decode_associated_value(self._values[index]) if index < len(self._values) else None
        if size is None or not isinstance(value, int):
            return value
        return (int(value) % (1 << 8 * size)).to_bytes(size, "big")


def _unsigned(value: Any, root_size: int) -> int | None:
    """An integer value as the unsigned number of its bytes; None for a value that is no integer."""
    if isinstance(value, bytes):
        return int.from_bytes(value, "big")
    if not isinstance(value, int):
        return None
    return value if value >= 0 else value + (1 << 8 * root_size)


def _show(value: Any, element: str, conversion: str, root_size: int) -> str | None:
    """``value`` as the conversion of a token shows it, or None when it cannot."""
    if _HUGE_CONVERSION.search(conversion):
        return None
    hex_or_binary = _HEX_OR_BINARY.fullmatch(conversion)
    kind = _CONVERSION.search(conversion)
    if kind is None:
        return None
    if kind.group(1) in "xXbuo" and not isinstance(value, (str, float)):
        value = _unsigned(value, root_size)
        if hex_or_binary is not None:  # padded with zeros: system diagnostics texts show a MAC address as @35Y%2X@-@36Y%2X@
            width, base = hex_or_binary.groups()
            return format(value, base).zfill(int(width or 0))
    elif isinstance(value, bytes):
        if kind.group(1) in "eEfFgG":
            if element not in "RXDO":
                return None
            value = struct.unpack(">d" if element == "O" else ">f", value)[0]
        elif kind.group(1) == "s":
            value = "".join(c if c.isprintable() else " " for c in value.decode("latin-1")).strip()
        else:
            value = int.from_bytes(value, "big", signed=kind.group(1) in "di")
    try:
        shown: str = conversion % value
        return shown
    except (TypeError, ValueError, OverflowError):  # OverflowError: an infinite REAL as %d, %c of a large number
        return None


def _root_size(values: Sequence[_Blob], index: int) -> int:
    return len(values[index].value) if index < len(values) else 0


def _interpolate_associated_values(
    text: str, values: Sequence[_Blob], text_lists: TextLists | None = None, language_id: int = 0
) -> str:
    """``text`` with its tokens replaced by the associated values they name.

    A token is ``@``, the number of a value, an optional element type, a conversion and ``@``: ``@1%5.2f@`` or ``@3W%d@``.
    The conversion is that of C's printf, or ``%t#`` and a text list, whose text for the value is filled in and may hold
    tokens itself: ``@1%t#280K@`` uses list 280, ``@1W%t#7W@`` the list whose number is in word 7, ``@1%t#Name@`` a named one.
    Those of the system diagnostics texts are read that way because word 7 then decides between the lists of CPU states,
    channels and channel errors, which give the same value different texts. A token that cannot be filled in stays as it is.
    """
    source = _AssociatedValues(values)
    lookups = 0

    def listed(index: int, element: str, name: str, depth: int) -> str | None:
        nonlocal lookups
        value = _unsigned(source.get(index, element), _root_size(values, index))
        if text_lists is None or value is None or depth >= _MAX_TEXT_LIST_DEPTH or lookups >= _MAX_TEXT_LIST_LOOKUPS:
            return None
        text_list: int | str | None = name
        number = _TEXT_LIST_NUMBER.fullmatch(name)
        if number is not None:
            text_list = int(number.group(1))
            if number.group(2) not in ("", "K"):
                text_list = _unsigned(source.get(text_list, number.group(2)), _root_size(values, text_list))
        found = None if text_list is None else text_lists.find(text_list, value, language_id)
        lookups += 1
        return None if found is None else fill(found, depth + 1)

    def fill(template: str, depth: int) -> str:
        def token(match: re.Match[str]) -> str:
            index, element, conversion = int(match.group(1)), match.group(2), match.group(3)
            text_list = _TEXT_LIST.fullmatch(conversion)
            if text_list is not None:
                shown = listed(index, element, text_list.group(1), depth)
            else:
                value = source.get(index, element)
                shown = None if value is None else _show(value, element, conversion, _root_size(values, index))
            return match.group(0) if shown is None else shown

        return _ASSOCIATED_VALUE_TOKEN.sub(token, template)

    return fill(text, 0)


def _alarm_texts(
    value: Any,
    language_ids: set[LanguageId | int] | None,
    associated_values: Sequence[_Blob],
    text_lists: TextLists | None = None,
) -> dict[int, AlarmText]:
    grouped: dict[int, dict[int, str]] = {}
    if not isinstance(value, dict):
        return {}
    for key, blob in value.items():
        if not isinstance(key, int) or not isinstance(blob, _Blob):
            continue
        grouped.setdefault(key >> 16, {})[key & 0xFFFF] = blob.value.decode("utf-8", errors="replace")
    template = grouped.get(_INVARIANT_LANGUAGE)
    if template is not None and text_lists is not None:
        # texts for every language, which only text lists translate
        for language_id in text_lists.languages:
            grouped.setdefault(language_id, template)
    result = {}
    for language_id, templates in grouped.items():
        if language_ids is not None and language_id not in language_ids:
            continue
        texts = {
            text_id: _interpolate_associated_values(text, associated_values, text_lists, language_id)
            for text_id, text in templates.items()
        }
        additional = tuple(texts.get(i, "") for i in range(3, 12))
        result[language_id] = AlarmText(language_id, texts.get(1, ""), texts.get(2, ""), additional)
    return result


def _alarm_from_object(obj: _Object, language_ids: set[LanguageId | int] | None, text_lists: TextLists | None = None) -> Alarm:
    attrs = obj.attributes
    state_id = Ids.ALARM_DAI_COMING if Ids.ALARM_DAI_COMING in attrs else Ids.ALARM_DAI_GOING
    state_value = attrs.get(state_id)
    state = "coming" if state_id == Ids.ALARM_DAI_COMING else "going"
    timestamp: int | None = None
    acknowledge_timestamp: int | None = None
    associated_blobs: tuple[_Blob, ...] = ()
    if isinstance(state_value, dict):
        timestamp_value = state_value.get(3475)
        acknowledge_value = state_value.get(3646)
        timestamp = timestamp_value if isinstance(timestamp_value, int) else None
        acknowledge_timestamp = acknowledge_value if isinstance(acknowledge_value, int) else None
        raw_values = state_value.get(3476)
        if isinstance(raw_values, list):
            associated_blobs = tuple(value for value in raw_values if isinstance(value, _Blob))
    hmi = attrs.get(Ids.ALARM_DAI_HMI_INFO)
    return Alarm(
        cpu_alarm_id=int(attrs.get(Ids.ALARM_DAI_CPU_ALARM_ID, 0)),
        all_states_info=int(attrs.get(Ids.ALARM_DAI_ALL_STATES_INFO, 0)),
        domain=int(attrs.get(Ids.ALARM_DAI_DOMAIN, 0)),
        message_type=int(attrs.get(Ids.ALARM_DAI_MESSAGE_TYPE, 0)),
        sequence_counter=int(attrs.get(Ids.ALARM_DAI_SEQUENCE_COUNTER, 0)),
        name=str(attrs.get(Ids.OBJECT_VARIABLE_TYPE_NAME, "")),
        state=state if state_value is not None else "unknown",
        timestamp=timestamp,
        acknowledge_timestamp=acknowledge_timestamp,
        hmi_info=hmi.value if isinstance(hmi, _Blob) else b"",
        associated_values=tuple(blob.value for blob in associated_blobs),
        texts=_alarm_texts(attrs.get(Ids.ALARM_DAI_TEXTS), language_ids, associated_blobs, text_lists),
    )


def parse_alarm_explore_response(
    response: bytes, language_ids: Sequence[LanguageId | int] | None = None, text_lists: TextLists | None = None
) -> list[Alarm]:
    """Parse the payload returned by an alarm-subsystem EXPLORE request.

    With ``text_lists`` the texts are filled in from the PLC's text lists too.

    Raises:
        S7ReturnValueError: If the ReturnValue is non-zero.
        ValueError: If the response is truncated or malformed.
    """
    try:
        return _parse_alarm_explore_response(response, language_ids, text_lists)
    except (struct.error, IndexError) as exc:
        raise ValueError(f"Alarm browse response is truncated or malformed: {exc}") from exc


def _parse_alarm_explore_response(
    response: bytes, language_ids: Sequence[LanguageId | int] | None, text_lists: TextLists | None
) -> list[Alarm]:
    offset = parse_or_raise_for_return_value(response, "Alarm browse")
    if offset + 4 > len(response):
        raise ValueError("Alarm browse response is truncated")
    offset += 4  # ExploreId
    # IntegrityId is between ExploreId and the object list on V2+ responses.
    while offset < len(response) and response[offset] != ElementID.START_OF_OBJECT:
        _, offset = _read_vlq32(response, offset)
    objects, _ = _decode_objects(response, offset)
    wanted = set(language_ids) if language_ids is not None else None
    return [_alarm_from_object(obj, wanted, text_lists) for obj in objects if obj.class_id == Ids.ALARM_DAI_CLASS_RID]


def parse_alarm_notification(
    frame: bytes, language_ids: Sequence[LanguageId | int] | None = None, text_lists: TextLists | None = None
) -> AlarmNotification:
    """Parse one complete S7CommPlus notification frame.

    With ``text_lists`` the texts are filled in from the PLC's text lists too.

    Raises:
        ValueError: If the frame is not a notification, or is truncated or malformed.
    """
    try:
        return _parse_alarm_notification(frame, language_ids, text_lists)
    except (struct.error, IndexError) as exc:
        raise ValueError(f"Alarm notification is truncated or malformed: {exc}") from exc


def _parse_alarm_notification(
    frame: bytes, language_ids: Sequence[LanguageId | int] | None, text_lists: TextLists | None
) -> AlarmNotification:
    if len(frame) < 5 or frame[0] != 0x72:
        raise ValueError("Invalid S7CommPlus notification frame")
    version, data_length, consumed = decode_header(frame)
    data = frame[consumed : consumed + data_length]
    # A V1 SessionKey session (an S7-1500 or S7-1200 without TLS) sends V3
    # frames, whose body starts with the HMAC: a length byte and the digest.
    if version == ProtocolVersion.V3 and data:
        hash_length = data[0]
        if hash_length and len(data) > 1 + hash_length:
            data = data[1 + hash_length :]
    if not data or data[0] != Opcode.NOTIFICATION:
        raise ValueError("Expected S7CommPlus notification opcode")
    offset = 1
    subscription_id = struct.unpack_from(">I", data, offset)[0]
    # Three u16 after the subscription id. Independent TIA captures show the
    # constant pattern 04 00 00 00 00 00 (first u16 = 4, then two zeros) on
    # two different subscription objects, so it is a marker, not a counter.
    # The grammar after these bytes differs between alarm notifications and
    # event/data notifications; see docs/subscriptions-alarms.rst.
    offset += 10
    credit_tick = data[offset]
    offset += 1
    sequence_number, offset = _read_vlq32(data, offset)
    change_counter = data[offset]
    timestamp: int | None = None
    if change_counter:
        offset += 1
    else:
        # The change counter follows the timestamp, as in a data notification
        # (subscription.parse_subscription_notification).
        timestamp = struct.unpack_from(">Q", data, offset)[0]
        change_counter = data[offset + 8]
        offset += 9
    # Skip the data-change value list. Alarm-only subscriptions terminate it with zero.
    while offset < len(data) and data[offset] != 0:
        raise ValueError("Mixed data/alarm notifications are not supported")
    offset += 1
    alarms: list[Alarm] = []
    if offset < len(data) and data[offset] != 0:
        alarm_subscription_id = struct.unpack_from(">I", data, offset)[0]
        offset += 6
        if data[offset] != 0x81:
            raise ValueError(f"Unsupported alarm notification return value: {data[offset]:#x}")
        offset += 1
        objects, _ = _decode_objects(data, offset)
        wanted = set(language_ids) if language_ids is not None else None
        alarms = [_alarm_from_object(obj, wanted, text_lists) for obj in objects if obj.class_id == Ids.ALARM_DAI_CLASS_RID]
        if subscription_id == 0:
            subscription_id = alarm_subscription_id
    return AlarmNotification(subscription_id, credit_tick, sequence_number, change_counter, timestamp, tuple(alarms))


def parse_alarm_classes(response: bytes) -> tuple[AlarmClass, ...]:
    """The alarm classes, by id, from an EXPLORE reply of the program for ``Ids.BLOCK_ALARM_DESCRIPTION``.

    Each block that raises alarms carries attribute 7853, a sparse array of XML documents. One of them is an AlarmClassList
    with the classes the block uses; the others describe its alarms. Seen on a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN
    FW V4.1.6, which list class 34 only. The classes in `STANDARD_ALARM_CLASSES` are added when no block lists them.

    Raises:
        ValueError: If the reply is truncated or malformed.
    """
    classes = {alarm_class.id: alarm_class for alarm_class in STANDARD_ALARM_CLASSES}
    pending = [explored_object(response, Ids.NATIVE_THE_PLC_PROGRAM_RID)]
    while pending:
        obj = pending.pop()
        pending.extend(reversed(obj.children))
        documents = obj.attributes.get(Ids.BLOCK_ALARM_DESCRIPTION)
        for document in documents.values() if isinstance(documents, dict) else ():
            if not isinstance(document, _Blob) or b"<AlarmClassList" not in document.value:
                continue
            try:
                root = ET.fromstring(document.value)
            except ET.ParseError as exc:
                raise ValueError(f"The alarm classes of block 0x{obj.relation_id:08X} are not XML: {exc}") from exc
            for element in root.iterfind("AlarmClass"):
                alarm_class = _alarm_class(element)
                known = classes.get(alarm_class.id)
                if known is not None:
                    alarm_class = replace(
                        alarm_class,
                        display_names=known.display_names | alarm_class.display_names,
                        short_names=known.short_names | alarm_class.short_names,
                    )
                classes[alarm_class.id] = alarm_class
    return tuple(classes[number] for number in sorted(classes))


def _alarm_class(element: ET.Element) -> AlarmClass:
    def texts(tag: str) -> dict[int, str]:
        return {int(text.get("LCID", "0")): text.text or "" for text in element.iterfind(tag)}

    priority, acknowledge = element.get("Prio"), element.get("Ack")
    return AlarmClass(
        int(element.get("Id", "")),
        element.get("Name", ""),
        None if priority is None else int(priority),
        None if acknowledge is None else acknowledge.lower() in ("true", "1"),
        texts("DisplayName"),
        texts("ShortName"),
    )
