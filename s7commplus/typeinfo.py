"""S7CommPlus type-info parsing and symbol-tree reconstruction.

Decodes the type-information container returned by an S7-1500's EXPLORE response
and flattens it into a list of readable tags. The structures below follow the
S7CommPlus wire protocol (PVartypeList, POffsetInfoType, the PObject tree and the
VarnameList) as observed on an S7-1500 and documented publicly.

The end product is a flat list of :class:`VarInfo` records, each carrying the
symbolic name, the access sequence (used to address the tag), the software
datatype and the optimized / non-optimized byte (and bit) offsets.
"""

from __future__ import annotations

import itertools
import struct
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from enum import IntEnum
from typing import NamedTuple

from .codec import decode_pvalue_to_bytes
from .protocol import DataType  # noqa: F401  (re-exported convenience for callers)
from .protocol import Ids
from .vlq import decode_uint32_vlq

# -- Element ID tags in the PObject stream --

START_OF_OBJECT = 0xA1
TERMINATING_OBJECT = 0xA2
ATTRIBUTE = 0xA3
VARTYPE_LIST = 0xAB
VARNAME_LIST = 0xAC

# Class id of the container object holding the per-type objects.
CLASS_OMS_TYPE_INFO_CONTAINER = 534

# Attribute id carrying a struct/UDT byte size (TI_TComSize), stored as big-endian u32.
TI_TCOM_SIZE = 1502

# The native process areas: the name `browse()` gives their tags, their access RID and their synthetic type-info id.
PROCESS_AREAS = (
    ("IArea", Ids.NATIVE_THE_I_AREA_RID, 0x90010000),
    ("QArea", Ids.NATIVE_THE_Q_AREA_RID, 0x90020000),
    ("MArea", Ids.NATIVE_THE_M_AREA_RID, 0x90030000),
    ("S7Timers", Ids.NATIVE_THE_S7_TIMERS_RID, 0x90050000),
    ("S7Counters", Ids.NATIVE_THE_S7_COUNTERS_RID, 0x90060000),
)


# ---------------------------------------------------------------------------
# 1. Software datatypes
# ---------------------------------------------------------------------------


class Softdatatype(IntEnum):
    """PLC "software datatype" ids (distinct from the PValue wire DataType)."""

    VOID = 0
    BOOL = 1
    BYTE = 2
    CHAR = 3
    WORD = 4
    INT = 5
    DWORD = 6
    DINT = 7
    REAL = 8
    DATE = 9
    TIMEOFDAY = 10
    TIME = 11
    S5TIME = 12
    DATEANDTIME = 14
    INTERNETTIME = 15
    ARRAY = 16
    STRUCT = 17
    ENDSTRUCT = 18
    STRING = 19
    POINTER = 20
    MULTIFB = 21
    ANY = 22
    BLOCKFB = 23
    BLOCKFC = 24
    BLOCKDB = 25
    BLOCKSDB = 26
    COUNTER = 28
    TIMER = 29
    BBOOL = 40
    LREAL = 48
    ULINT = 49
    LINT = 50
    LWORD = 51
    USINT = 52
    UINT = 53
    UDINT = 54
    SINT = 55
    WCHAR = 61
    WSTRING = 62
    VARIANT = 63
    LTIME = 64
    LTOD = 65
    LDT = 66
    DTL = 67
    REMOTE = 96
    AOMIDENT = 128  # AOM_IDENT
    EVENT_ANY = 129
    EVENT_ATT = 130
    EVENT_HWINT = 134
    HW_ANY = 144
    HW_IOSYSTEM = 145
    HW_DPMASTER = 146
    HW_DEVICE = 147
    HW_DPSLAVE = 148
    HW_IO = 149
    HW_MODULE = 150
    HW_SUBMODULE = 151
    HW_HSC = 152
    HW_PWM = 153
    HW_PTO = 154
    HW_INTERFACE = 155
    HW_IEPORT = 156
    OB_ANY = 160
    OB_DELAY = 161
    OB_TOD = 162
    OB_CYCLIC = 163
    OB_ATT = 164
    CONN_ANY = 168
    CONN_PRG = 169
    CONN_OUC = 170
    CONN_R_ID = 171
    PORT = 173
    RTM = 174
    PIP = 175
    OB_PCYCLE = 192
    OB_HWINT = 193
    OB_DIAG = 195
    OB_TIMEERROR = 196
    OB_STARTUP = 197
    OPC_UA_LOCALIZEDTEXTENCODINGMASK = 200
    OPC_UA_BYTESTRINGACTUALLENGTH = 201
    DB_ANY = 208
    DB_WWW = 209
    DB_DYN = 210


# Leaf datatypes that browse() emits as readable tags. Containers and markers
# (VOID, ARRAY, STRUCT, ENDSTRUCT, MULTIFB, VARIANT, DTL) are not leaves; their
# members are emitted instead. Any other leaf, such as REMOTE, a BLOCK_*, COUNTER,
# TIMER, INTERNETTIME or an id missing from Softdatatype, is skipped.
SUPPORTED_SOFTDATATYPES = frozenset(
    {
        Softdatatype.BOOL,
        Softdatatype.BYTE,
        Softdatatype.CHAR,
        Softdatatype.WORD,
        Softdatatype.INT,
        Softdatatype.DWORD,
        Softdatatype.DINT,
        Softdatatype.REAL,
        Softdatatype.DATE,
        Softdatatype.TIMEOFDAY,
        Softdatatype.TIME,
        Softdatatype.S5TIME,
        Softdatatype.DATEANDTIME,
        Softdatatype.STRING,
        Softdatatype.POINTER,
        Softdatatype.ANY,
        Softdatatype.BBOOL,
        Softdatatype.LREAL,
        Softdatatype.ULINT,
        Softdatatype.LINT,
        Softdatatype.LWORD,
        Softdatatype.USINT,
        Softdatatype.UINT,
        Softdatatype.UDINT,
        Softdatatype.SINT,
        Softdatatype.WCHAR,
        Softdatatype.WSTRING,
        Softdatatype.LTIME,
        Softdatatype.LTOD,
        Softdatatype.LDT,
        Softdatatype.AOMIDENT,
        Softdatatype.EVENT_ANY,
        Softdatatype.EVENT_ATT,
        Softdatatype.EVENT_HWINT,
        Softdatatype.HW_ANY,
        Softdatatype.HW_IOSYSTEM,
        Softdatatype.HW_DPMASTER,
        Softdatatype.HW_DEVICE,
        Softdatatype.HW_DPSLAVE,
        Softdatatype.HW_IO,
        Softdatatype.HW_MODULE,
        Softdatatype.HW_SUBMODULE,
        Softdatatype.HW_HSC,
        Softdatatype.HW_PWM,
        Softdatatype.HW_PTO,
        Softdatatype.HW_INTERFACE,
        Softdatatype.HW_IEPORT,
        Softdatatype.OB_ANY,
        Softdatatype.OB_DELAY,
        Softdatatype.OB_TOD,
        Softdatatype.OB_CYCLIC,
        Softdatatype.OB_ATT,
        Softdatatype.CONN_ANY,
        Softdatatype.CONN_PRG,
        Softdatatype.CONN_OUC,
        Softdatatype.CONN_R_ID,
        Softdatatype.PORT,
        Softdatatype.RTM,
        Softdatatype.PIP,
        Softdatatype.OB_PCYCLE,
        Softdatatype.OB_HWINT,
        Softdatatype.OB_DIAG,
        Softdatatype.OB_TIMEERROR,
        Softdatatype.OB_STARTUP,
        Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK,
        Softdatatype.OPC_UA_BYTESTRINGACTUALLENGTH,
        Softdatatype.DB_ANY,
        Softdatatype.DB_WWW,
        Softdatatype.DB_DYN,
    }
)


def is_softdatatype_supported(code: int) -> bool:
    """True if ``code`` is a leaf datatype browse() emits as a readable tag."""
    return code in SUPPORTED_SOFTDATATYPES


_SIZE_1 = {
    Softdatatype.BOOL,
    Softdatatype.BYTE,
    Softdatatype.CHAR,
    Softdatatype.USINT,
    Softdatatype.SINT,
    Softdatatype.BBOOL,
    Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK,
}
_SIZE_2 = {
    Softdatatype.WORD,
    Softdatatype.INT,
    Softdatatype.UINT,
    Softdatatype.DATE,
    Softdatatype.S5TIME,
    Softdatatype.WCHAR,
    Softdatatype.HW_ANY,
    Softdatatype.HW_IOSYSTEM,
    Softdatatype.HW_DPMASTER,
    Softdatatype.HW_DEVICE,
    Softdatatype.HW_DPSLAVE,
    Softdatatype.HW_IO,
    Softdatatype.HW_MODULE,
    Softdatatype.HW_SUBMODULE,
    Softdatatype.HW_HSC,
    Softdatatype.HW_PWM,
    Softdatatype.HW_PTO,
    Softdatatype.HW_INTERFACE,
    Softdatatype.HW_IEPORT,
    Softdatatype.OB_ANY,
    Softdatatype.OB_DELAY,
    Softdatatype.OB_TOD,
    Softdatatype.OB_CYCLIC,
    Softdatatype.OB_ATT,
    Softdatatype.CONN_ANY,
    Softdatatype.CONN_PRG,
    Softdatatype.CONN_OUC,
    Softdatatype.PORT,
    Softdatatype.RTM,
    Softdatatype.PIP,
    Softdatatype.OB_PCYCLE,
    Softdatatype.OB_HWINT,
    Softdatatype.OB_DIAG,
    Softdatatype.OB_TIMEERROR,
    Softdatatype.OB_STARTUP,
    Softdatatype.DB_ANY,
    Softdatatype.DB_WWW,
    Softdatatype.DB_DYN,
}
_SIZE_4 = {
    Softdatatype.DWORD,
    Softdatatype.DINT,
    Softdatatype.REAL,
    Softdatatype.TIMEOFDAY,
    Softdatatype.TIME,
    Softdatatype.UDINT,
    Softdatatype.AOMIDENT,
    Softdatatype.EVENT_ANY,
    Softdatatype.EVENT_ATT,
    Softdatatype.EVENT_HWINT,
    Softdatatype.CONN_R_ID,
    Softdatatype.OPC_UA_BYTESTRINGACTUALLENGTH,
}
_SIZE_8 = {
    Softdatatype.LREAL,
    Softdatatype.ULINT,
    Softdatatype.LINT,
    Softdatatype.LWORD,
    Softdatatype.DATEANDTIME,
    Softdatatype.LTIME,
    Softdatatype.LTOD,
    Softdatatype.LDT,
}


def datatype_size(code: int, *, string_len: int = 0) -> int:
    """Element byte stride for a software datatype.

    ``string_len`` is the array offset-info's ``unspecified1`` and is only used
    for STRING (whose stride is ``string_len + 2``) and WSTRING (twice that: its
    characters and its two length fields are 16 bits wide).
    """
    if code in _SIZE_1:
        return 1
    if code in _SIZE_2:
        return 2
    if code in _SIZE_4:
        return 4
    if code in _SIZE_8:
        return 8
    if code == Softdatatype.DTL:
        return 12
    if code == Softdatatype.POINTER:
        return 6
    if code in (Softdatatype.ANY, Softdatatype.REMOTE):
        return 10
    if code == Softdatatype.STRING:
        return string_len + 2
    if code == Softdatatype.WSTRING:
        return 2 * (string_len + 2)
    return 0


# ---------------------------------------------------------------------------
# 3. POffsetInfoType
# ---------------------------------------------------------------------------


@dataclass
class OffsetInfo:
    """Union of the address/dimension info attached to a vartype element."""

    code: int = 0
    opt_addr: int = 0
    nonopt_addr: int = 0
    unspecified1: int = 0
    unspecified2: int = 0
    array_lower_bound: int = 0
    array_element_count: int = 0
    mdim_lower_bounds: list[int] = field(default_factory=lambda: [0] * 6)
    mdim_element_count: list[int] = field(default_factory=lambda: [0] * 6)
    nonopt_struct_size: int = 0
    opt_struct_size: int = 0
    relation_id: int = 0
    is_1dim: bool = False
    is_mdim: bool = False
    has_relation: bool = False


def parse_offset_info(data: bytes, offset: int, offsetinfotype: int) -> tuple[OffsetInfo, int]:
    """Parse a POffsetInfoType selected by ``offsetinfotype`` (0..15)."""
    oi = OffsetInfo(code=offsetinfotype)

    if offsetinfotype in (1, 8):  # Std
        a, b = struct.unpack_from("<HH", data, offset)
        if offsetinfotype == 8:
            oi.opt_addr, oi.nonopt_addr = a, b
        else:  # legacy: order swapped
            oi.nonopt_addr, oi.opt_addr = a, b
        return oi, offset + 4

    if offsetinfotype in (2, 9):  # String
        a, b, oi.opt_addr, oi.nonopt_addr = struct.unpack_from("<HHII", data, offset)
        # unspecified1 is the declared length. The struct-member form (2) sends the two
        # u16 fields swapped, like Std (1): a String[32] in a struct or UDT comes as
        # 34, 32 where a top-level one comes as 32, 34 (S7-1200 FW V4.7, S7-1500 FW V2.9).
        oi.unspecified1, oi.unspecified2 = (b, a) if offsetinfotype == 2 else (a, b)
        return oi, offset + 12

    if offsetinfotype in (3, 10):  # Array1Dim
        (oi.unspecified1, oi.unspecified2, oi.opt_addr, oi.nonopt_addr, oi.array_lower_bound, oi.array_element_count) = (
            struct.unpack_from("<HHIIiI", data, offset)
        )
        oi.is_1dim = True
        return oi, offset + 20

    if offsetinfotype in (4, 11):  # ArrayMDim
        (oi.unspecified1, oi.unspecified2, oi.opt_addr, oi.nonopt_addr, oi.array_lower_bound, oi.array_element_count) = (
            struct.unpack_from("<HHIIiI", data, offset)
        )
        offset += 20
        oi.mdim_lower_bounds = list(struct.unpack_from("<6i", data, offset))
        offset += 24
        oi.mdim_element_count = list(struct.unpack_from("<6I", data, offset))
        offset += 24
        oi.is_mdim = True
        return oi, offset

    if offsetinfotype in (5, 12):  # Struct
        vals = struct.unpack_from("<HHIII4I", data, offset)
        oi.unspecified1, oi.unspecified2, oi.opt_addr, oi.nonopt_addr, oi.relation_id = vals[:5]
        oi.has_relation = True
        return oi, offset + struct.calcsize("<HHIII4I")

    if offsetinfotype in (6, 13):  # Struct1Dim
        vals = struct.unpack_from("<HHIIiIIII4I", data, offset)
        (
            oi.unspecified1,
            oi.unspecified2,
            oi.opt_addr,
            oi.nonopt_addr,
            oi.array_lower_bound,
            oi.array_element_count,
            oi.nonopt_struct_size,
            oi.opt_struct_size,
            oi.relation_id,
        ) = vals[:9]
        oi.has_relation = True
        oi.is_1dim = True
        return oi, offset + struct.calcsize("<HHIIiIIII4I")

    if offsetinfotype in (7, 14):  # StructMDim
        (oi.unspecified1, oi.unspecified2, oi.opt_addr, oi.nonopt_addr, oi.array_lower_bound, oi.array_element_count) = (
            struct.unpack_from("<HHIIiI", data, offset)
        )
        offset += 20
        oi.mdim_lower_bounds = list(struct.unpack_from("<6i", data, offset))
        offset += 24
        oi.mdim_element_count = list(struct.unpack_from("<6I", data, offset))
        offset += 24
        tail = struct.unpack_from("<III4I", data, offset)
        oi.nonopt_struct_size, oi.opt_struct_size, oi.relation_id = tail[:3]
        offset += struct.calcsize("<III4I")
        oi.has_relation = True
        oi.is_mdim = True
        return oi, offset

    if offsetinfotype == 15:  # FbSfb
        vals = struct.unpack_from("<HHIII4III", data, offset)
        oi.unspecified1, oi.unspecified2, oi.opt_addr, oi.nonopt_addr, oi.relation_id = vals[:5]
        oi.has_relation = True
        return oi, offset + struct.calcsize("<HHIII4III")

    if offsetinfotype == 0:  # FbArray
        oi.unspecified1, oi.unspecified2, oi.opt_addr, oi.nonopt_addr = struct.unpack_from("<HHII", data, offset)
        offset += 12
        relinfo = struct.unpack_from("<I4I", data, offset)
        oi.relation_id = relinfo[0]
        offset += 20
        sections = struct.unpack_from("<6I", data, offset)
        oi.array_element_count = sections[2]
        offset += 24
        oi.mdim_lower_bounds = list(struct.unpack_from("<6i", data, offset))
        offset += 24
        oi.mdim_element_count = list(struct.unpack_from("<6I", data, offset))
        offset += 24
        oi.has_relation = True
        return oi, offset

    raise ValueError(f"Unsupported offsetinfotype: {offsetinfotype}")


# ---------------------------------------------------------------------------
# 4. VartypeListElement & PVartypeList
# ---------------------------------------------------------------------------

# The columns of TIA Portal's block editor in a member's flags.
_RETAIN = 0x80  # BitoffsetinfoFlags
_ACCESSIBLE = 0x0200  # AttributeFlags: "Accessible from HMI/OPC UA/Web API"
_READ_ONLY = 0x0400  # AttributeFlags: "Writable from HMI/OPC UA/Web API" is off
_VISIBLE = 0x0800  # AttributeFlags: "Visible in HMI engineering"


class DeclaredAttributes:
    """What TIA Portal's block editor says about a tag, read from the flags of its declaration.

    A class that has the two flag fields gets the four properties. Each is None when the flags are unknown.
    TIA greys out "Writable" and "Visible" for a tag that is not accessible, so both are False there.
    """

    attribute_flags: int | None
    bitoffsetinfo_flags: int | None

    @property
    def retain(self) -> bool | None:
        """Whether the value is kept through a power cycle ("Retain")."""
        return None if self.bitoffsetinfo_flags is None else bool(self.bitoffsetinfo_flags & _RETAIN)

    @property
    def accessible(self) -> bool | None:
        """Whether the tag is "Accessible from HMI/OPC UA/Web API"."""
        return None if self.attribute_flags is None else bool(self.attribute_flags & _ACCESSIBLE)

    @property
    def writable(self) -> bool | None:
        """Whether the tag is "Writable from HMI/OPC UA/Web API"."""
        return None if self.attribute_flags is None else self.attribute_flags & (_ACCESSIBLE | _READ_ONLY) == _ACCESSIBLE

    @property
    def visible(self) -> bool | None:
        """Whether the tag is "Visible in HMI engineering"."""
        mask = _ACCESSIBLE | _VISIBLE
        return None if self.attribute_flags is None else self.attribute_flags & mask == mask


@dataclass
class VartypeListElement:
    """One entry of a PVartypeList describing a single member's address/type."""

    lid: int = 0
    symbol_crc: int = 0
    softdatatype: int = 0
    attribute_flags: int = 0
    bitoffsetinfo_flags: int = 0
    offset_info: OffsetInfo = field(default_factory=OffsetInfo)

    @property
    def offsetinfotype(self) -> int:
        """The 4-bit POffsetInfoType selector held in AttributeFlags bits 12..15."""
        return (self.attribute_flags >> 12) & 0x0F

    @property
    def attribute_bitoffset(self) -> int:
        """A struct member's (POffsetInfoType 1) bit offset, from the low 3 bits of AttributeFlags.

        For a top-level member (POffsetInfoType 8) these bits are not a bit offset; read the
        BitoffsetinfoFlags instead.
        """
        return self.attribute_flags & 0x07

    @property
    def nonopt_bitoffset(self) -> int:
        return (self.bitoffsetinfo_flags & 0x70) >> 4

    @property
    def opt_bitoffset(self) -> int:
        return self.bitoffsetinfo_flags & 0x07

    @property
    def classic(self) -> bool:
        return bool(self.bitoffsetinfo_flags & 0x08)


def parse_vartype_element(data: bytes, offset: int) -> tuple[VartypeListElement, int]:
    """Parse one VartypeListElement and its embedded POffsetInfoType."""
    lid, symbol_crc = struct.unpack_from("<II", data, offset)
    offset += 8
    softdatatype = data[offset]
    offset += 1
    (attribute_flags,) = struct.unpack_from(">H", data, offset)
    offset += 2
    bitoffsetinfo_flags = data[offset]
    offset += 1

    el = VartypeListElement(
        lid=lid,
        symbol_crc=symbol_crc,
        softdatatype=softdatatype,
        attribute_flags=attribute_flags,
        bitoffsetinfo_flags=bitoffsetinfo_flags,
    )
    el.offset_info, offset = parse_offset_info(data, offset, el.offsetinfotype)
    return el, offset


def parse_vartype_list(data: bytes, offset: int) -> tuple[list[VartypeListElement], int]:
    """Parse a PVartypeList.

    Framing: a sequence of one or more blocks, terminated by a zero-length block.
    Each block opens with a BE-u16 block length (``block_end = offset_after_len +
    block_length``). Only the very first block carries a leading LE-u32 FirstId
    (a starting index, counted inside that block's length) before its elements.
    Elements are read until ``offset >= block_end`` (at least one per block). A
    following BE-u16 length > 0 is a further block of elements (no FirstId); a
    length of 0 terminates the list (its 2 bytes are consumed).

    Real PLCs split a long element list across multiple blocks, so the loop is
    mandatory — treating it as a single block plus a 2-byte terminator misaligns
    the cursor and corrupts the subsequent VarnameList parse.
    """
    elements: list[VartypeListElement] = []
    first_block = True
    while True:
        (block_len,) = struct.unpack_from(">H", data, offset)
        offset += 2
        if block_len == 0:
            # Zero-length block terminates the list.
            break
        block_end = offset + block_len
        if first_block:
            offset += 4  # leading LE-u32 FirstId — a starting index, not a count
            first_block = False
        # At least one element per block; read until the block is consumed.
        while offset < block_end:
            el, offset = parse_vartype_element(data, offset)
            elements.append(el)
    return elements, offset


# ---------------------------------------------------------------------------
# 5/6. PObject tree & VarnameList
# ---------------------------------------------------------------------------


def parse_varname_list(data: bytes, offset: int) -> tuple[list[str], int]:
    """Parse a VarnameList: BE-u16 block lengths of name entries, ending at a zero block."""
    names: list[str] = []
    while True:
        (block_len,) = struct.unpack_from(">H", data, offset)
        offset += 2
        if block_len == 0:
            break
        end = offset + block_len
        while offset < end:
            name_len = data[offset]
            offset += 1
            raw = data[offset : offset + name_len]
            offset += name_len
            offset += 1  # trailing zero byte
            names.append(raw.decode("utf-8", errors="replace"))
    return names, offset


@dataclass
class PObject:
    """A node of the S7CommPlus object tree (one type / container / nested object)."""

    relation_id: int = 0
    class_id: int = 0
    attributes: dict[int, bytes] = field(default_factory=dict)
    vartype_list: list[VartypeListElement] = field(default_factory=list)
    varname_list: list[str] = field(default_factory=list)
    objects: list["PObject"] = field(default_factory=list)


def parse_object(data: bytes, offset: int) -> tuple[PObject, int]:
    """Parse a single PObject starting at a 0xA1 tag, up to its 0xA2 terminator."""
    if offset >= len(data) or data[offset] != START_OF_OBJECT:
        raise ValueError(f"Expected a PObject start tag at offset {offset}")
    offset += 1
    (relation_id,) = struct.unpack_from(">I", data, offset)
    offset += 4
    class_id, consumed = decode_uint32_vlq(data, offset)
    offset += consumed
    for _ in range(2):  # ClassFlags, AttributeId
        _, consumed = decode_uint32_vlq(data, offset)
        offset += consumed

    obj = PObject(relation_id=relation_id, class_id=class_id)

    while offset < len(data):
        tag = data[offset]
        if tag == TERMINATING_OBJECT:
            offset += 1
            break
        if tag == ATTRIBUTE:
            offset += 1
            attr_id, consumed = decode_uint32_vlq(data, offset)
            offset += consumed
            value, consumed = decode_pvalue_to_bytes(data, offset)
            offset += consumed
            obj.attributes[attr_id] = value
        elif tag == VARTYPE_LIST:
            offset += 1
            obj.vartype_list, offset = parse_vartype_list(data, offset)
        elif tag == VARNAME_LIST:
            offset += 1
            obj.varname_list, offset = parse_varname_list(data, offset)
        elif tag == START_OF_OBJECT:
            child, offset = parse_object(data, offset)
            obj.objects.append(child)
        else:
            offset += 1  # unknown tag — skip defensively
    return obj, offset


def parse_object_list(data: bytes, offset: int) -> tuple[list[PObject], int]:
    """Parse a sequence of sibling PObjects (consecutive 0xA1 blocks)."""
    objects: list[PObject] = []
    while offset < len(data) and data[offset] == START_OF_OBJECT:
        obj, offset = parse_object(data, offset)
        objects.append(obj)
    return objects, offset


def _find_container(objects: list[PObject], class_id: int) -> PObject | None:
    for obj in objects:
        if obj.class_id == class_id:
            return obj
        found = _find_container(obj.objects, class_id)
        if found is not None:
            return found
    return None


def extract_type_info_objects(response: bytes) -> list[PObject]:
    """Return the per-type objects from an EXPLORE(type-info) response.

    Skips the leading ReturnValue VLQ and any preamble, parses the object stream,
    and returns the children of the type-info container object (or ``[]``).

    Raises:
        ValueError: If the response is truncated or malformed.
    """
    try:
        return _extract_type_info_objects(response)
    except (struct.error, IndexError) as exc:
        raise ValueError(f"Type-info response is truncated or malformed: {exc}") from exc


def _extract_type_info_objects(response: bytes) -> list[PObject]:
    _return_value, consumed = decode_uint32_vlq(response, 0)
    offset = consumed
    while offset < len(response) and response[offset] != START_OF_OBJECT:
        offset += 1
    if offset >= len(response):
        return []
    objects, _ = parse_object_list(response, offset)
    container = _find_container(objects, CLASS_OMS_TYPE_INFO_CONTAINER)
    return container.objects if container is not None else []


# How many 0xA1 bytes find_object_attribute() tries as the start of the object
# stream. A few header bytes precede it and may themselves be 0xA1, so the real
# start is among the first few; the cap bounds the work on a malformed response.
_MAX_OBJECT_START_CANDIDATES = 8


def find_object_attribute(response: bytes, relation_id: int, attribute_id: int) -> bytes | None:
    """Return one attribute of the object ``relation_id`` in an EXPLORE response.

    Returns ``None`` when the PLC reported an error, the object or attribute is
    absent, or the response cannot be parsed (nesting too deep to parse included):
    the caller learns nothing either way.
    """
    for obj in _objects_of(response):
        if obj.relation_id == relation_id and attribute_id in obj.attributes:
            return obj.attributes[attribute_id]
    return None


def find_type_object(response: bytes, relation_id: int) -> PObject | None:
    """Return the type object ``relation_id`` in the response to an EXPLORE of that type alone.

    Returns ``None`` where :func:`find_object_attribute` does.
    """
    return next((obj for obj in _objects_of(response) if obj.relation_id == relation_id), None)


def _objects_of(response: bytes) -> Iterator[PObject]:
    """Every object of an EXPLORE response, from each start that may be the object stream's."""
    try:
        return_value, offset = decode_uint32_vlq(response, 0)
    except (ValueError, IndexError):
        return
    if return_value != 0:
        return
    for _candidate in range(_MAX_OBJECT_START_CANDIDATES):
        offset = response.find(START_OF_OBJECT, offset)
        if offset < 0:
            return
        try:
            pending, _ = parse_object_list(response, offset)
        except (ValueError, IndexError, AssertionError, struct.error, RecursionError):
            # (RecursionError: parse_object() recurses once per nested 0xA1.)
            pending = []
        while pending:
            obj = pending.pop()
            yield obj
            pending.extend(obj.objects)
        offset += 1


def member_type_ids(type_object: PObject) -> list[int]:
    """The relation ids of the types that the members of ``type_object`` have, each once: structs, UDTs and FB instances."""
    infos = (member.offset_info for member in type_object.vartype_list)
    return list(dict.fromkeys(info.relation_id for info in infos if info.has_relation))


# ---------------------------------------------------------------------------
# 7. Tree model & builder
# ---------------------------------------------------------------------------


class NodeType(IntEnum):
    UNDEFINED = 0
    ROOT = 1
    VAR = 2
    ARRAY = 3
    STRUCT_ARRAY = 4


@dataclass
class Node:
    node_type: NodeType = NodeType.UNDEFINED
    name: str = ""
    access_id: int = 0
    softdatatype: int = 0
    relation_id: int = 0
    vte: VartypeListElement | None = None
    array_adr_offset_opt: int = 0
    array_adr_offset_nonopt: int = 0
    array_bitoffset_nonopt: int = 0
    children: list["Node"] = field(default_factory=list)


@dataclass
class VarInfo(DeclaredAttributes):
    """A flattened, readable tag.

    ``attribute_flags`` and ``bitoffsetinfo_flags`` are those of the block's own member that holds the
    tag. A tag inside a struct, UDT, array, DTL or FB instance has the attributes set on that member, whatever
    the flags in the reusable type say.
    """

    name: str = ""
    access_sequence: str = ""
    softdatatype: int = 0
    opt_address: int = 0
    opt_bitoffset: int = 0
    nonopt_address: int = 0
    nonopt_bitoffset: int = 0
    symbol_crc: int = 0
    array_dimensions: tuple[tuple[int, int], ...] = ()
    string_length: int = 0
    attribute_flags: int | None = None
    bitoffsetinfo_flags: int | None = None


def _tcom_size(obj: PObject | None) -> int:
    if obj is None:
        return 0
    raw = obj.attributes.get(TI_TCOM_SIZE)
    if not raw or len(raw) < 4:
        # Stored big-endian u32; pad/parse defensively.
        return int.from_bytes(raw, "big") if raw else 0
    return int(struct.unpack_from(">I", raw, 0)[0])


def _index_type_objects(type_objects: Iterable[PObject]) -> dict[int, PObject]:
    """Map each relation id to its type object. The first object with an id wins, as a linear scan would find it."""
    index: dict[int, PObject] = {}
    for obj in type_objects:
        index.setdefault(obj.relation_id, obj)
    return index


def build_tree(root_nodes: list[Node], type_objects: list[PObject]) -> None:
    """Expand each ROOT node against the matching type object (in place).

    This makes a node for every array element. :class:`SymbolTree` answers the same questions without them.
    """
    index = _index_type_objects(type_objects)
    for node in root_nodes:
        if node.node_type == NodeType.ROOT:
            _expand(node, index)


def _expand(node: Node, index: dict[int, PObject]) -> None:
    for child in _children(node, index):
        node.children.append(child)
        _expand(child, index)


# ---------------------------------------------------------------------------
# 8. One step down the tree
# ---------------------------------------------------------------------------
# build_tree, build_flat_list and SymbolTree all step from a node to its children with
# these functions, so the eager and the lazy walk cannot give different names or offsets.


def _member_type(node: Node, index: dict[int, PObject]) -> PObject | None:
    """The type object whose members are the children of ``node``, when its children are members."""
    if node.node_type in (NodeType.ROOT, NodeType.STRUCT_ARRAY):
        return index.get(node.relation_id)
    if node.node_type == NodeType.ARRAY or node.vte is None:
        return None
    oi = node.vte.offset_info
    if oi.is_1dim or oi.is_mdim or not oi.has_relation:
        return None
    return index.get(oi.relation_id)


def _element_count(node: Node) -> int:
    """The number of elements of an array member; 0 for any other node."""
    if node.node_type not in (NodeType.UNDEFINED, NodeType.VAR) or node.vte is None:
        return 0
    oi = node.vte.offset_info
    return max(oi.array_element_count, 0) if oi.is_1dim or oi.is_mdim else 0


def _child_count(node: Node, index: dict[int, PObject]) -> int:
    member_type = _member_type(node, index)
    return len(member_type.vartype_list) if member_type is not None else _element_count(node)


def _child(node: Node, position: int, index: dict[int, PObject]) -> Node:
    """The child of ``node`` at ``position``, which must be below ``_child_count(node, index)``."""
    member_type = _member_type(node, index)
    if member_type is not None:
        return _member_node(member_type, position)
    assert node.vte is not None
    if node.vte.offset_info.is_1dim:
        return _element_1dim(node.vte, position, index)
    return _element_mdim(node.vte, position, index)


def _children(node: Node, index: dict[int, PObject]) -> Iterator[Node]:
    return (_child(node, position, index) for position in range(_child_count(node, index)))


def _member_node(obj: PObject, i: int) -> Node:
    vte = obj.vartype_list[i]
    name = obj.varname_list[i] if i < len(obj.varname_list) else ""
    return Node(node_type=NodeType.UNDEFINED, name=name, access_id=vte.lid, softdatatype=vte.softdatatype, vte=vte)


def _nonopt_element_offset(vte: VartypeListElement, access_id: int, elem_off: int) -> tuple[int, int]:
    # BBOOL has only been seen in optimized DBs (one S7-1500, FW V2.9), which have no standard-access offset
    if vte.softdatatype == Softdatatype.BOOL:
        return divmod(access_id, 8)  # a Bool element's access id is its bit position in standard access
    return elem_off, 0


def _element_1dim(vte: VartypeListElement, elem: int, index: dict[int, PObject]) -> Node:
    oi = vte.offset_info
    label = f"[{elem + oi.array_lower_bound}]"
    if oi.has_relation:
        stride = _tcom_size(index.get(oi.relation_id))
        return Node(
            node_type=NodeType.STRUCT_ARRAY,
            name=label,
            access_id=elem,
            softdatatype=vte.softdatatype,
            relation_id=oi.relation_id,
            vte=vte,
            array_adr_offset_opt=elem * oi.opt_struct_size,
            array_adr_offset_nonopt=elem * stride,
        )
    # TODO: for an Array of String inside a struct or UDT (offset-info type 3),
    # the two u16 fields may be swapped as they are for type 2; no capture shows it yet.
    stride = datatype_size(vte.softdatatype, string_len=oi.unspecified1)
    nonopt_off, nonopt_bit = _nonopt_element_offset(vte, elem, elem * stride)  # elem is the access id
    return Node(
        node_type=NodeType.ARRAY,
        name=label,
        access_id=elem,
        softdatatype=vte.softdatatype,
        vte=vte,
        array_adr_offset_opt=elem * stride,
        array_adr_offset_nonopt=nonopt_off,
        array_bitoffset_nonopt=nonopt_bit,
    )


def _mdim_axes(oi: OffsetInfo, position: int) -> list[int]:
    """The index on each of the six axes of element ``position`` (axis 0 fastest), counted from 0.

    An axis whose count is 0 wraps on every element, as the element loop always stepped it.
    """
    axes = [0] * 6
    carry = position
    for axis in range(5):
        count = oi.mdim_element_count[axis]
        if count > 0:
            carry, axes[axis] = divmod(carry, count)
        else:
            carry = position
    axes[5] = carry
    return axes


def _mdim_access_id(vte: VartypeListElement, position: int) -> int:
    row = vte.offset_info.mdim_element_count[0]
    # BOOL padding is confirmed for standard-access DBs on one S7-1500, FW V2.9; BBOOL's predates this
    if vte.softdatatype in (Softdatatype.BOOL, Softdatatype.BBOOL) and row > 0 and row % 8 != 0:
        return position + (position // row) * (8 - row % 8)  # rows of bits pad up to a byte
    return position


def _element_mdim(vte: VartypeListElement, position: int, index: dict[int, PObject]) -> Node:
    oi = vte.offset_info
    axes = _mdim_axes(oi, position)
    actdimensions = sum(1 for count in oi.mdim_element_count if count > 0)
    label = "[" + ",".join(str(axes[j] + oi.mdim_lower_bounds[j]) for j in range(actdimensions - 1, -1, -1)) + "]"
    access_id = _mdim_access_id(vte, position)
    if oi.has_relation:
        return Node(
            node_type=NodeType.STRUCT_ARRAY,
            name=label,
            access_id=access_id,
            softdatatype=vte.softdatatype,
            relation_id=oi.relation_id,
            vte=vte,
            array_adr_offset_opt=position * oi.opt_struct_size,
            array_adr_offset_nonopt=position * _tcom_size(index.get(oi.relation_id)),
        )
    elem_off = position * datatype_size(vte.softdatatype, string_len=oi.unspecified1)
    nonopt_off, nonopt_bit = _nonopt_element_offset(vte, access_id, elem_off)
    return Node(
        node_type=NodeType.ARRAY,
        name=label,
        access_id=access_id,
        softdatatype=vte.softdatatype,
        vte=vte,
        array_adr_offset_opt=elem_off,
        array_adr_offset_nonopt=nonopt_off,
        array_bitoffset_nonopt=nonopt_bit,
    )


def _element_position(vte: VartypeListElement, text: str) -> int | None:
    """The position of the element whose label is ``[text]``, or None if the array has no such element."""
    try:
        indices = [int(part) for part in text.split(",")]
    except ValueError:
        return None
    oi = vte.offset_info
    if oi.is_1dim:
        if len(indices) != 1:
            return None
        position = indices[0] - oi.array_lower_bound
    else:
        # The label lists the axes slowest first; axis 0 steps fastest.
        actdimensions = sum(1 for count in oi.mdim_element_count if count > 0)
        if len(indices) != actdimensions:
            return None
        position, stride = 0, 1
        for axis in range(actdimensions):
            count = oi.mdim_element_count[axis]
            offset = indices[actdimensions - 1 - axis] - oi.mdim_lower_bounds[axis]
            if not 0 <= offset < count:
                return None
            position += offset * stride
            stride *= count
    return position if 0 <= position < oi.array_element_count else None


# ---------------------------------------------------------------------------
# 9. Flatten
# ---------------------------------------------------------------------------


class _Cursor(NamedTuple):
    """A node and what the path to it adds up to."""

    node: Node
    name: str
    access_sequence: str
    opt_off: int
    nonopt_off: int
    array_dimensions: tuple[tuple[int, int], ...]
    declaration: VartypeListElement | None  # the block's own member on the path


def _enter(
    node: Node,
    name: str,
    access_sequence: str,
    opt_off: int,
    nonopt_off: int,
    array_dimensions: tuple[tuple[int, int], ...],
    declaration: VartypeListElement | None = None,
) -> _Cursor:
    # Accumulate this node's name and access-id contribution.
    if node.node_type == NodeType.ROOT:
        name += node.name
        access_sequence += f"{node.access_id:X}"
    elif node.node_type == NodeType.ARRAY:
        name += node.name  # "[..]" index label, no dot
        access_sequence += f".{node.access_id:X}"
    elif node.node_type == NodeType.STRUCT_ARRAY:
        name += node.name
        access_sequence += f".{node.access_id:X}.1"
    else:  # UNDEFINED / VAR member
        name += "." + node.name
        access_sequence += f".{node.access_id:X}"
    if node.node_type in (NodeType.ARRAY, NodeType.STRUCT_ARRAY):
        array_dimensions += _array_dimensions(node.vte)
    return _Cursor(node, name, access_sequence, opt_off, nonopt_off, array_dimensions, declaration or node.vte)


def _start(root: Node) -> _Cursor:
    return _enter(root, "", "", 0, 0, ())


def _descend(cursor: _Cursor, child: Node) -> _Cursor:
    node, opt_off, nonopt_off = cursor.node, cursor.opt_off, cursor.nonopt_off
    # Descend into a branch — advance the running byte offsets.
    if node.node_type == NodeType.ARRAY:
        assert node.vte is not None
        opt_off = node.vte.offset_info.opt_addr
        nonopt_off = node.vte.offset_info.nonopt_addr
    elif node.node_type == NodeType.STRUCT_ARRAY:
        opt_off += node.array_adr_offset_opt
        nonopt_off += node.array_adr_offset_nonopt
    elif node.vte is not None:
        opt_off += node.vte.offset_info.opt_addr
        nonopt_off += node.vte.offset_info.nonopt_addr
    if child.node_type == NodeType.ARRAY:
        opt_off += child.array_adr_offset_opt
        nonopt_off += child.array_adr_offset_nonopt
    return _enter(child, cursor.name, cursor.access_sequence, opt_off, nonopt_off, cursor.array_dimensions, cursor.declaration)


def _leaf_info(cursor: _Cursor) -> VarInfo | None:
    """The tag at a leaf, or None if its datatype is not a readable leaf."""
    node = cursor.node
    if node.node_type == NodeType.ROOT or not is_softdatatype_supported(node.softdatatype):
        return None

    vte = node.vte
    info = VarInfo(
        name=cursor.name,
        access_sequence=cursor.access_sequence,
        softdatatype=node.softdatatype,
        symbol_crc=vte.symbol_crc if vte is not None else 0,
        array_dimensions=cursor.array_dimensions,
        string_length=vte.offset_info.unspecified1 if vte is not None else 0,
    )
    if cursor.declaration is not None:
        info.attribute_flags = cursor.declaration.attribute_flags
        info.bitoffsetinfo_flags = cursor.declaration.bitoffsetinfo_flags
    if node.node_type == NodeType.ARRAY:
        # Basic-array element: offset already includes the element stride.
        info.opt_address = cursor.opt_off
        info.nonopt_address = cursor.nonopt_off
    else:
        assert node.vte is not None
        info.opt_address = cursor.opt_off + node.vte.offset_info.opt_addr
        info.nonopt_address = cursor.nonopt_off + node.vte.offset_info.nonopt_addr

    if node.softdatatype == Softdatatype.BOOL and vte is not None:
        # A top-level member (POffsetInfoType 8) keeps both bits in the BitoffsetinfoFlags (S7-1500, FW V2.9).
        top_level = vte.offsetinfotype == 8
        info.opt_bitoffset = vte.opt_bitoffset if top_level else vte.attribute_bitoffset
        info.nonopt_bitoffset = vte.nonopt_bitoffset if top_level or vte.classic else vte.attribute_bitoffset
    elif node.softdatatype == Softdatatype.BBOOL and vte is not None:
        info.opt_bitoffset = vte.opt_bitoffset
    # Only Bool array elements carry a standard-access bit (seen on one S7-1500, FW V2.9; other array types unconfirmed).
    if node.node_type == NodeType.ARRAY and node.softdatatype == Softdatatype.BOOL:
        info.nonopt_bitoffset = node.array_bitoffset_nonopt
    return info


def _iter_leaves(cursor: _Cursor, children_of: Callable[[Node], Iterable[Node]]) -> Iterator[VarInfo]:
    children = iter(children_of(cursor.node))
    first = next(children, None)
    if first is None:
        info = _leaf_info(cursor)
        if info is not None:
            yield info
        return
    for child in itertools.chain((first,), children):
        yield from _iter_leaves(_descend(cursor, child), children_of)


def _built_children(node: Node) -> list[Node]:
    return node.children


def build_flat_list(root_nodes: list[Node]) -> list[VarInfo]:
    """Walk each populated ROOT and produce the flat list of readable tags."""
    result: list[VarInfo] = []
    for root in root_nodes:
        if root.children:
            result.extend(_iter_leaves(_start(root), _built_children))
    return result


def _array_dimensions(vte: VartypeListElement | None) -> tuple[tuple[int, int], ...]:
    if vte is None:
        return ()
    oi = vte.offset_info
    if oi.is_mdim:
        return tuple((lower, count) for lower, count in zip(oi.mdim_lower_bounds, oi.mdim_element_count) if count > 0)
    if oi.is_1dim:
        return ((oi.array_lower_bound, oi.array_element_count),)
    return ()


# ---------------------------------------------------------------------------
# 10. Lazy symbol tree
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SymbolNode:
    """One node of a :class:`SymbolTree`: a root, a member or an array element."""

    name: str
    softdatatype: int
    #: The node's own array dimensions as (lower bound, element count) pairs; () when it is not an array.
    dimensions: tuple[tuple[int, int], ...]
    has_children: bool


def _goes_on(name: str, start: str) -> bool:
    """Whether ``name`` is ``start`` followed by a ``.`` or a ``[``, and more."""
    return name.startswith((start + ".", start + "["))


def _names_meet(siblings: list[str]) -> bool:
    """Whether two siblings share a name, or one's name goes on from another's with ``.`` or ``[``."""
    names = set(siblings)
    return len(names) < len(siblings) or any(name[:i] in names for name in names for i, char in enumerate(name) if char in ".[")


class SymbolTree:
    """The tags of a program, found from its type objects without expanding arrays.

    ``build_flat_list`` makes one entry per array element, so an ``Array[0..999999] of Real``
    costs a million entries. A ``SymbolTree`` steps through the type graph instead:
    :meth:`resolve`, :meth:`children` and :meth:`count` cost about the same for that array
    as for a scalar. Its names, access sequences and offsets equal ``build_flat_list``'s.

    Args:
        roots: the ROOT nodes, one per data block and process area, as for :func:`build_tree`.
        type_objects: the type objects of the type-info container (:func:`extract_type_info_objects`).
    """

    def __init__(self, roots: Iterable[Node], type_objects: Iterable[PObject]) -> None:
        self._roots = [root for root in roots if root.node_type == NodeType.ROOT]
        self._index = _index_type_objects(type_objects)
        self._member_names: dict[int, dict[str, list[int]]] = {}
        self._type_counts: dict[int, int] = {}

    def resolve(self, path: str) -> VarInfo:
        """The readable tag named ``path``, as :func:`build_flat_list` gives it.

        ``path`` is a name as ``browse()`` gives it: ``DB.member[i].x``, ``DB.grid[i,j]``.
        Member names are matched against the type, so a name that holds ``.`` or ``[`` resolves.

        Raises:
            KeyError: ``path`` is not a readable tag: an unknown name, an index out of range, or a struct.
        """
        cursor = self._find(path, readable=True)
        info = _leaf_info(cursor) if cursor is not None else None
        if info is None:
            raise KeyError(f"Unknown symbolic tag: {path!r}")
        return info

    def children(self, path: str = "") -> list[SymbolNode]:
        """One level below ``path``: the roots for ``""``, else the members of a root, struct or struct-array element.

        An array member is one node with its dimensions: name an element (``path[i]``) to go below it.

        Raises:
            KeyError: ``path`` is unknown.
            ValueError: ``path`` is an array.
        """
        if not path:
            return [self._symbol_node(_start(root)) for root in self._roots]
        cursor = self._locate(path)
        if _element_count(cursor.node):
            dimensions = _array_dimensions(cursor.node.vte)
            raise ValueError(f"{path!r} is an array {dimensions}: name one of its elements")
        return [self._symbol_node(_descend(cursor, child)) for child in _children(cursor.node, self._index)]

    def count(self, path: str = "") -> int:
        """How many readable tags lie at or below ``path`` (in the whole program for ``""``), without expanding arrays.

        Raises:
            KeyError: ``path`` is unknown.
        """
        if not path:
            return sum(self._count(root) for root in self._roots)
        return self._count(self._locate(path).node)

    def iter_leaves(self, path: str = "") -> Iterator[VarInfo]:
        """The readable tags at or below ``path``, one at a time, in :func:`build_flat_list` order.

        This visits every array element; prefer :meth:`resolve` and :meth:`count`.

        Raises:
            KeyError: ``path`` is unknown.
        """
        cursors = [_start(root) for root in self._roots] if not path else [self._locate(path)]
        for cursor in cursors:
            yield from _iter_leaves(cursor, self._children_of)

    def _one_path_per_name(self) -> bool:
        """Whether no name can be reached by two paths, so no two tags share a name.

        It holds when no two siblings (roots, or members of one type) share a name, and no sibling's name
        goes on from another's with ``.`` or ``[``, as ``a.b`` does from ``a``. A name that holds ``.``
        or ``[`` is no fault by itself. Each type is checked once, without expanding arrays.
        """
        if _names_meet([root.name for root in self._roots]):
            return False
        seen: set[int] = set()
        nodes = list(self._roots)
        while nodes:
            node = nodes.pop()
            member_type = _member_type(node, self._index)
            if member_type is None:
                if _element_count(node):
                    nodes.append(_child(node, 0, self._index))  # every element has the same type
                continue
            if member_type.relation_id in seen:
                continue
            seen.add(member_type.relation_id)
            if _names_meet([name for name, at in self._names(member_type).items() for _ in at]):
                return False
            nodes.extend(_member_node(member_type, i) for i in range(len(member_type.vartype_list)))
        return True

    def _iter_inside(self, path: str) -> Iterator[VarInfo]:
        """The readable tags whose name goes on from ``path`` with ``.`` or ``[``, in :func:`build_flat_list` order.

        ``path`` can end inside a name: ``a.b`` lies inside ``DB.a``. The program must have one path per
        name (:meth:`_one_path_per_name`).
        """
        for root in self._roots:
            if _goes_on(root.name, path):
                yield from _iter_leaves(_start(root), self._children_of)
            elif root.name == path or _goes_on(path, root.name):
                yield from self._inside(_start(root), path, len(root.name))

    def _inside(self, cursor: _Cursor, path: str, pos: int) -> Iterator[VarInfo]:
        if pos == len(path):
            for child in self._children_of(cursor.node):
                yield from _iter_leaves(_descend(cursor, child), self._children_of)
            return
        for child, end in self._steps(cursor.node, path, pos):
            yield from self._inside(_descend(cursor, child), path, end)
        member_type = _member_type(cursor.node, self._index)
        if member_type is not None and path[pos] == ".":
            for name, at in self._names(member_type).items():
                if _goes_on(name, path[pos + 1 :]):
                    for i in at:
                        yield from _iter_leaves(_descend(cursor, _member_node(member_type, i)), self._children_of)

    def _children_of(self, node: Node) -> Iterator[Node]:
        return _children(node, self._index)

    def _symbol_node(self, cursor: _Cursor) -> SymbolNode:
        node = cursor.node
        member = node.node_type in (NodeType.UNDEFINED, NodeType.VAR)
        return SymbolNode(
            name=cursor.name,
            softdatatype=node.softdatatype,
            dimensions=_array_dimensions(node.vte) if member else (),
            has_children=_child_count(node, self._index) > 0,
        )

    def _count(self, node: Node) -> int:
        member_type = _member_type(node, self._index)
        if member_type is not None and member_type.vartype_list:
            rid = member_type.relation_id
            if rid not in self._type_counts:
                members = range(len(member_type.vartype_list))
                self._type_counts[rid] = sum(self._count(_member_node(member_type, i)) for i in members)
            return self._type_counts[rid]
        elements = _element_count(node)
        if elements:
            # Every element of an array has the same type, so the same number of tags.
            return elements * self._count(_child(node, 0, self._index))
        return 1 if node.node_type != NodeType.ROOT and is_softdatatype_supported(node.softdatatype) else 0

    def _locate(self, path: str) -> _Cursor:
        cursor = self._find(path, readable=False)
        if cursor is None:
            raise KeyError(f"Unknown symbol path: {path!r}")
        return cursor

    def _find(self, path: str, *, readable: bool) -> _Cursor | None:
        """The node named ``path``; with ``readable``, the first readable tag of that name, as the flat list orders them."""
        for root in self._roots:
            if path.startswith(root.name):
                found = self._match(_start(root), path, len(root.name), readable)
                if found is not None:
                    return found
        return None

    def _match(self, cursor: _Cursor, path: str, pos: int, readable: bool) -> _Cursor | None:
        if pos == len(path):
            if readable and (_child_count(cursor.node, self._index) or _leaf_info(cursor) is None):
                return None
            return cursor
        # A member name may hold "." or "[", so try each member it could be, in declaration order.
        for child, end in self._steps(cursor.node, path, pos):
            found = self._match(_descend(cursor, child), path, end, readable)
            if found is not None:
                return found
        return None

    def _steps(self, node: Node, path: str, pos: int) -> Iterator[tuple[Node, int]]:
        """Each child of ``node`` whose name part starts ``path`` at ``pos``, with where its part ends."""
        member_type = _member_type(node, self._index)
        if member_type is not None:
            if path[pos] != ".":
                return
            names = self._names(member_type)
            ends = [end for end in range(pos + 1, len(path)) if path[end] in ".["] + [len(path)]
            for i, end in sorted((i, end) for end in ends for i in names.get(path[pos + 1 : end], ())):
                yield _member_node(member_type, i), end
        elif _element_count(node) and path[pos] == "[":
            assert node.vte is not None
            end = path.find("]", pos) + 1
            position = _element_position(node.vte, path[pos + 1 : end - 1]) if end else None
            if position is not None:
                child = _child(node, position, self._index)
                if child.name == path[pos:end]:
                    yield child, end

    def _names(self, member_type: PObject) -> dict[str, list[int]]:
        rid = member_type.relation_id
        if rid not in self._member_names:
            names: dict[str, list[int]] = {}
            for i in range(len(member_type.vartype_list)):
                names.setdefault(member_type.varname_list[i] if i < len(member_type.varname_list) else "", []).append(i)
            self._member_names[rid] = names
        return self._member_names[rid]
