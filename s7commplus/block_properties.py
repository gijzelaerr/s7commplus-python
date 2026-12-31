"""The properties TIA Portal shows for a block, decoded from an EXPLORE of the block, without I/O.

An EXPLORE of a block's own RID (``0x8A0E0000 | number`` for a data block) that asks for the
attributes in `BLOCK_PROPERTY_ATTRIBUTES` returns the block as the object at the
top of the reply, with these attributes:

- ``ObjectVariableTypeName`` (233): the name, a WString
- ``Block.BlockNumber`` (2521) and ``Block.BlockLanguage`` (2523): UInts
- ``Ids.BLOCK_LOAD_MEMORY`` (2454) and ``Ids.BLOCK_WORK_MEMORY`` (2451): UDInt sizes in bytes
- ``Ids.BLOCK_CODE_MODIFIED`` (2453), ``Ids.BLOCK_INTERFACE_MODIFIED`` (2543) and
  ``Ids.BLOCK_DATA_MODIFIED`` (2529): ULInt nanoseconds since 1970-01-01 UTC
- ``Ids.BLOCK_LAST_LOADED`` (8067): a Timestamp, the same unit as an eight-byte value
- ``Ids.AS_OBJECT_ES_TITLE`` (4287) and ``Ids.AS_OBJECT_ES_COMMENT`` (4288): sparse
  WString arrays, one text per project language, keyed by the language's LCID plus one
- ``Ids.BLOCK_IDENT_ES`` (2449): a BLOB holding the ``IdentES`` document, compressed against a
  preset dictionary, whose ``HeaderData`` carries the author, family, user-defined ID and version,
  and for a data block a ``DatablockType`` element that says what kind of data block it is
- ``Ids.DB_TYPE_INFO_RID`` (7833): a data block's type info, a RID; function blocks, functions
  and organization blocks do not send it

Source: replies from S7-1500s on FW V2.9 and FW V3.0 over TLS, compared with
TIA Portal's block "Properties" dialog. The two title and comment keys seen,
1032 and 1034, were German and English texts, de-DE (1031) and en-US (1033) plus
one. The CPU comment of an S7-1500 FW V2.9 in tests/test_s7_codec.py, key 1034
with an English text, fits the same rule. Not verified on
an S7-1200 or on any block other than a DB. An S7-1500 on FW V1.8 without TLS returns the same
attributes, its title and comment in a single language.

Function blocks, functions and organization blocks answer with the same attributes, except
7833: seen on a CPU 1512SP F-1 PN FW V1.8.4 (S7CommPlus V1 with SessionKey) and a CPU 1511-1 PN
FW V2.9.9 (TLS) for FBs and FCs in SCL, STL and FBD and for a program-cycle OB (ClassId 2647). A
CPU 1512SP F-1 PN FW V4.1.6 (TLS) also has cyclic-interrupt OBs (2640), MC_Servo (4637) and
MC_Interpolator (4639); an OB of another class has no `BlockProperties.block_type`. The clients find
these blocks by name or number in the program first, because the type does not give the RID area.

System function blocks and functions (SFB, SFC) have the ClassIds of FBs and FCs and are told apart
by the area of their RID: 0x8A20 instead of 0x8A12 for an SFB and 0x8A21 instead of 0x8A13 for an SFC.
Seen on that CPU 1512SP F-1 PN: Program_Alarm (0x8A2002BC, on two other CPUs as well) and seven blocks of
the F-runtime such as F_CTRL_1 (0x8A207FFF) in the first area, and F_JL_CORR (0x8A218000) in the second.
The IdentES document of each of the nine has an ``IsSystemLibraryElement`` element, whose
``OriginalPartName`` says FB or FC for the F-runtime ones, and bit 0x2 of the ClassFlags is set, which it is
for no block in the areas 0x8A12 and 0x8A13. The IdentES of an instance DB of an SFB calls it an ``FB``.

Bit 0x40000000 of an object's ClassFlags marks a failsafe block. On that CPU all blocks of the safety
program have it (F-FBs, F-DBs, the F-runtime's blocks and its OBs), and none of the others. A user saw the
same with TIA Portal on S7-1500 F-CPUs of FW V1.8 and FW V4.1.

How a data block is told apart, from the same two PLCs, every DB of a test program
(32 global, 2 typed with a UDT, 3 instance DBs):

=========================  =====================================  ===============================
Kind                       IdentES ``DatablockType``              Attribute 7833
=========================  =====================================  ===============================
global                     ``type="SharedDB"``                    ``0x92000000 | its own number``
instance of an FB          ``type="IDBofFB" oftype="FB"``         ``0x9300xxxx``, or ``0x0205xxxx``
                                                                  for a system FB (see below)
typed with a UDT           ``type="DBOfType" oftype="UDT"``       ``0x91FDxxxx`` or ``0x91FFxxxx``
technology object          ``type="IDBofFBT" oftype="FBT"``       ``0x0204xxxx`` (see below)
=========================  =====================================  ===============================

The ``DatablockType`` element decides, and names the FB or UDT (``ofname``, ``ofnumber``); 7833
is used only when the document has no such element. A CPU 1512SP F-1 PN FW V4.1.6 (TLS) has 14
F-runtime instance DBs, numbers 30000 to 30023 (e.g. ``RTG1SysInfo``), whose IdentES says
``IDBofFB`` of a system FB such as ``F_CTRL1_12001500_FB_135_S71500`` and whose 7833 lies in area
``0x0205`` (e.g. ``0x02050087``), so that area counts as an instance DB too. A technology object
on that PLC, a SpeedAxis in DB 333 (RID ``0x8A0E014D``), is an object of ClassId 4600
(`Ids.TECHNOLOGY_OBJECT_CLASS_RID`) rather than 2574. Its IdentES says ``type="IDBofFBT"
oftype="FBT"``, its 7833 lies in area ``0x0204`` (``0x02040035``) and its language is 201; it is
listed as a data block of kind `DataBlockKind.TECHNOLOGY_OBJECT`. That is the only technology
object seen. Its F-DBs (language 34) are global DBs that also carry attributes 7843 and 7955.
Other system DBs were not seen, so they come out as `DataBlockKind.UNKNOWN`, with
`BlockProperties.datablock_type` still holding the document's value. The two UDT-typed DBs
were an optimized (``0x91FD``) and a standard (``0x91FF``) DB of the same UDT, so those two
areas rest on one UDT.

The reply also carries an attribute 8201, a Timestamp about 0.1 s after the last
load, whose meaning is unknown; it is not decoded.
"""

from __future__ import annotations

import datetime
import logging
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .blob_decompressor import iter_preset_streams
from .codec import decode_object_name, decode_pvalue_sparse_array, decode_pvalue_to_bytes
from .protocol import ArrayKind, DataType, ElementID, Ids, block_language_name
from .typeinfo import parse_object
from .vlq import decode_uint32_vlq, decode_uint64_vlq

logger = logging.getLogger(__name__)

#: The attributes ``block_properties()`` asks for in its EXPLORE of the block.
BLOCK_PROPERTY_ATTRIBUTES: tuple[int, ...] = (
    Ids.OBJECT_VARIABLE_TYPE_NAME,
    Ids.BLOCK_BLOCK_NUMBER,
    Ids.BLOCK_BLOCK_LANGUAGE,
    Ids.BLOCK_LOAD_MEMORY,
    Ids.BLOCK_WORK_MEMORY,
    Ids.BLOCK_CODE_MODIFIED,
    Ids.BLOCK_INTERFACE_MODIFIED,
    Ids.BLOCK_DATA_MODIFIED,
    Ids.BLOCK_LAST_LOADED,
    Ids.AS_OBJECT_ES_TITLE,
    Ids.AS_OBJECT_ES_COMMENT,
    Ids.BLOCK_IDENT_ES,
    Ids.DB_TYPE_INFO_RID,
)

# The block type of each ClassId seen for a block object.
_BLOCK_TYPES: dict[int, str] = {
    Ids.DB_CLASS_RID: "DB",
    Ids.TECHNOLOGY_OBJECT_CLASS_RID: "DB",
    Ids.FB_CLASS_RID: "FB",
    Ids.FC_CLASS_RID: "FC",
    Ids.CYCLIC_OB_CLASS_RID: "OB",
    Ids.PROGRAM_CYCLE_OB_CLASS_RID: "OB",
    Ids.MC_SERVO_OB_CLASS_RID: "OB",
    Ids.MC_INTERPOLATOR_OB_CLASS_RID: "OB",
}
# The block type of an FB or FC by the RID area of the system blocks
_SYSTEM_BLOCK_TYPES: dict[tuple[str, int], str] = {("FB", 0x8A20): "SFB", ("FC", 0x8A21): "SFC"}

#: The block types `S7CommPlusClient.block_properties` can find by name or number.
BLOCK_TYPES = ("DB", "FB", "FC", "OB", "SFB", "SFC")

_FAILSAFE_CLASS_FLAG = 0x40000000


def block_type_of(class_id: int, rid: int) -> Optional[str]:
    """The type of a block, one of `BLOCK_TYPES`, from its ClassId and RID; None for a class not seen before."""
    block_type = _BLOCK_TYPES.get(class_id)
    return None if block_type is None else _SYSTEM_BLOCK_TYPES.get((block_type, rid >> 16), block_type)


def failsafe_from_class_flags(class_flags: Optional[int]) -> Optional[bool]:
    """Whether an object's ClassFlags mark a failsafe block; None when they are unknown."""
    return None if class_flags is None else bool(class_flags & _FAILSAFE_CLASS_FLAG)


class DataBlockKind(str, Enum):
    """What kind of data block a block is, as TIA Portal tells them apart.

    Only the kinds seen on a PLC are listed; any other data block is `UNKNOWN`.
    """

    GLOBAL = "global"
    """A global data block (TIA's "SharedDB")."""
    INSTANCE = "instance"
    """The instance data block of a function block."""
    UDT = "udt"
    """A data block typed with a PLC data type (UDT)."""
    TECHNOLOGY_OBJECT = "technology_object"
    """The data block of a technology object, such as a SpeedAxis."""
    UNKNOWN = "unknown"
    """A kind not seen before, e.g. a system data block, or a PLC that did not say."""

    def __str__(self) -> str:
        return self.value


# IdentES DatablockType: (type, oftype) of each kind
_DATABLOCK_TYPES: dict[tuple[str, Optional[str]], DataBlockKind] = {
    ("SharedDB", None): DataBlockKind.GLOBAL,
    ("IDBofFB", "FB"): DataBlockKind.INSTANCE,
    ("DBOfType", "UDT"): DataBlockKind.UDT,
    ("IDBofFBT", "FBT"): DataBlockKind.TECHNOLOGY_OBJECT,
}

# Language tags of the Windows LCIDs a TIA project is most likely to use.
# Source: Microsoft's [MS-LCID] "Windows Language Code Identifier Reference".
_LANGUAGE_TAGS: dict[int, str] = {
    1028: "zh-TW",
    1029: "cs-CZ",
    1030: "da-DK",
    1031: "de-DE",
    1032: "el-GR",
    1033: "en-US",
    1034: "es-ES",  # traditional sort
    1035: "fi-FI",
    1036: "fr-FR",
    1038: "hu-HU",
    1040: "it-IT",
    1041: "ja-JP",
    1042: "ko-KR",
    1043: "nl-NL",
    1044: "nb-NO",
    1045: "pl-PL",
    1046: "pt-BR",
    1048: "ro-RO",
    1049: "ru-RU",
    1051: "sk-SK",
    1053: "sv-SE",
    1055: "tr-TR",
    1060: "sl-SI",
    2052: "zh-CN",
    2057: "en-GB",
    2067: "nl-BE",
    2070: "pt-PT",
    3082: "es-ES",
}

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def language_tag(lcid: int) -> str:
    """The language tag of a Windows LCID, e.g. ``"en-US"`` for 1033, or the LCID as a string when it is not known."""
    return _LANGUAGE_TAGS.get(lcid, str(lcid))


def nanoseconds_to_datetime(nanoseconds: int) -> datetime.datetime:
    """An aware UTC :class:`datetime.datetime` for nanoseconds since 1970-01-01 UTC, to the microsecond."""
    return _EPOCH + datetime.timedelta(microseconds=nanoseconds // 1000)


@dataclass(frozen=True)
class BlockProperties:
    """The properties of a block that TIA Portal shows in its "Properties" dialog.

    Returned by `S7CommPlusClient.block_properties`. A field is ``None`` when the PLC did
    not send its attribute, or sent it in a form not seen before. The times are aware
    `datetime.datetime` objects in UTC, to the microsecond; the PLC counts nanoseconds,
    which the ``*_ns`` fields keep.

    Attributes:
        name: Block name, e.g. ``"Data_block_1"``.
        number: Block number, e.g. ``1`` for DB1.
        language: Programming language code, ``5`` for a DB, ``4`` for SCL (see `language_name`).
        load_memory: Load memory the block takes, in bytes.
        work_memory: Work memory the block takes, in bytes.
        block_modified: When the block (its code) was last changed.
        interface_modified: When the block interface was last changed.
        data_modified: When the block's data was last changed.
        last_loaded: When the block was last downloaded to the PLC.
        title: Title per language, e.g. ``{"en-US": "Recipe data", "de-DE": "Rezeptdaten"}``.
            A language without a known tag is keyed by its LCID as a string, e.g. ``"1081"``.
        comment: Comment per language, keyed like `title`.
        author: Header "Author" from the block's properties.
        family: Header "Family".
        user_defined_id: Header "User-defined ID" (``Name`` in the PLC's document).
        version: Header "Version", e.g. ``"0.1"``.
        block_type: ``"DB"``, ``"FB"``, ``"FC"``, ``"OB"``, ``"SFB"`` or ``"SFC"``, from the block
            object's ClassId and RID; None for a class not seen before.
        db_kind: For a data block, what kind it is (see `DataBlockKind`); None for other blocks.
        db_type_name: The FB an instance DB belongs to, or the UDT a DB is typed with, by name.
        db_type_number: The number of that FB or UDT.
        datablock_type: The ``type`` of the IdentES ``DatablockType`` element as the PLC sent it,
            e.g. ``"SharedDB"``, ``"IDBofFB"`` or ``"DBOfType"``; it names a kind `db_kind` does not know.
        type_info_rid: A data block's type info (attribute 7833), the RID a read of its LID 1 returns.
        class_flags: The ClassFlags of the block's object, as the PLC sent them (see `is_failsafe`).
    """

    name: Optional[str] = None
    number: Optional[int] = None
    language: Optional[int] = None
    load_memory: Optional[int] = None
    work_memory: Optional[int] = None
    block_modified: Optional[datetime.datetime] = None
    interface_modified: Optional[datetime.datetime] = None
    data_modified: Optional[datetime.datetime] = None
    last_loaded: Optional[datetime.datetime] = None
    title: dict[str, str] = field(default_factory=dict)
    comment: dict[str, str] = field(default_factory=dict)
    author: Optional[str] = None
    family: Optional[str] = None
    user_defined_id: Optional[str] = None
    version: Optional[str] = None
    block_modified_ns: Optional[int] = field(default=None, repr=False)
    interface_modified_ns: Optional[int] = field(default=None, repr=False)
    data_modified_ns: Optional[int] = field(default=None, repr=False)
    last_loaded_ns: Optional[int] = field(default=None, repr=False)
    block_type: Optional[str] = None
    db_kind: Optional[DataBlockKind] = None
    db_type_name: Optional[str] = None
    db_type_number: Optional[int] = None
    datablock_type: Optional[str] = None
    type_info_rid: Optional[int] = None
    class_flags: Optional[int] = field(default=None, compare=False)

    @property
    def is_failsafe(self) -> Optional[bool]:
        """Whether this is a failsafe block, as `class_flags` marks it; None when they are unknown."""
        return failsafe_from_class_flags(self.class_flags)

    @property
    def language_name(self) -> Optional[str]:
        """The name of `language`, e.g. ``"DB"``, or None when the PLC did not send it."""
        return None if self.language is None else block_language_name(self.language)


# (flags, datatype, offset of the PValue) of each attribute of the block's object
_Attributes = dict[int, tuple[int, int, int]]


def parse_block_properties(response: bytes, relation_id: int) -> BlockProperties:
    """Decode the reply to an EXPLORE of a block's RID that asked for `BLOCK_PROPERTY_ATTRIBUTES`.

    Only the attributes of the object `relation_id` are read, not those of objects it contains.

    Args:
        response: The EXPLORE reply payload, starting with its ReturnValue.
        relation_id: The block's RID, e.g. ``0x8A0E0001`` for DB1.

    Returns:
        The block's properties.

    Raises:
        ValueError: If the reply does not hold the object, or is cut short inside it.
    """
    class_id, class_flags, attributes = _object_attributes(response, relation_id)
    times = {
        attribute: _nanoseconds(response, attributes.get(attribute))
        for attribute in (
            Ids.BLOCK_CODE_MODIFIED,
            Ids.BLOCK_INTERFACE_MODIFIED,
            Ids.BLOCK_DATA_MODIFIED,
            Ids.BLOCK_LAST_LOADED,
        )
    }
    ident_es = _ident_es(response, attributes.get(Ids.BLOCK_IDENT_ES))
    header = _element_attributes(ident_es, "HeaderData")
    block_type = block_type_of(class_id, relation_id)
    number = _unsigned(response, attributes.get(Ids.BLOCK_BLOCK_NUMBER))
    type_info_rid = _rid(response, attributes.get(Ids.DB_TYPE_INFO_RID))
    db_kind: Optional[DataBlockKind] = None
    db_type_name: Optional[str] = None
    db_type_number: Optional[int] = None
    datablock_type: Optional[str] = None
    if block_type == "DB":
        datablock = _element_attributes(ident_es, "DatablockType")
        datablock_type = datablock.get("type")
        db_kind = _datablock_kind(datablock, type_info_rid, number)
        if db_kind in (DataBlockKind.INSTANCE, DataBlockKind.UDT):
            db_type_name = datablock.get("ofname")
            db_type_number = _int(datablock.get("ofnumber"))
    return BlockProperties(
        name=_name(response, attributes.get(Ids.OBJECT_VARIABLE_TYPE_NAME)),
        number=number,
        language=_unsigned(response, attributes.get(Ids.BLOCK_BLOCK_LANGUAGE)),
        load_memory=_unsigned(response, attributes.get(Ids.BLOCK_LOAD_MEMORY)),
        work_memory=_unsigned(response, attributes.get(Ids.BLOCK_WORK_MEMORY)),
        block_modified=_datetime(times[Ids.BLOCK_CODE_MODIFIED]),
        interface_modified=_datetime(times[Ids.BLOCK_INTERFACE_MODIFIED]),
        data_modified=_datetime(times[Ids.BLOCK_DATA_MODIFIED]),
        last_loaded=_datetime(times[Ids.BLOCK_LAST_LOADED]),
        title=_texts(response, attributes.get(Ids.AS_OBJECT_ES_TITLE)),
        comment=_texts(response, attributes.get(Ids.AS_OBJECT_ES_COMMENT)),
        author=header.get("Author"),
        family=header.get("Family"),
        user_defined_id=header.get("Name"),
        version=header.get("Version"),
        block_modified_ns=times[Ids.BLOCK_CODE_MODIFIED],
        interface_modified_ns=times[Ids.BLOCK_INTERFACE_MODIFIED],
        data_modified_ns=times[Ids.BLOCK_DATA_MODIFIED],
        last_loaded_ns=times[Ids.BLOCK_LAST_LOADED],
        block_type=block_type,
        db_kind=db_kind,
        db_type_name=db_type_name,
        db_type_number=db_type_number,
        datablock_type=datablock_type,
        type_info_rid=type_info_rid,
        class_flags=class_flags,
    )


def _datablock_kind(datablock: dict[str, str], type_info_rid: Optional[int], number: Optional[int]) -> DataBlockKind:
    """The kind of a data block from its IdentES ``DatablockType``, or else from its type-info RID."""
    if "type" in datablock:
        kind = _DATABLOCK_TYPES.get((datablock["type"], None)) or _DATABLOCK_TYPES.get(
            (datablock["type"], datablock.get("oftype"))
        )
        return kind or DataBlockKind.UNKNOWN
    return datablock_kind_from_type_info(type_info_rid, number)


def datablock_kind_from_type_info(type_info_rid: Optional[int], number: Optional[int]) -> DataBlockKind:
    """The kind of a data block from its type-info RID (attribute 7833) alone; see the table above."""
    if type_info_rid is None:
        return DataBlockKind.UNKNOWN
    area = type_info_rid >> 16
    if area == 0x9200 and number is not None and type_info_rid & 0xFFFF == number:
        return DataBlockKind.GLOBAL
    if area in (0x9300, 0x0205):  # 0x0205: instance DBs of system FBs (F-runtime), one PLC
        return DataBlockKind.INSTANCE
    if area in (0x91FD, 0x91FF):
        return DataBlockKind.UDT
    if area == 0x0204:  # technology objects, one PLC
        return DataBlockKind.TECHNOLOGY_OBJECT
    return DataBlockKind.UNKNOWN


def _int(text: Optional[str]) -> Optional[int]:
    try:
        return int(text) if text is not None else None
    except ValueError:
        return None


def _object_attributes(response: bytes, relation_id: int) -> tuple[int, int, _Attributes]:
    """The ClassId and ClassFlags of the object `relation_id`, and where each of its attributes starts.

    The objects it contains are skipped.

    Raises:
        ValueError: If the reply holds no such object or is cut short inside it.
    """
    try:
        _return_value, offset = decode_uint64_vlq(response, 0)
    except (ValueError, IndexError) as exc:
        raise ValueError(f"EXPLORE reply is truncated: {exc}") from exc
    # A header byte can be 0xA1 too, so look for the object start together with the RID
    start = response.find(bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", relation_id), offset)
    if start < 0:
        raise ValueError(f"EXPLORE reply holds no object 0x{relation_id:08X}")
    attributes: _Attributes = {}
    try:
        offset = start + 5
        class_id, consumed = decode_uint32_vlq(response, offset)
        offset += consumed
        class_flags, consumed = decode_uint32_vlq(response, offset)
        offset += consumed
        _attribute_id, consumed = decode_uint32_vlq(response, offset)
        offset += consumed
        while True:
            if offset >= len(response):
                raise ValueError(f"EXPLORE reply ends inside object 0x{relation_id:08X}")
            tag = response[offset]
            if tag == ElementID.TERMINATING_OBJECT:
                return class_id, class_flags, attributes
            if tag == ElementID.ATTRIBUTE:
                attribute, consumed = decode_uint32_vlq(response, offset + 1)
                offset += 1 + consumed
                if offset + 2 > len(response):
                    raise ValueError(f"EXPLORE reply ends inside attribute {attribute}")
                if not _decodable(response[offset], response[offset + 1]):
                    # the codec cannot tell where this value ends, so the rest of the object is lost
                    logger.warning(
                        "Block properties of 0x%08X are partial: attribute %d has flags 0x%02X and datatype 0x%02X",
                        relation_id,
                        attribute,
                        response[offset],
                        response[offset + 1],
                    )
                    return class_id, class_flags, attributes
                _, consumed = decode_pvalue_to_bytes(response, offset)
                if offset + consumed > len(response):  # the codec returns a value cut short as it is
                    raise ValueError(f"EXPLORE reply ends inside attribute {attribute}")
                attributes.setdefault(attribute, (response[offset], response[offset + 1], offset))
                offset += consumed
            elif tag == ElementID.RELATION:
                # a relation id and its target RID, which may hold any byte, an element tag too
                _, consumed = decode_uint32_vlq(response, offset + 1)
                offset += 1 + consumed + 4
            elif tag == ElementID.START_OF_OBJECT:
                try:
                    _, offset = parse_object(response, offset)
                except (ValueError, IndexError, struct.error, RecursionError) as exc:
                    # an object inside the block that the codec cannot read hides the rest of the block
                    logger.warning(
                        "Block properties of 0x%08X are partial: an object inside it is unreadable: %s", relation_id, exc
                    )
                    return class_id, class_flags, attributes
            else:
                offset += 1  # an element this parser does not read
    except (struct.error, IndexError, RecursionError) as exc:
        raise ValueError(f"EXPLORE reply is truncated or malformed: {exc}") from exc


# The datatypes decode_pvalue_to_bytes reads as a scalar or a fixed or dynamic array
_DECODABLE = frozenset(
    {
        DataType.NULL, DataType.BOOL, DataType.USINT, DataType.BYTE, DataType.SINT, DataType.UINT, DataType.WORD,
        DataType.INT, DataType.UDINT, DataType.DWORD, DataType.DINT, DataType.REAL, DataType.LREAL, DataType.ULINT,
        DataType.LWORD, DataType.LINT, DataType.TIMESTAMP, DataType.TIMESPAN, DataType.RID, DataType.AID,
        DataType.BLOB, DataType.WSTRING, DataType.S7STRING, DataType.STRUCT,
    }
)  # fmt: skip


def _decodable(flags: int, datatype: int) -> bool:
    """Whether the codec can read a PValue with this header, so that the walk can go past it."""
    try:
        kind = ArrayKind.from_flags(flags)
    except ValueError:
        return False
    if kind is ArrayKind.SPARSE:
        return datatype in (DataType.BLOB, DataType.WSTRING)
    return datatype in _DECODABLE


def _value(response: bytes, found: Optional[tuple[int, int, int]], datatypes: tuple[int, ...]) -> Optional[bytes]:
    """The value of a scalar attribute of one of `datatypes`, or None when it is absent or of another form."""
    if found is None:
        return None
    flags, datatype, offset = found
    if ArrayKind.from_flags(flags) is not ArrayKind.SCALAR or datatype not in datatypes:
        logger.debug("Skipping an attribute with flags 0x%02X and datatype 0x%02X", flags, datatype)
        return None
    return decode_pvalue_to_bytes(response, offset)[0]


_SIZES = {DataType.USINT: 1, DataType.UINT: 2, DataType.UDINT: 4, DataType.ULINT: 8, DataType.TIMESTAMP: 8}


def _unsigned(response: bytes, found: Optional[tuple[int, int, int]]) -> Optional[int]:
    value = _value(response, found, (DataType.USINT, DataType.UINT, DataType.UDINT, DataType.ULINT))
    # a fixed-width value cut short comes back short
    if value is None or found is None or len(value) != _SIZES[DataType(found[1])]:
        return None
    return int.from_bytes(value, "big")


def _nanoseconds(response: bytes, found: Optional[tuple[int, int, int]]) -> Optional[int]:
    value = _value(response, found, (DataType.ULINT, DataType.TIMESTAMP))
    return int.from_bytes(value, "big") if value is not None and len(value) == 8 else None


def _rid(response: bytes, found: Optional[tuple[int, int, int]]) -> Optional[int]:
    value = _value(response, found, (DataType.RID,))
    return int.from_bytes(value, "big") if value is not None and len(value) == 4 else None


def _datetime(nanoseconds: Optional[int]) -> Optional[datetime.datetime]:
    return None if nanoseconds is None else nanoseconds_to_datetime(nanoseconds)


def _name(response: bytes, found: Optional[tuple[int, int, int]]) -> Optional[str]:
    value = _value(response, found, (DataType.WSTRING,))
    if value is None:
        return None
    # as client._parse_program_objects reads it
    return decode_object_name(value)


def _texts(response: bytes, found: Optional[tuple[int, int, int]]) -> dict[str, str]:
    """A sparse WString array keyed by LCID plus one, as ``{language tag: text}``."""
    if found is None:
        return {}
    flags, datatype, offset = found
    if ArrayKind.from_flags(flags) is not ArrayKind.SPARSE or datatype != DataType.WSTRING:
        logger.debug("Skipping texts with flags 0x%02X and datatype 0x%02X", flags, datatype)
        return {}
    elements, _ = decode_pvalue_sparse_array(response, offset)
    return {language_tag(key - 1): text.decode("utf-8", errors="replace") for key, text in elements if text}


def _ident_es(response: bytes, found: Optional[tuple[int, int, int]]) -> Optional[ET.Element]:
    """The IdentES document of the block, or None when there is none."""
    blob = _value(response, found, (DataType.BLOB,))
    if blob is None:
        return None
    # the PLC puts a version before the stream, so the stream is searched for
    for stream in iter_preset_streams(blob):
        if stream.preset.kind != "IdentES":
            continue
        try:
            return stream.xml
        except ET.ParseError as exc:
            logger.warning("IdentES document is not well-formed XML: %s", exc)
            return None
    logger.warning("No IdentES document in the block's attribute %d", Ids.BLOCK_IDENT_ES)
    return None


def _element_attributes(document: Optional[ET.Element], tag: str) -> dict[str, str]:
    """The attributes of the first element `tag` in the IdentES document, or an empty dict when there is none."""
    element = document.find(f".//{tag}") if document is not None else None
    return dict(element.attrib) if element is not None else {}
