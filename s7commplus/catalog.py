"""Typed symbolic tag descriptors built from S7CommPlus browse metadata."""

from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Iterator
from typing import Any, Optional

from . import values
from .codec import PValueArray
from .protocol import DataType
from .typeinfo import DeclaredAttributes, Softdatatype, SymbolTree, VarInfo


# The scalar PValue type of each softdatatype (``SymbolicTag.datatype``). write_tags()
# sends it, except for the types in _WRITE_FORMS.
_WIRE_TYPES: dict[Softdatatype, DataType] = {
    Softdatatype.BOOL: DataType.BOOL,
    Softdatatype.BBOOL: DataType.BOOL,
    Softdatatype.BYTE: DataType.BYTE,
    Softdatatype.CHAR: DataType.BYTE,
    Softdatatype.WORD: DataType.WORD,
    Softdatatype.INT: DataType.INT,
    Softdatatype.DWORD: DataType.DWORD,
    Softdatatype.DINT: DataType.DINT,
    Softdatatype.REAL: DataType.REAL,
    Softdatatype.DATE: DataType.UINT,
    Softdatatype.TIMEOFDAY: DataType.UDINT,
    Softdatatype.TIME: DataType.DINT,
    Softdatatype.S5TIME: DataType.WORD,
    Softdatatype.DATEANDTIME: DataType.TIMESTAMP,
    Softdatatype.STRING: DataType.S7STRING,
    Softdatatype.LREAL: DataType.LREAL,
    Softdatatype.ULINT: DataType.ULINT,
    Softdatatype.LINT: DataType.LINT,
    Softdatatype.LWORD: DataType.LWORD,
    Softdatatype.USINT: DataType.USINT,
    Softdatatype.UINT: DataType.UINT,
    Softdatatype.UDINT: DataType.UDINT,
    Softdatatype.SINT: DataType.SINT,
    Softdatatype.WCHAR: DataType.UINT,
    Softdatatype.WSTRING: DataType.WSTRING,
    Softdatatype.LTIME: DataType.TIMESPAN,
    Softdatatype.LTOD: DataType.ULINT,
    Softdatatype.LDT: DataType.TIMESTAMP,
    Softdatatype.AOMIDENT: DataType.DWORD,
    Softdatatype.EVENT_ANY: DataType.DWORD,
    Softdatatype.EVENT_ATT: DataType.DWORD,
    Softdatatype.EVENT_HWINT: DataType.DWORD,
    Softdatatype.HW_ANY: DataType.WORD,
    Softdatatype.HW_IOSYSTEM: DataType.WORD,
    Softdatatype.HW_DPMASTER: DataType.WORD,
    Softdatatype.HW_DEVICE: DataType.WORD,
    Softdatatype.HW_DPSLAVE: DataType.WORD,
    Softdatatype.HW_IO: DataType.WORD,
    Softdatatype.HW_MODULE: DataType.WORD,
    Softdatatype.HW_SUBMODULE: DataType.WORD,
    Softdatatype.HW_HSC: DataType.WORD,
    Softdatatype.HW_PWM: DataType.WORD,
    Softdatatype.HW_PTO: DataType.WORD,
    Softdatatype.HW_INTERFACE: DataType.WORD,
    Softdatatype.HW_IEPORT: DataType.WORD,
    Softdatatype.OB_ANY: DataType.INT,
    Softdatatype.OB_DELAY: DataType.INT,
    Softdatatype.OB_TOD: DataType.INT,
    Softdatatype.OB_CYCLIC: DataType.INT,
    Softdatatype.OB_ATT: DataType.INT,
    Softdatatype.CONN_ANY: DataType.WORD,
    Softdatatype.CONN_PRG: DataType.WORD,
    Softdatatype.CONN_OUC: DataType.WORD,
    Softdatatype.CONN_R_ID: DataType.DWORD,
    Softdatatype.PORT: DataType.UINT,
    Softdatatype.RTM: DataType.UINT,
    Softdatatype.PIP: DataType.UINT,
    Softdatatype.OB_PCYCLE: DataType.INT,
    Softdatatype.OB_HWINT: DataType.INT,
    Softdatatype.OB_DIAG: DataType.INT,
    Softdatatype.OB_TIMEERROR: DataType.INT,
    Softdatatype.OB_STARTUP: DataType.INT,
    Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK: DataType.BYTE,
    Softdatatype.OPC_UA_BYTESTRINGACTUALLENGTH: DataType.UDINT,
    Softdatatype.DB_ANY: DataType.UINT,
    Softdatatype.DB_WWW: DataType.UINT,
    Softdatatype.DB_DYN: DataType.UINT,
}

# The forms write_tags() sends for four types: a CHAR as a USINT, a STRING and a WSTRING
# as USINT and UINT arrays of [max length, length, characters...], and a DATE_AND_TIME as
# an array of its eight BCD bytes. An S7-1500 (CPU 1512SP-1 PN, FW V2.9, TLS; #105) and
# PLCSIM Advanced V8 (CPU 1511, FW V2.9 with TLS and FW V2.8 without) accept these and
# read them back, and refuse the scalar forms 0.3.0 and earlier sent, the _WIRE_TYPES entries. Not
# checked on an S7-1200.
_WRITE_FORMS: dict[Softdatatype, DataType | PValueArray] = {
    Softdatatype.CHAR: DataType.USINT,
    Softdatatype.STRING: PValueArray(DataType.USINT),
    Softdatatype.WSTRING: PValueArray(DataType.UINT),
    Softdatatype.DATEANDTIME: PValueArray(DataType.USINT),
}


@dataclass(frozen=True)
class ArrayDimension:
    """One PLC array dimension."""

    lower_bound: int
    element_count: int


@dataclass(frozen=True)
class SymbolicTag(DeclaredAttributes):
    """Resolved symbolic address and type metadata for one browsed tag.

    ``retain``, ``accessible``, ``writable`` and ``visible`` are the settings of the tag in TIA Portal's
    block editor. The client does not act on them. They come from ``attribute_flags`` and
    ``bitoffsetinfo_flags``, as the PLC sent them for the block's own member that holds the tag, and are None
    for a descriptor made from browse results without those flags.
    """

    name: str
    access_area: int
    lids: tuple[int, ...]
    softdatatype: Softdatatype
    datatype: Optional[DataType]
    symbol_crc: int = 0
    array_dimensions: tuple[ArrayDimension, ...] = ()
    string_length: int = 0
    opt_address: int = 0
    opt_bitoffset: int = 0
    nonopt_address: int = 0
    nonopt_bitoffset: int = 0
    attribute_flags: Optional[int] = None
    bitoffsetinfo_flags: Optional[int] = None

    @classmethod
    def from_browse(cls, item: dict[str, Any]) -> "SymbolicTag":
        """Create a descriptor from one :meth:`Client.browse` result."""
        name = str(item["name"])
        parts = str(item["access_sequence"]).split(".")
        if len(parts) < 2 or any(not part for part in parts):
            raise ValueError(f"Tag {name!r} has an invalid access sequence")
        try:
            access_area, *lids = (int(part, 16) for part in parts)
            softdatatype = Softdatatype[item["data_type"]]
        except (KeyError, ValueError) as exc:
            raise ValueError(f"Tag {name!r} has unsupported browse metadata") from exc

        dimensions = tuple(ArrayDimension(int(lower), int(count)) for lower, count in item.get("array_dimensions", ()))
        return cls(
            name=name,
            access_area=access_area,
            lids=tuple(lids),
            softdatatype=softdatatype,
            datatype=_WIRE_TYPES.get(softdatatype),
            symbol_crc=int(item.get("symbol_crc", 0)),
            array_dimensions=dimensions,
            string_length=int(item.get("string_length", 0)),
            opt_address=int(item.get("opt_address", 0)),
            opt_bitoffset=int(item.get("opt_bitoffset", 0)),
            nonopt_address=int(item.get("nonopt_address", 0)),
            nonopt_bitoffset=int(item.get("nonopt_bitoffset", 0)),
            attribute_flags=item.get("attribute_flags"),
            bitoffsetinfo_flags=item.get("bitoffsetinfo_flags"),
        )

    def decode_value(self, raw: bytes) -> Any:
        """Decode this tag's raw bytes to a Python value (see :func:`s7commplus.values.decode`).

        A catalog tag is always one value: a tag with ``array_dimensions`` is an
        element of an array (``T.a[0]``) or a member of a struct-array element
        (``T.s[0].x``), so it is decoded by its own type like any other leaf; the
        catalog has no tag for a whole array. Bytes that are not a valid value
        of the tag's type, such as a whole array's bytes, and types without a
        conversion are returned unchanged so callers never lose PLC data.
        """
        return values.decode(self.softdatatype, raw)

    def encode_value(self, value: Any) -> bytes:
        """Encode a Python value to this tag's raw bytes (see :func:`s7commplus.values.encode`).

        The result is in the layout :meth:`Client.read_tags` returns for this tag,
        which :meth:`Client.write_tags` takes.

        Raises:
            TypeError: ``value`` has the wrong Python type for the tag.
            ValueError: ``value`` is out of range for the tag, or the tag is a
                STRING or WSTRING whose declared length (``string_length``) is
                unknown or out of range.
        """
        return values.encode(self.softdatatype, value, string_length=self.string_length)


def _write_type(tag: SymbolicTag) -> DataType | PValueArray | None:
    """The PValue type ``write_tags`` sends ``tag`` as (``None`` if unsupported); see ``_WRITE_FORMS``."""
    return _WRITE_FORMS.get(tag.softdatatype, tag.datatype)


@dataclass(frozen=True)
class TagResult:
    """Per-item result returned by a named batch operation."""

    tag: SymbolicTag
    value: Optional[bytes] = None
    error: Optional[Exception] = None

    @property
    def success(self) -> bool:
        return self.error is None


def _browse_entry(info: VarInfo) -> dict[str, Any]:
    """The :meth:`Client.browse` entry of one tag, which :meth:`SymbolicTag.from_browse` reads."""
    try:
        data_type = Softdatatype(info.softdatatype).name
    except ValueError:
        data_type = str(info.softdatatype)
    return {
        "name": info.name,
        "access_sequence": info.access_sequence,
        "data_type": data_type,
        "opt_address": info.opt_address,
        "opt_bitoffset": info.opt_bitoffset,
        "nonopt_address": info.nonopt_address,
        "nonopt_bitoffset": info.nonopt_bitoffset,
        "symbol_crc": info.symbol_crc,
        "array_dimensions": info.array_dimensions,
        "string_length": info.string_length,
        "retain": info.retain,
        "accessible": info.accessible,
        "writable": info.writable,
        "visible": info.visible,
        "attribute_flags": info.attribute_flags,
        "bitoffsetinfo_flags": info.bitoffsetinfo_flags,
    }


def _tag(info: VarInfo) -> SymbolicTag:
    return SymbolicTag.from_browse(_browse_entry(info))


class SymbolCatalog:
    """An in-memory, name-indexed snapshot of PLC browse metadata.

    The catalog that ``refresh_tag_catalog()`` builds looks each name up in the program's
    :class:`~s7commplus.typeinfo.SymbolTree`, so an array costs no entry per element. Iterating
    the catalog still makes one tag per element.
    """

    def __init__(self, tags: list[SymbolicTag]) -> None:
        self._tree: SymbolTree | None = None
        # Every tag, or with a tree each tag that resolve() has looked up.
        self._tags: dict[str, SymbolicTag] = {}
        for tag in tags:
            if tag.name in self._tags:
                raise ValueError(f"Duplicate symbolic tag name: {tag.name!r}")
            self._tags[tag.name] = tag

    @classmethod
    def from_browse(cls, variables: list[dict[str, Any]]) -> "SymbolCatalog":
        return cls([SymbolicTag.from_browse(variable) for variable in variables])

    @classmethod
    def _from_tree(cls, tree: SymbolTree) -> "SymbolCatalog":
        """The catalog of ``tree``'s tags, equal to :meth:`from_browse` of the same program.

        When two siblings share a name, or one's name goes on from another's (``a.b`` beside ``a``),
        two paths can give one tag name. Such a program is indexed tag by tag, as :meth:`from_browse`
        does, which refuses a repeated tag name.
        """
        if not tree._one_path_per_name():
            return cls([_tag(info) for info in tree.iter_leaves()])
        catalog = cls([])
        catalog._tree = tree
        return catalog

    def members(self, name: str) -> list[SymbolicTag]:
        """The leaf tags inside the struct, UDT, DTL or array ``name``, in catalog order.

        ``members("DB.s")`` lists ``DB.s.a`` and ``DB.s.arr[0]`` but not ``DB.sx``.
        It is empty when ``name`` is a leaf or not in the catalog.
        """
        if self._tree is None:
            return [tag for tag in self._tags.values() if values._is_member(name, tag.name)]
        return [_tag(info) for info in self._tree._iter_inside(name)]

    def resolve(self, name: str) -> SymbolicTag:
        tag = self._tags.get(name)
        if tag is None:
            if self._tree is None:
                raise KeyError(f"Unknown symbolic tag: {name!r}")
            tag = self._tags[name] = _tag(self._tree.resolve(name))
        return tag

    def __len__(self) -> int:
        return self._tree.count() if self._tree is not None else len(self._tags)

    def __iter__(self) -> Iterator[SymbolicTag]:
        if self._tree is not None:
            return (_tag(info) for info in self._tree.iter_leaves())
        return iter(self._tags.values())
