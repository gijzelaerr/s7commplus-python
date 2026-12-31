"""Tests for the S7CommPlus type-info parser (PVartypeList / POffsetInfoType / VarnameList).

Pins the on-wire layouts and the tree-building behaviour browse() relies on to
reconstruct the per-tag symbol tree from a PLC's EXPLORE type-info response.
"""

import importlib.util
import math
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from s7commplus import typeinfo as ti
from s7commplus.catalog import ArrayDimension, SymbolCatalog
from s7commplus.protocol import DataType
from s7commplus.vlq import encode_uint32_vlq
from tests.symbol_tree_check import assert_tree_matches_flat_list

_ALLTYPES_STD = Path(__file__).parent / "fixtures" / "s7_1500_db_alltypes_std.py"
_alltypes_std_spec = importlib.util.spec_from_file_location("s7_1500_db_alltypes_std", _ALLTYPES_STD)
assert _alltypes_std_spec is not None and _alltypes_std_spec.loader is not None
alltypes_std = importlib.util.module_from_spec(_alltypes_std_spec)
_alltypes_std_spec.loader.exec_module(alltypes_std)


def _vartype_list_bytes(*elements: bytes) -> bytes:
    block = b"".join(elements)
    return struct.pack(">H", len(block) + 4) + struct.pack("<I", 1) + block + struct.pack(">H", 0)


def _multiblock_vartype_list_bytes(*blocks: tuple[bytes, ...]) -> bytes:
    """Frame several blocks of elements as a real multi-block PVartypeList.

    The first block carries the leading LE-u32 FirstId (counted in its length);
    subsequent blocks carry only elements. A BE-u16 zero block terminates the list.
    """
    out = b""
    for idx, elements in enumerate(blocks):
        block = b"".join(elements)
        if idx == 0:
            # FirstId is counted inside the first block's length.
            out += struct.pack(">H", len(block) + 4) + struct.pack("<I", 1) + block
        else:
            out += struct.pack(">H", len(block)) + block
    out += struct.pack(">H", 0)  # zero-length terminator block
    return out


def _varname_list_bytes(*names: str) -> bytes:
    block = b"".join(bytes([len(n.encode())]) + n.encode() + b"\x00" for n in names)
    return struct.pack(">H", len(block)) + block + struct.pack(">H", 0)


class TestSoftdatatype:
    def test_known_values(self) -> None:
        assert ti.Softdatatype.BOOL == 1
        assert ti.Softdatatype.BYTE == 2
        assert ti.Softdatatype.INT == 5
        assert ti.Softdatatype.REAL == 8
        assert ti.Softdatatype.LREAL == 48
        assert ti.Softdatatype.BBOOL == 40
        assert ti.Softdatatype.WSTRING == 62
        assert ti.Softdatatype.DTL == 67

    def test_supported_includes_scalars(self) -> None:
        for sdt in (ti.Softdatatype.BOOL, ti.Softdatatype.INT, ti.Softdatatype.REAL, ti.Softdatatype.LREAL):
            assert ti.is_softdatatype_supported(int(sdt))

    def test_supported_excludes_containers(self) -> None:
        # VOID(0), ARRAY(16), STRUCT(17), VARIANT(63) are container/marker types, not leaves.
        for sdt in (0, 16, 17, 63):
            assert not ti.is_softdatatype_supported(sdt)


class TestDatatypeSize:
    def test_one_byte_types(self) -> None:
        for sdt in (
            ti.Softdatatype.BOOL,
            ti.Softdatatype.BYTE,
            ti.Softdatatype.CHAR,
            ti.Softdatatype.USINT,
            ti.Softdatatype.SINT,
            ti.Softdatatype.BBOOL,
        ):
            assert ti.datatype_size(int(sdt)) == 1

    def test_two_byte_types(self) -> None:
        for sdt in (ti.Softdatatype.WORD, ti.Softdatatype.INT, ti.Softdatatype.UINT, ti.Softdatatype.DATE):
            assert ti.datatype_size(int(sdt)) == 2

    def test_four_byte_types(self) -> None:
        for sdt in (ti.Softdatatype.DWORD, ti.Softdatatype.DINT, ti.Softdatatype.REAL, ti.Softdatatype.UDINT):
            assert ti.datatype_size(int(sdt)) == 4

    def test_eight_byte_types(self) -> None:
        for sdt in (ti.Softdatatype.LREAL, ti.Softdatatype.LINT, ti.Softdatatype.LWORD, ti.Softdatatype.ULINT):
            assert ti.datatype_size(int(sdt)) == 8

    def test_dtl_is_twelve(self) -> None:
        assert ti.datatype_size(int(ti.Softdatatype.DTL)) == 12

    def test_string_uses_unspecified_length(self) -> None:
        # The STRING stride is the array offset-info's first unspecified field + 2.
        assert ti.datatype_size(int(ti.Softdatatype.STRING), string_len=10) == 12

    def test_wstring_elements_are_sixteen_bits_wide(self) -> None:
        # Array[0..1] of WString[4] with standard access on a CPU 1512SP F-1 PN: elements 12 bytes apart.
        assert ti.datatype_size(int(ti.Softdatatype.WSTRING), string_len=4) == 12

    def test_unknown_is_zero(self) -> None:
        assert ti.datatype_size(0) == 0


def _name_entry(s: str) -> bytes:
    raw = s.encode("utf-8")
    return bytes([len(raw)]) + raw + b"\x00"  # 1-byte len + UTF-8 bytes + null terminator


class TestVarnameList:
    def test_single_block_two_names(self) -> None:
        block = _name_entry("Foo") + _name_entry("Ab")  # 5 + 4 = 9 bytes
        data = struct.pack(">H", len(block)) + block + struct.pack(">H", 0)  # block + zero terminator
        names, off = ti.parse_varname_list(data, 0)
        assert names == ["Foo", "Ab"]
        assert off == len(data)

    def test_empty_list(self) -> None:
        data = struct.pack(">H", 0)  # immediate zero blocklen
        names, off = ti.parse_varname_list(data, 0)
        assert names == []
        assert off == 2

    def test_with_offset(self) -> None:
        block = _name_entry("X")
        data = b"\xff\xff" + struct.pack(">H", len(block)) + block + struct.pack(">H", 0)
        names, off = ti.parse_varname_list(data, 2)
        assert names == ["X"]
        assert off == len(data)


class TestOffsetInfo:
    def test_std_new_code8_opt_then_nonopt(self) -> None:
        # New Std (8): first u16 = optimized, second = non-optimized.
        data = struct.pack("<HH", 4, 20)
        oi, off = ti.parse_offset_info(data, 0, 8)
        assert oi.opt_addr == 4
        assert oi.nonopt_addr == 20
        assert not oi.has_relation and not oi.is_1dim and not oi.is_mdim
        assert off == 4

    def test_std_legacy_code1_nonopt_then_opt(self) -> None:
        # Legacy StructElemStd (1): order swapped — first u16 = non-optimized.
        data = struct.pack("<HH", 20, 4)
        oi, off = ti.parse_offset_info(data, 0, 1)
        assert oi.nonopt_addr == 20
        assert oi.opt_addr == 4

    def test_string_unspecified_and_addresses(self) -> None:
        # String (9): u16 unspec1, u16 unspec2, u32 opt, u32 nonopt.
        data = struct.pack("<HHII", 254, 256, 8, 100)
        oi, off = ti.parse_offset_info(data, 0, 9)
        assert oi.unspecified1 == 254
        assert oi.opt_addr == 8 and oi.nonopt_addr == 100
        assert off == 12

    def test_string_struct_member_code2_swaps_the_lengths(self) -> None:
        # A String[32] inside a struct or UDT (2), as an S7-1200 FW V4.7 and an S7-1500
        # FW V2.9 send it: 34, then 32. A top-level one (9) sends 32, then 34.
        data = struct.pack("<HHII", 34, 32, 227, 120)
        oi, off = ti.parse_offset_info(data, 0, 2)
        assert oi.unspecified1 == 32
        assert oi.unspecified2 == 34
        assert oi.opt_addr == 227 and oi.nonopt_addr == 120
        assert off == 12

    def test_array1dim(self) -> None:
        # Array1Dim (10): u16,u16,u32 opt,u32 nonopt,i32 lower,u32 count.
        data = struct.pack("<HHIIiI", 0, 0, 16, 50, -3, 10)
        oi, off = ti.parse_offset_info(data, 0, 10)
        assert oi.is_1dim and not oi.has_relation
        assert oi.array_lower_bound == -3
        assert oi.array_element_count == 10
        assert oi.opt_addr == 16 and oi.nonopt_addr == 50
        assert off == 20

    def test_struct_has_relation(self) -> None:
        # Struct (12): u16,u16,u32 opt,u32 nonopt,u32 relid, then 4x u32 structinfo.
        data = struct.pack("<HHIII" + "I" * 4, 0, 0, 0, 0, 0x1234, 0, 0, 0, 0)
        oi, off = ti.parse_offset_info(data, 0, 12)
        assert oi.has_relation
        assert oi.relation_id == 0x1234
        assert off == len(data)

    def test_struct1dim_has_relation_and_array(self) -> None:
        # Struct1Dim (13): u16,u16,u32,u32,i32 lower,u32 count,u32 nonoptsize,u32 optsize,u32 relid,4xu32.
        data = struct.pack("<HHIIiIIII" + "I" * 4, 0, 0, 0, 0, 0, 5, 24, 16, 0x55, 0, 0, 0, 0)
        oi, off = ti.parse_offset_info(data, 0, 13)
        assert oi.has_relation and oi.is_1dim
        assert oi.array_element_count == 5
        assert oi.relation_id == 0x55

    def test_arraymdim_consumes_and_flags(self) -> None:
        # ArrayMDim (11): base 20 + 6 i32 lower bounds + 6 u32 counts = 68 bytes.
        data = (
            struct.pack("<HHIIiI", 0, 0, 0, 0, 0, 12)
            + struct.pack("<6i", 0, 0, 0, 0, 0, 0)
            + struct.pack("<6I", 3, 4, 0, 0, 0, 0)
        )
        oi, off = ti.parse_offset_info(data, 0, 11)
        assert oi.is_mdim and not oi.has_relation
        assert oi.mdim_element_count[:2] == [3, 4]
        assert off == 68

    def test_structmdim_consumes_and_flags(self) -> None:
        # StructMDim (14): 68 (mdim) + nonoptsize,optsize,relid + 4x structinfo = 96 bytes.
        data = (
            struct.pack("<HHIIiI", 0, 0, 0, 0, 0, 1)
            + struct.pack("<6i", *([0] * 6))
            + struct.pack("<6I", *([1] + [0] * 5))
            + struct.pack("<III" + "I" * 4, 8, 8, 0x77, 0, 0, 0, 0)
        )
        oi, off = ti.parse_offset_info(data, 0, 14)
        assert oi.has_relation and oi.is_mdim
        assert oi.relation_id == 0x77
        assert off == 96

    def test_fbsfb_has_relation(self) -> None:
        # FbSfb (15): u16,u16,u32,u32,u32 relid,4x info,u32 retainoff,u32 volatileoff = 40 bytes.
        data = struct.pack("<HHIII" + "I" * 4 + "II", 0, 0, 0, 0, 0x99, 0, 0, 0, 0, 0, 0)
        oi, off = ti.parse_offset_info(data, 0, 15)
        assert oi.has_relation
        assert oi.relation_id == 0x99
        assert off == 40

    def test_fbarray_has_relation(self) -> None:
        # FbArray (0): 12 base + relid+4info(20) + 6 section u32 (24) + 6 i32 + 6 u32 = 104 bytes.
        data = (
            struct.pack("<HHII", 0, 0, 0, 0)
            + struct.pack("<I" + "I" * 4, 0xAB, 0, 0, 0, 0)
            + struct.pack("<6I", *([0] * 6))
            + struct.pack("<6i", *([0] * 6))
            + struct.pack("<6I", *([0] * 6))
        )
        oi, off = ti.parse_offset_info(data, 0, 0)
        assert oi.has_relation
        assert oi.relation_id == 0xAB
        assert off == 104


def _element(lid: int, crc: int, sdt: int, attr_flags: int, bitoff_flags: int, offset_info: bytes) -> bytes:
    # LID (u32 LE) + SymbolCrc (u32 LE) + Softdatatype (1B) + AttributeFlags (u16 BE!) +
    # BitoffsetinfoFlags (1B) + offset-info bytes.
    return struct.pack("<II", lid, crc) + bytes([sdt]) + struct.pack(">H", attr_flags) + bytes([bitoff_flags]) + offset_info


class TestVartypeElement:
    def test_scalar_int_std(self) -> None:
        # offsetinfotype = 8 (Std) lives in AttributeFlags bits 12..15 → 0x8000.
        data = _element(5, 0, int(ti.Softdatatype.INT), 0x8000, 0x00, struct.pack("<HH", 4, 20))
        el, off = ti.parse_vartype_element(data, 0)
        assert el.lid == 5
        assert el.softdatatype == int(ti.Softdatatype.INT)
        assert el.offsetinfotype == 8
        assert el.offset_info.opt_addr == 4 and el.offset_info.nonopt_addr == 20
        assert off == 16  # 4+4+1+2+1+4

    def test_bitoffsetinfo_accessors(self) -> None:
        # BitoffsetinfoFlags: 0x70 nonopt bitoffset (>>4), 0x08 classic, 0x07 opt bitoffset.
        data = _element(1, 0, int(ti.Softdatatype.BOOL), 0x8000, 0x58, struct.pack("<HH", 0, 0))  # 0x58 = 0101_1000
        el, _ = ti.parse_vartype_element(data, 0)
        assert el.nonopt_bitoffset == 5  # (0x58 & 0x70) >> 4
        assert el.classic is True  # 0x58 & 0x08
        assert el.opt_bitoffset == 0  # 0x58 & 0x07


class TestVartypeList:
    def test_two_elements_one_block(self) -> None:
        e1 = _element(1, 0, int(ti.Softdatatype.INT), 0x8000, 0, struct.pack("<HH", 0, 0))  # 16 bytes
        e2 = _element(2, 0, int(ti.Softdatatype.REAL), 0x8000, 0, struct.pack("<HH", 2, 4))  # 16 bytes
        block = e1 + e2  # 32 bytes
        # first block: BE-u16 blocklen, then u32-LE FirstId, then the elements; zero terminator.
        data = struct.pack(">H", len(block) + 4) + struct.pack("<I", 1) + block + struct.pack(">H", 0)
        elements, off = ti.parse_vartype_list(data, 0)
        assert [e.lid for e in elements] == [1, 2]
        assert elements[1].softdatatype == int(ti.Softdatatype.REAL)
        assert off == len(data)

    def test_multi_block_returns_all_elements(self) -> None:
        # A real PLC splits a long element list across multiple blocks. Only the
        # first block has the leading FirstId; later blocks are pure elements.
        e1 = _element(1, 0, int(ti.Softdatatype.INT), 0x8000, 0, struct.pack("<HH", 0, 0))  # 16 bytes
        e2 = _element(2, 0, int(ti.Softdatatype.REAL), 0x8000, 0, struct.pack("<HH", 2, 4))  # 16 bytes
        e3 = _element(3, 0, int(ti.Softdatatype.DINT), 0x8000, 0, struct.pack("<HH", 8, 12))  # 16 bytes
        e4 = _element(4, 0, int(ti.Softdatatype.BOOL), 0x8000, 0, struct.pack("<HH", 14, 16))  # 16 bytes
        e5 = _element(5, 0, int(ti.Softdatatype.BYTE), 0x8000, 0, struct.pack("<HH", 15, 17))  # 16 bytes
        # Three non-empty blocks before the zero terminator: (e1,e2), (e3), (e4,e5).
        data = _multiblock_vartype_list_bytes((e1, e2), (e3,), (e4, e5))
        elements, off = ti.parse_vartype_list(data, 0)
        # ALL elements across ALL blocks are returned, in order.
        assert [e.lid for e in elements] == [1, 2, 3, 4, 5]
        assert elements[2].softdatatype == int(ti.Softdatatype.DINT)
        # Cursor lands exactly past the zero terminator (no mid-stream stop).
        assert off == len(data)

    def test_multi_block_offset_feeds_following_field(self) -> None:
        # The bug left the cursor mid-stream on multi-block lists, corrupting the
        # next field. Verify the returned offset cleanly points at trailing data.
        e1 = _element(1, 0, int(ti.Softdatatype.INT), 0x8000, 0, struct.pack("<HH", 0, 0))
        e2 = _element(2, 0, int(ti.Softdatatype.REAL), 0x8000, 0, struct.pack("<HH", 2, 4))
        vt = _multiblock_vartype_list_bytes((e1,), (e2,))
        sentinel = b"\xde\xad\xbe\xef"
        data = vt + sentinel
        elements, off = ti.parse_vartype_list(data, 0)
        assert [e.lid for e in elements] == [1, 2]
        assert data[off:] == sentinel


def _obj_header(relid: int, class_id: int) -> bytes:
    return bytes([0xA1]) + struct.pack(">I", relid) + encode_uint32_vlq(class_id) + encode_uint32_vlq(0) + encode_uint32_vlq(0)


class TestParseObject:
    def test_header_attribute_vartype_varname(self) -> None:
        el = _element(10, 0, int(ti.Softdatatype.INT), 0x8000, 0, struct.pack("<HH", 2, 4))
        body = _obj_header(0x8A0E0001, 2574)
        # Attribute 1502 (TI_TComSize) = UDINT-ish; use a USINT PValue for the test.
        body += bytes([0xA3]) + encode_uint32_vlq(1502) + bytes([0x00, DataType.USINT, 24])
        body += bytes([0xAB]) + _vartype_list_bytes(el)
        body += bytes([0xAC]) + _varname_list_bytes("Speed")
        body += bytes([0xA2])  # TerminatingObject
        obj, off = ti.parse_object(body, 0)
        assert obj.relation_id == 0x8A0E0001
        assert obj.class_id == 2574
        assert obj.attributes[1502] == bytes([24])
        assert [e.lid for e in obj.vartype_list] == [10]
        assert obj.varname_list == ["Speed"]
        assert off == len(body)

    def test_nested_child_object(self) -> None:
        child = _obj_header(0x00000002, 511) + bytes([0xA2])
        parent = _obj_header(0x00000001, 534) + child + bytes([0xA2])
        obj, off = ti.parse_object(parent, 0)
        assert obj.relation_id == 1 and obj.class_id == 534
        assert len(obj.objects) == 1
        assert obj.objects[0].relation_id == 2 and obj.objects[0].class_id == 511
        assert off == len(parent)

    def test_object_list_two_siblings(self) -> None:
        a = _obj_header(1, 511) + bytes([0xA2])
        b = _obj_header(2, 511) + bytes([0xA2])
        objs, off = ti.parse_object_list(a + b, 0)
        assert [o.relation_id for o in objs] == [1, 2]
        assert off == len(a + b)


def _vte(
    lid: int,
    sdt,
    oi: "ti.OffsetInfo",
    attr_flags: int = 0,
    bitoff: int = 0,
    symbol_crc: int = 0,
) -> "ti.VartypeListElement":
    return ti.VartypeListElement(
        lid=lid,
        symbol_crc=symbol_crc,
        softdatatype=int(sdt),
        attribute_flags=attr_flags,
        bitoffsetinfo_flags=bitoff,
        offset_info=oi,
    )


def _root(name: str, relid_db: int, ti_relid: int) -> "ti.Node":
    return ti.Node(node_type=ti.NodeType.ROOT, name=name, access_id=relid_db, relation_id=ti_relid)


class TestTreeBuilder:
    def test_scalar_leaf(self) -> None:
        root = _root("DB1", 0x8A0E0001, 0x100)
        type_obj = ti.PObject(
            relation_id=0x100,
            vartype_list=[_vte(10, ti.Softdatatype.INT, ti.OffsetInfo(code=8, opt_addr=2, nonopt_addr=4))],
            varname_list=["Speed"],
        )
        ti.build_tree([root], [type_obj])
        infos = ti.build_flat_list([root])
        assert len(infos) == 1
        v = infos[0]
        assert v.name == "DB1.Speed"
        assert v.access_sequence == "8A0E0001.A"  # DB relid + LID 0xA
        assert v.softdatatype == int(ti.Softdatatype.INT)
        assert v.opt_address == 2 and v.nonopt_address == 4

    def test_nested_struct_offsets_accumulate(self) -> None:
        root = _root("DB1", 0x8A0E0001, 0x100)
        outer = ti.PObject(
            relation_id=0x100,
            vartype_list=[
                _vte(
                    5,
                    ti.Softdatatype.STRUCT,
                    ti.OffsetInfo(code=12, opt_addr=10, nonopt_addr=100, relation_id=0x200, has_relation=True),
                )
            ],
            varname_list=["Motor"],
        )
        inner = ti.PObject(
            relation_id=0x200,
            vartype_list=[_vte(3, ti.Softdatatype.INT, ti.OffsetInfo(code=8, opt_addr=6, nonopt_addr=8))],
            varname_list=["Rpm"],
        )
        ti.build_tree([root], [outer, inner])
        infos = ti.build_flat_list([root])
        assert len(infos) == 1
        v = infos[0]
        assert v.name == "DB1.Motor.Rpm"
        assert v.access_sequence == "8A0E0001.5.3"
        assert v.opt_address == 16  # 10 (Motor) + 6 (Rpm)
        assert v.nonopt_address == 108

    def test_basic_array_elements(self) -> None:
        root = _root("DB1", 0x8A0E0001, 0x100)
        type_obj = ti.PObject(
            relation_id=0x100,
            vartype_list=[
                _vte(
                    9,
                    ti.Softdatatype.INT,
                    ti.OffsetInfo(code=10, opt_addr=20, nonopt_addr=40, array_element_count=3, array_lower_bound=0, is_1dim=True),
                    symbol_crc=0x12345678,
                )
            ],
            varname_list=["Vals"],
        )
        ti.build_tree([root], [type_obj])
        infos = ti.build_flat_list([root])
        assert [v.name for v in infos] == ["DB1.Vals[0]", "DB1.Vals[1]", "DB1.Vals[2]"]
        assert [v.access_sequence for v in infos] == ["8A0E0001.9.0", "8A0E0001.9.1", "8A0E0001.9.2"]
        assert [v.opt_address for v in infos] == [20, 22, 24]  # base + i*2 (INT stride)
        assert all(v.symbol_crc == 0x12345678 for v in infos)
        assert all(v.array_dimensions == ((0, 3),) for v in infos)

    def test_wstring_array_offsets(self) -> None:
        root = _root("DB41", 0x8A0E0029, 0x100)
        offset_info = ti.OffsetInfo(
            code=10, opt_addr=20, nonopt_addr=106, unspecified1=4, array_element_count=2, array_lower_bound=0, is_1dim=True
        )
        type_obj = ti.PObject(
            relation_id=0x100,
            vartype_list=[_vte(9, ti.Softdatatype.WSTRING, offset_info)],
            varname_list=["WStrArr"],
        )
        ti.build_tree([root], [type_obj])
        assert [v.nonopt_address for v in ti.build_flat_list([root])] == [106, 118]

    def test_struct_array_inserts_extra_one(self) -> None:
        root = _root("DB1", 0x8A0E0001, 0x100)
        outer = ti.PObject(
            relation_id=0x100,
            vartype_list=[
                _vte(
                    7,
                    ti.Softdatatype.STRUCT,
                    ti.OffsetInfo(
                        code=13,
                        opt_addr=0,
                        nonopt_addr=0,
                        array_element_count=2,
                        array_lower_bound=0,
                        nonopt_struct_size=8,
                        opt_struct_size=8,
                        relation_id=0x300,
                        has_relation=True,
                        is_1dim=True,
                    ),
                )
            ],
            varname_list=["Items"],
        )
        item_type = ti.PObject(
            relation_id=0x300,
            attributes={1502: struct.pack(">I", 8)},  # TI_TComSize = 8-byte struct stride
            vartype_list=[_vte(2, ti.Softdatatype.REAL, ti.OffsetInfo(code=8, opt_addr=0, nonopt_addr=0))],
            varname_list=["X"],
        )
        ti.build_tree([root], [outer, item_type])
        infos = ti.build_flat_list([root])
        assert [v.name for v in infos] == ["DB1.Items[0].X", "DB1.Items[1].X"]
        # StructArray inserts a ".1" between the array index id and the member LID.
        assert [v.access_sequence for v in infos] == ["8A0E0001.7.0.1.2", "8A0E0001.7.1.1.2"]
        assert [v.opt_address for v in infos] == [0, 8]  # element stride 8
        assert all(v.array_dimensions == ((0, 2),) for v in infos)

    def test_the_type_list_is_scanned_once_for_an_array_of_structs(self) -> None:
        class CountingList(list[ti.PObject]):
            scans = 0

            def __iter__(self) -> Iterator[ti.PObject]:
                CountingList.scans += 1
                return super().__iter__()

        oi = ti.OffsetInfo(
            code=13, array_element_count=500, opt_struct_size=4, relation_id=0x300, has_relation=True, is_1dim=True
        )
        outer = ti.PObject(relation_id=0x100, vartype_list=[_vte(7, ti.Softdatatype.STRUCT, oi)], varname_list=["Items"])
        item = ti.PObject(
            relation_id=0x300,
            attributes={1502: struct.pack(">I", 4)},
            vartype_list=[_vte(2, ti.Softdatatype.REAL, ti.OffsetInfo(code=8))],
            varname_list=["X"],
        )
        root = _root("DB1", 0x8A0E0001, 0x100)
        ti.build_tree([root], CountingList([outer, item]))
        assert len(ti.build_flat_list([root])) == 500
        assert CountingList.scans == 1

    def test_the_first_type_object_with_a_relation_id_wins(self) -> None:
        def type_obj(name: str) -> ti.PObject:
            return ti.PObject(
                relation_id=0x100, vartype_list=[_vte(10, ti.Softdatatype.INT, ti.OffsetInfo(code=8))], varname_list=[name]
            )

        root = _root("DB1", 0x8A0E0001, 0x100)
        ti.build_tree([root], [type_obj("First"), type_obj("Second")])
        assert [v.name for v in ti.build_flat_list([root])] == ["DB1.First"]


class TestMDimArrays:
    def test_basic_mdim_array_ordering_bounds_and_offsets(self) -> None:
        # ARRAY[1..3, 10..11] of INT — dim0 (fastest, in-memory) has 3 elements, dim1 has 2.
        # The name lists the highest dimension first: [dim1, dim0].
        root = _root("DB1", 0x8A0E0001, 0x100)
        type_obj = ti.PObject(
            relation_id=0x100,
            vartype_list=[
                _vte(
                    9,
                    ti.Softdatatype.INT,
                    ti.OffsetInfo(
                        code=11,
                        opt_addr=20,
                        nonopt_addr=40,
                        array_element_count=6,
                        mdim_element_count=[3, 2, 0, 0, 0, 0],
                        mdim_lower_bounds=[1, 10, 0, 0, 0, 0],
                        is_mdim=True,
                    ),
                )
            ],
            varname_list=["Grid"],
        )
        ti.build_tree([root], [type_obj])
        infos = ti.build_flat_list([root])
        assert [v.name for v in infos] == [
            "DB1.Grid[10,1]",
            "DB1.Grid[10,2]",
            "DB1.Grid[10,3]",
            "DB1.Grid[11,1]",
            "DB1.Grid[11,2]",
            "DB1.Grid[11,3]",
        ]
        assert [v.access_sequence for v in infos] == [
            "8A0E0001.9.0",
            "8A0E0001.9.1",
            "8A0E0001.9.2",
            "8A0E0001.9.3",
            "8A0E0001.9.4",
            "8A0E0001.9.5",
        ]
        assert [v.opt_address for v in infos] == [20, 22, 24, 26, 28, 30]  # base + (n-1)*2
        assert [v.nonopt_address for v in infos] == [40, 42, 44, 46, 48, 50]
        assert all(v.array_dimensions == ((1, 3), (10, 2)) for v in infos)

    def test_bbool_mdim_access_id_aligns_to_byte(self) -> None:
        # ARRAY[0..2, 0..1] of BOOL stored as BBOOL: each row of 3 bits rounds up to a byte,
        # so the access-id of the second row starts at 8, not 3. Offsets stay linear (n-1).
        root = _root("DB1", 0x8A0E0001, 0x100)
        type_obj = ti.PObject(
            relation_id=0x100,
            vartype_list=[
                _vte(
                    7,
                    ti.Softdatatype.BBOOL,
                    ti.OffsetInfo(
                        code=11,
                        opt_addr=0,
                        nonopt_addr=0,
                        array_element_count=6,
                        mdim_element_count=[3, 2, 0, 0, 0, 0],
                        mdim_lower_bounds=[0, 0, 0, 0, 0, 0],
                        is_mdim=True,
                    ),
                )
            ],
            varname_list=["Flags"],
        )
        ti.build_tree([root], [type_obj])
        infos = ti.build_flat_list([root])
        assert [v.name for v in infos] == [
            "DB1.Flags[0,0]",
            "DB1.Flags[0,1]",
            "DB1.Flags[0,2]",
            "DB1.Flags[1,0]",
            "DB1.Flags[1,1]",
            "DB1.Flags[1,2]",
        ]
        assert [v.access_sequence for v in infos] == [
            "8A0E0001.7.0",
            "8A0E0001.7.1",
            "8A0E0001.7.2",
            "8A0E0001.7.8",
            "8A0E0001.7.9",
            "8A0E0001.7.A",
        ]

    def test_struct_mdim_array_inserts_extra_one(self) -> None:
        # ARRAY[0..1, 0..1] of <struct> — StructArray nodes insert ".1" and stride by opt_struct_size.
        root = _root("DB1", 0x8A0E0001, 0x100)
        outer = ti.PObject(
            relation_id=0x100,
            vartype_list=[
                _vte(
                    7,
                    ti.Softdatatype.STRUCT,
                    ti.OffsetInfo(
                        code=14,
                        opt_addr=0,
                        nonopt_addr=0,
                        array_element_count=4,
                        mdim_element_count=[2, 2, 0, 0, 0, 0],
                        mdim_lower_bounds=[0, 0, 0, 0, 0, 0],
                        nonopt_struct_size=8,
                        opt_struct_size=8,
                        relation_id=0x300,
                        has_relation=True,
                        is_mdim=True,
                    ),
                )
            ],
            varname_list=["Cells"],
        )
        item_type = ti.PObject(
            relation_id=0x300,
            attributes={1502: struct.pack(">I", 8)},  # TI_TComSize = 8-byte struct stride
            vartype_list=[_vte(2, ti.Softdatatype.REAL, ti.OffsetInfo(code=8, opt_addr=0, nonopt_addr=0))],
            varname_list=["X"],
        )
        ti.build_tree([root], [outer, item_type])
        infos = ti.build_flat_list([root])
        assert [v.name for v in infos] == [
            "DB1.Cells[0,0].X",
            "DB1.Cells[0,1].X",
            "DB1.Cells[1,0].X",
            "DB1.Cells[1,1].X",
        ]
        assert [v.access_sequence for v in infos] == [
            "8A0E0001.7.0.1.2",
            "8A0E0001.7.1.1.2",
            "8A0E0001.7.2.1.2",
            "8A0E0001.7.3.1.2",
        ]
        assert [v.opt_address for v in infos] == [0, 8, 16, 24]  # (n-1) * opt_struct_size


class TestExtractTypeInfoObjects:
    def test_finds_container_children(self) -> None:
        child1 = _obj_header(0x100, 511) + bytes([0xA2])
        child2 = _obj_header(0x200, 511) + bytes([0xA2])
        container = _obj_header(0x537, ti.CLASS_OMS_TYPE_INFO_CONTAINER) + child1 + child2 + bytes([0xA2])
        response = bytes([0x00]) + container  # leading return-value VLQ + the container object
        objs = ti.extract_type_info_objects(response)
        assert [o.relation_id for o in objs] == [0x100, 0x200]

    def test_no_container_returns_empty(self) -> None:
        response = bytes([0x00]) + _obj_header(1, 999) + bytes([0xA2])
        assert ti.extract_type_info_objects(response) == []

    def test_skips_preamble_before_first_object(self) -> None:
        # Real EXPLORE(537) responses carry several preamble bytes between the return-value
        # and the first StartOfObject (0xA1) — the parser must skip to it.
        child = _obj_header(0x100, 511) + bytes([0xA2])
        container = _obj_header(0x219, ti.CLASS_OMS_TYPE_INFO_CONTAINER) + child + bytes([0xA2])
        response = bytes([0x00, 0x00, 0x00, 0x00, 0xC9, 0x4F]) + container  # 6-byte preamble
        objs = ti.extract_type_info_objects(response)
        assert [o.relation_id for o in objs] == [0x100]


class TestCapturedSystemTypes:
    """EXPLORE of the OMS type-info container from an S7-1500 (6ES7 512-1CK01-0AB0, FW V2.9).

    Cut to the type objects of two DBs: 0x92000053 is ``DB_SysTypeArrays`` (DB83, optimized
    arrays of system types) and 0x92000054 is ``DB_SysTypes_Std`` (DB84, standard access).
    The bytes around the container's children are unchanged; its other 453 children are
    left out. A raw ``db_read`` of DB84 on that PLC matched every non-optimized offset
    derived here.
    """

    REPLY = bytes.fromhex(
        "00000000c98276a10000021984163000a38169001500a192000053837f2000a38169001500a38308000c80000003a383"
        "14000400a384110005c0cbc0eae9d8cee96ca38b5e00042aa38b5f000801a384630017000006068c070004008c080004"
        "008c090004811400a3831a00058cba98af98aec9cf00a3831c000b0001a3831d000400ab00e40200008009000000303e"
        "606b95aac000000000001c0000000000000000000000030000000a000000a285a75fd0aac00000000000220000000600"
        "000000000000020000000b0000009334bbd0a0aac00000000000260000000a00000000000000020000000c0000004c7b"
        "0dbeabaac00000000000040000000e00000000000000020000000d000000654610e181aac000000000000c0000001600"
        "000001000000020000000e00000015d0b1b3c8aac000000000002a0000001e00000000000000030000000f00000017f1"
        "a720c9aac00000000000140000002200000000000000020000000000ac003d05614877496f0006614462416e79000661"
        "4f62416e79000861436f6e6e5249640009614576656e74416e7900076155614d61736b00066155614c656e000000a2a1"
        "92000054837f2000a38169001500a38308000c80000003a38314000400a3841100058ca999d0e193d788f1a38b5e0004"
        "32a38b5f000801a384630017000006068c070004328c080004008c0900040400a3831a00058cba98afa98eacd410a383"
        "1c000b0001a3831d000400ab00d4020000800900000059f3a8ae018ac008000000000a0000005173a58f958ac0080200"
        "02000b000000c245c910028ac008040004000c0000006218e76bc88ac008050005000d000000abaae6c8a08ac0080600"
        "06000e00000036e497ccab8ac008080008000f000000c9fc84bb028ac0080c000c00100000003fcbc1a0818ac0080e00"
        "0e0011000000068a3e4dd08ac0081200120012000000c7ccfeb2028ac0081400140013000000303e606b95aac0080000"
        "00001600000016000000000000000300000014000000cc75b319028ac0081c001c000070150000004c7b0dbeabaac008"
        "000000001e0000001e0000000000000002000000160000009334bbd0a0aac00800000000260000002600000000000000"
        "020000001700000015d0b1b3c8aac008000000002a0000002a000000000000000300000018000000a9a972ffc98ac008"
        "2e002e000000ac00730262300005764877496f0002633000077655614d61736b0006764f62416e79000876436f6e6e52"
        "4964000263310009764576656e74416e790006764462416e79000263320005614877496f00026333000861436f6e6e52"
        "49640006614f62416e7900076155614d61736b00067655614c656e000000a2a200000000"
    )

    def test_standard_access_offsets_match_db_read(self) -> None:
        root = _root("DB_SysTypes_Std", 0x8A0E0054, 0x92000054)
        ti.build_tree([root], ti.extract_type_info_objects(self.REPLY))
        infos = ti.build_flat_list([root])
        assert {v.name: (v.softdatatype, v.nonopt_address, v.nonopt_bitoffset, v.access_sequence) for v in infos} == {
            "DB_SysTypes_Std.b0": (ti.Softdatatype.BOOL, 0, 0, "8A0E0054.9"),
            "DB_SysTypes_Std.vHwIo": (ti.Softdatatype.HW_IO, 2, 0, "8A0E0054.A"),
            "DB_SysTypes_Std.c0": (ti.Softdatatype.BYTE, 4, 0, "8A0E0054.B"),
            "DB_SysTypes_Std.vUaMask": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 5, 0, "8A0E0054.C"),
            "DB_SysTypes_Std.vObAny": (ti.Softdatatype.OB_ANY, 6, 0, "8A0E0054.D"),
            "DB_SysTypes_Std.vConnRId": (ti.Softdatatype.CONN_R_ID, 8, 0, "8A0E0054.E"),
            "DB_SysTypes_Std.c1": (ti.Softdatatype.BYTE, 12, 0, "8A0E0054.F"),
            "DB_SysTypes_Std.vEventAny": (ti.Softdatatype.EVENT_ANY, 14, 0, "8A0E0054.10"),
            "DB_SysTypes_Std.vDbAny": (ti.Softdatatype.DB_ANY, 18, 0, "8A0E0054.11"),
            "DB_SysTypes_Std.c2": (ti.Softdatatype.BYTE, 20, 0, "8A0E0054.12"),
            "DB_SysTypes_Std.aHwIo[0]": (ti.Softdatatype.HW_IO, 22, 0, "8A0E0054.13.0"),
            "DB_SysTypes_Std.aHwIo[1]": (ti.Softdatatype.HW_IO, 24, 0, "8A0E0054.13.1"),
            "DB_SysTypes_Std.aHwIo[2]": (ti.Softdatatype.HW_IO, 26, 0, "8A0E0054.13.2"),
            "DB_SysTypes_Std.c3": (ti.Softdatatype.BYTE, 28, 0, "8A0E0054.14"),
            "DB_SysTypes_Std.aConnRId[0]": (ti.Softdatatype.CONN_R_ID, 30, 0, "8A0E0054.15.0"),
            "DB_SysTypes_Std.aConnRId[1]": (ti.Softdatatype.CONN_R_ID, 34, 0, "8A0E0054.15.1"),
            "DB_SysTypes_Std.aObAny[0]": (ti.Softdatatype.OB_ANY, 38, 0, "8A0E0054.16.0"),
            "DB_SysTypes_Std.aObAny[1]": (ti.Softdatatype.OB_ANY, 40, 0, "8A0E0054.16.1"),
            "DB_SysTypes_Std.aUaMask[0]": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 42, 0, "8A0E0054.17.0"),
            "DB_SysTypes_Std.aUaMask[1]": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 43, 0, "8A0E0054.17.1"),
            "DB_SysTypes_Std.aUaMask[2]": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 44, 0, "8A0E0054.17.2"),
            "DB_SysTypes_Std.vUaLen": (ti.Softdatatype.OPC_UA_BYTESTRINGACTUALLENGTH, 46, 0, "8A0E0054.18"),
        }

    def test_optimized_arrays_step_by_element_size(self) -> None:
        root = _root("DB_SysTypeArrays", 0x8A0E0053, 0x92000053)
        ti.build_tree([root], ti.extract_type_info_objects(self.REPLY))
        infos = ti.build_flat_list([root])
        assert {v.name: (v.softdatatype, v.opt_address, v.access_sequence, v.array_dimensions) for v in infos} == {
            "DB_SysTypeArrays.aHwIo[0]": (ti.Softdatatype.HW_IO, 28, "8A0E0053.9.0", ((0, 3),)),
            "DB_SysTypeArrays.aHwIo[1]": (ti.Softdatatype.HW_IO, 30, "8A0E0053.9.1", ((0, 3),)),
            "DB_SysTypeArrays.aHwIo[2]": (ti.Softdatatype.HW_IO, 32, "8A0E0053.9.2", ((0, 3),)),
            "DB_SysTypeArrays.aDbAny[0]": (ti.Softdatatype.DB_ANY, 34, "8A0E0053.A.0", ((0, 2),)),
            "DB_SysTypeArrays.aDbAny[1]": (ti.Softdatatype.DB_ANY, 36, "8A0E0053.A.1", ((0, 2),)),
            "DB_SysTypeArrays.aObAny[0]": (ti.Softdatatype.OB_ANY, 38, "8A0E0053.B.0", ((0, 2),)),
            "DB_SysTypeArrays.aObAny[1]": (ti.Softdatatype.OB_ANY, 40, "8A0E0053.B.1", ((0, 2),)),
            "DB_SysTypeArrays.aConnRId[0]": (ti.Softdatatype.CONN_R_ID, 4, "8A0E0053.C.0", ((0, 2),)),
            "DB_SysTypeArrays.aConnRId[1]": (ti.Softdatatype.CONN_R_ID, 8, "8A0E0053.C.1", ((0, 2),)),
            "DB_SysTypeArrays.aEventAny[1]": (ti.Softdatatype.EVENT_ANY, 12, "8A0E0053.D.0", ((1, 2),)),
            "DB_SysTypeArrays.aEventAny[2]": (ti.Softdatatype.EVENT_ANY, 16, "8A0E0053.D.1", ((1, 2),)),
            "DB_SysTypeArrays.aUaMask[0]": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 42, "8A0E0053.E.0", ((0, 3),)),
            "DB_SysTypeArrays.aUaMask[1]": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 43, "8A0E0053.E.1", ((0, 3),)),
            "DB_SysTypeArrays.aUaMask[2]": (ti.Softdatatype.OPC_UA_LOCALIZEDTEXTENCODINGMASK, 44, "8A0E0053.E.2", ((0, 3),)),
            "DB_SysTypeArrays.aUaLen[0]": (ti.Softdatatype.OPC_UA_BYTESTRINGACTUALLENGTH, 20, "8A0E0053.F.0", ((0, 2),)),
            "DB_SysTypeArrays.aUaLen[1]": (ti.Softdatatype.OPC_UA_BYTESTRINGACTUALLENGTH, 24, "8A0E0053.F.1", ((0, 2),)),
        }


class TestCapturedStructArrays:
    """EXPLORE of the OMS type-info container from an S7-1500 (6ES7 512-1CK01-0AB0, FW V2.9).

    Cut to the type objects of the arrays of structs in two optimized DBs of s7-ground-truth:
    0x92000069 is ``GT_Array_Opt`` (DB105) with ``FlagArr : Array[0..2] of Struct { Flag : Bool }``,
    ``FlagWordArr : Array[0..2] of Struct { Flag : Bool; Code : Word }`` and
    ``FlagMatrix : Array[0..1, 0..2] of Struct { Flag : Bool; Tag : Byte }``; 0x9200006B is ``GT_Struct_Opt``
    (DB107) with ``Strided``, a UDT (0x9100000F) of ``Flags : Array[0..2] of Struct { Flag : Bool }``,
    ``Grid : Array[0..1, 0..2] of Struct { Flag : Bool }`` and ``After : Int``. A struct of one Bool takes
    one byte in an optimized array (``opt_struct_size`` 1) but has a TI_TComSize of 2. The bytes around the
    container's children are unchanged; its other children, the types of the DBs' other members, are left out.
    """

    REPLY = bytes.fromhex(
        "00000000c98176a10000021984163000a38169001500a192040069837f2000a38169001500a38308000c80000003a383"
        "14000400a384110005fff9c98c9583e0aca8a38b5e000402a38b5f000800a384630017000006068c070004028c080004"
        "028c0900040200a3831a00058cbbc3d4eeceb6e118a3831c000b0001a3831d000400ab002402000080090000006ed25d"
        "87281a8000000000000a0000001cb1806c021a8000010001000000ac000b04466c61670003546167000000a2a1910200"
        "0f837f2000a38169001500a38308000c80000003a38314000400a384110005a5e1ec9fcfa287ca99a38b5e000402a38b"
        "5f000800a384630017000006068c070004028c080004018c0900040100a3831a00058cbbc3d2a2e7d7d0d8a3831c000b"
        "0001a3831d000400ab001402000080090000006ed25d87281a8000000000000000ac000604466c6167000000a2a19101"
        "000f837f2000a38169001500a38308000c80000003a38314000400a384110005a5e1ec9fcfa287ca99a38b5e000402a3"
        "8b5f000800a384630017000006068c070004028c080004018c0900040100a3831a00058cbbc3d2a2e7d7d0d8a3831c00"
        "0b0001a3831d000400ab001402000080090000006ed25d87281a8000000000000000ac000604466c6167000000a2a192"
        "020069837f2000a38169001500a38308000c80000003a38314000400a384110005fff9c98c9583e0aca8a38b5e000402"
        "a38b5f000800a384630017000006068c070004028c080004018c0900040100a3831a00058cbbc3d4eeceb6e118a3831c"
        "000b0001a3831d000400ab001402000080090000006ed25d87281a8000000000000000ac000604466c6167000000a2a1"
        "92030069837f2000a38169001500a38308000c80000003a38314000400a384110005fff9c98c9583e0aca8a38b5e0004"
        "04a38b5f000800a384630017000006068c070004048c080004048c0900040400a3831a00058cbbc3d4eeceb6e118a383"
        "1c000b0001a3831d000400ab002402000080090000006ed25d87281a8000000002000a00000099b544ff041a80000200"
        "00000000ac000c04466c61670004436f6465000000a2a19100000f837f2000a38169001500a38308000c80000003a383"
        "14000400a384110005a5e1ec9fcfa287ca99a38b5e000414a38b5f000800a384630017000006068c070004148c080004"
        "0c8c0900040c00a3831a00058cbbc3d2a2e7d7d0d8a3831c000b0001a3831d000400ab00bc02000080090000009ece33"
        "d6116a8000000000000200000000000000000000000300000002000000010000000f00019118223a3144593a31a46a3a"
        "31000000000a000000c4c4711f117a800000000000050000000600000000000000060000000000000000000000000000"
        "0000000000000000000000000003000000020000000000000000000000000000000000000002000000010000000f0002"
        "91381c3a31b0593a31106b3a31000000000b0000002941c5f2051a8000120000000000ac001405466c61677300044772"
        "696400054166746572000000a2a192000069837f2000a38169001500a38308000c80000003a38314000400a384110005"
        "fff9c98c9583e0aca8a38b5e00048150a38b5f000801a384630017000006068c070004008c080004008c090004825c00"
        "a3831a00058cbbc3d4eeceb6e118a3831c000b0001a3831d000400ab00b402000080090000009c2c54ad05aac0000000"
        "0000600000000000000000000000050000000a00000036fc7f5804aac000000000006a0000000a000000050000000300"
        "00000b0000005f9473cb08aac000000000000400000010000000feffffff050000000c0000001365a23e07bac0000000"
        "000018000000240000000000000006000000010000000100000000000000000000000000000000000000030000000200"
        "00000000000000000000000000000000000000d00d000000ac85008534bac00000000000940000003c00000000000000"
        "080000000000000000000000000000000000000000000000000000000200000002000000020000000000000000000000"
        "000000000e000000a1f8002502aac000000000009c0000004400000000000000040000000f0000002a000e4403aac000"
        "00000000a00000004800000000000000040000001000000084548fce13aac00008000a00a40000004c00000001000000"
        "0300000011000000314d1a983eaac00004000c00700000006a000000000000000200000000b81200000032d572440baa"
        "c000000000003000000082000000000000000200000013000000b508be1811dac00000000000380000008a0000000000"
        "000002000000080000000800000069000192582d3a31000000000000000000000000140000008293c9ea11dac0000000"
        "0000480000009a00000001000000020000000a0000000c0000000d00009158293a31e4673a31f07c3a31000000001500"
        "00004ebe6a7828aac00000000000c2000000ae000000000000000a00000000c81600000099e7dd4128bac00000000000"
        "d2000000b000000000000000060000000000000000000000000000000000000000000000000000000300000002000000"
        "00000000000000000000000000000000170000000fb3d18311dac00000000000e2000000b20000000000000003000000"
        "020000000100000069000292382c3a31000000000000000000000000180000006d8d54e211dac0000000000088000000"
        "b80000000000000003000000040000000400000069000392982e3a31000000000000000000000000006c190000004dd2"
        "9bcd11eac00000000000e5000000c4000000000000000600000000000000000000000000000000000000000000000000"
        "0000030000000200000000000000000000000000000000000000020000000200000069000492081b3a31000000000000"
        "0000000000000000ac00a506496e744172720007576f726441727200075265616c417272000a44496e744d6174726978"
        "00075553496e743344000742797465417272000743686172417272000653747241727200075753747241727200075469"
        "6d65417272000953747275637441727200065564744172720007426f6f6c417272000a426f6f6c4d6174726978000746"
        "6c6167417272000b466c6167576f7264417272000a466c61674d6174726978000000a2a19200006b837f2000a3816900"
        "1500a38308000c80000003a38314000400a384110005b6c4cebc95d6f1bb67a38b5e000478a38b5f000801a384630017"
        "000006068c070004008c080004008c090004816400a3831a00058cbbc3d4f0829ecae0a3831c000b0001a3831d000400"
        "ab00c402000080090000003503bdaf11cac0000000000004000000000000006b000192387a3a31000000000000000000"
        "0000000a0000008f8ca5d611cac000000000001c000000160000000d00009158293a31f07c3a3100000000000000000b"
        "0000006857faad11cac0000000000028000000200000000e00009148563a311c7d3a3100000000000000000c0000006f"
        "b4c83611cac000000000005c000000500000006b000492b8663a310000000000000000000000000d0000003f42938a28"
        "8ac0007c006200002c0e0000009f3b91a511cac0000000000070000000640000000f000091e8593a31a87d3a31000000"
        "00000000000000ac0030054f757465720005506f696e74000653616d706c6500054d6978656400084c617374466c6167"
        "000753747269646564000000a2a200000000"
    )

    # The data bytes of a whole read of each member on that PLC (after the packed-struct header), and the
    # member's opt_addr in its DB's type object: where each element sits in the packed data.
    WHOLE_READS = {
        "GT_Array_Opt.FlagArr": (226, bytes.fromhex("010001")),
        "GT_Array_Opt.FlagMatrix": (229, bytes.fromhex("011101120013002100220023")),
        "GT_Struct_Opt.Strided": (112, bytes.fromhex("7777010001010100000000")),
    }

    def test_optimized_struct_array_elements_are_opt_struct_size_apart(self) -> None:
        roots = [_root("GT_Array_Opt", 0x8A0E0069, 0x92000069), _root("GT_Struct_Opt", 0x8A0E006B, 0x9200006B)]
        ti.build_tree(roots, ti.extract_type_info_objects(self.REPLY))
        infos = {
            v.name: v for v in ti.build_flat_list(roots) if v.name.startswith(("GT_Array_Opt.Flag", "GT_Struct_Opt.Strided."))
        }
        assert {name: v.opt_address for name, v in infos.items()} == {
            "GT_Array_Opt.FlagArr[0].Flag": 226,
            "GT_Array_Opt.FlagArr[1].Flag": 227,
            "GT_Array_Opt.FlagArr[2].Flag": 228,
            "GT_Array_Opt.FlagWordArr[0].Flag": 138,
            "GT_Array_Opt.FlagWordArr[0].Code": 136,
            "GT_Array_Opt.FlagWordArr[1].Flag": 142,
            "GT_Array_Opt.FlagWordArr[1].Code": 140,
            "GT_Array_Opt.FlagWordArr[2].Flag": 146,
            "GT_Array_Opt.FlagWordArr[2].Code": 144,
            "GT_Array_Opt.FlagMatrix[0,0].Flag": 229,
            "GT_Array_Opt.FlagMatrix[0,0].Tag": 230,
            "GT_Array_Opt.FlagMatrix[0,1].Flag": 231,
            "GT_Array_Opt.FlagMatrix[0,1].Tag": 232,
            "GT_Array_Opt.FlagMatrix[0,2].Flag": 233,
            "GT_Array_Opt.FlagMatrix[0,2].Tag": 234,
            "GT_Array_Opt.FlagMatrix[1,0].Flag": 235,
            "GT_Array_Opt.FlagMatrix[1,0].Tag": 236,
            "GT_Array_Opt.FlagMatrix[1,1].Flag": 237,
            "GT_Array_Opt.FlagMatrix[1,1].Tag": 238,
            "GT_Array_Opt.FlagMatrix[1,2].Flag": 239,
            "GT_Array_Opt.FlagMatrix[1,2].Tag": 240,
            "GT_Struct_Opt.Strided.Flags[0].Flag": 114,
            "GT_Struct_Opt.Strided.Flags[1].Flag": 115,
            "GT_Struct_Opt.Strided.Flags[2].Flag": 116,
            "GT_Struct_Opt.Strided.Grid[0,0].Flag": 117,
            "GT_Struct_Opt.Strided.Grid[0,1].Flag": 118,
            "GT_Struct_Opt.Strided.Grid[0,2].Flag": 119,
            "GT_Struct_Opt.Strided.Grid[1,0].Flag": 120,
            "GT_Struct_Opt.Strided.Grid[1,1].Flag": 121,
            "GT_Struct_Opt.Strided.Grid[1,2].Flag": 122,
            "GT_Struct_Opt.Strided.After": 112,
        }
        values = {}
        for name, v in infos.items():
            member = next((m for m in self.WHOLE_READS if name.startswith(m)), None)
            if member is not None:
                base, data = self.WHOLE_READS[member]
                size = 2 if v.softdatatype == ti.Softdatatype.INT else 1
                values[name] = int.from_bytes(data[v.opt_address - base : v.opt_address - base + size], "big")
        assert values == {
            "GT_Array_Opt.FlagArr[0].Flag": 1,
            "GT_Array_Opt.FlagArr[1].Flag": 0,
            "GT_Array_Opt.FlagArr[2].Flag": 1,
            "GT_Array_Opt.FlagMatrix[0,0].Flag": 1,
            "GT_Array_Opt.FlagMatrix[0,0].Tag": 0x11,
            "GT_Array_Opt.FlagMatrix[0,1].Flag": 1,
            "GT_Array_Opt.FlagMatrix[0,1].Tag": 0x12,
            "GT_Array_Opt.FlagMatrix[0,2].Flag": 0,
            "GT_Array_Opt.FlagMatrix[0,2].Tag": 0x13,
            "GT_Array_Opt.FlagMatrix[1,0].Flag": 0,
            "GT_Array_Opt.FlagMatrix[1,0].Tag": 0x21,
            "GT_Array_Opt.FlagMatrix[1,1].Flag": 0,
            "GT_Array_Opt.FlagMatrix[1,1].Tag": 0x22,
            "GT_Array_Opt.FlagMatrix[1,2].Flag": 0,
            "GT_Array_Opt.FlagMatrix[1,2].Tag": 0x23,
            "GT_Struct_Opt.Strided.Flags[0].Flag": 1,
            "GT_Struct_Opt.Strided.Flags[1].Flag": 0,
            "GT_Struct_Opt.Strided.Flags[2].Flag": 1,
            "GT_Struct_Opt.Strided.Grid[0,0].Flag": 1,
            "GT_Struct_Opt.Strided.Grid[0,1].Flag": 1,
            "GT_Struct_Opt.Strided.Grid[0,2].Flag": 0,
            "GT_Struct_Opt.Strided.Grid[1,0].Flag": 0,
            "GT_Struct_Opt.Strided.Grid[1,1].Flag": 0,
            "GT_Struct_Opt.Strided.Grid[1,2].Flag": 0,
            "GT_Struct_Opt.Strided.After": 0x7777,
        }


class TestCapturedBoolArray:
    """The type info of ``DB_AllTypes_Std`` (DB41, standard access) from an S7-1500 (FW V2.9).

    See tests/fixtures/s7_1500_db_alltypes_std.py for the capture.
    """

    def test_bool_arrays_match_tia_offsets(self) -> None:
        root = _root("DB_AllTypes_Std", 0x8A0E0029, 0x92000029)
        ti.build_tree([root], ti.extract_type_info_objects(alltypes_std.EXPLORE_TYPE_INFO))
        infos = {v.name.removeprefix("DB_AllTypes_Std."): v for v in ti.build_flat_list([root])}
        tia = alltypes_std.TIA
        assert {
            name: (f"{infos[name].nonopt_address}.{infos[name].nonopt_bitoffset}", infos[name].access_sequence[9:])
            for name in tia
        } == {name: (offset, access) for name, (offset, _, access) in tia.items()}
        raw, raw_offset = alltypes_std.RAW, alltypes_std.RAW_OFFSET
        assert {
            name: bool((raw[infos[name].nonopt_address - raw_offset] >> infos[name].nonopt_bitoffset) & 1)
            for name, (_, value, _) in tia.items()
            if value is not None
        } == {name: value for name, (_, value, _) in tia.items() if value is not None}


class TestCapturedTopLevelBools:
    """A DB of type IEC_TIMER, captured from an S7-1500 (6ES7 512-1CK01-0AB0, FW V2.9) while it ran.

    ``GT_Timer_Opt`` is s7-ground-truth's optimized IEC_TIMER DB (DB115 on that PLC, access area
    0x8A0E0073). A cycle OB runs it as a TON with PT = 3250 ms and IN := ``GT_Timer_Ctrl.Start``; the
    capture set and cleared that Bool to take the timer through its states. Its type object 0x0200401F
    has the members ST, PT, ET (TIME) and RU, IN, Q (BOOL) as top-level (POffsetInfoType 8) records.
    The three Bools share optimized byte 20; their BitoffsetinfoFlags are 0x00, 0x11 and 0x22, and the
    low bits of their AttributeFlags are 1, 0 and 1, as they are for ST, PT and ET.

    ``REPLY`` is the reply body to an EXPLORE of the OMS type-info container, cut to that type
    object; the bytes around the container's child are unchanged, its other 503 children are left
    out. ``IMAGE`` is, per state, the DB in its optimized layout: the last 24 bytes of a read of the
    whole DB (``read_symbolic(0x8A0E0073, [])``), with TIME values little-endian. ``BY_NAME`` is, per
    state, PT, RU, IN and Q read by name. They were read just before and just after the whole-DB read
    and gave the same values both times, so the image and the names belong to the same state.
    """

    REPLY = bytes.fromhex(
        "00000000c9817ca10000021984163000a38169001500a10200401f837f2000a38169001500a38308000c80000003a383"
        "14000400a38411000588f0ed85b6c9d4a21ca38b5e000410a38b5f000801a384630017000006068c070004008c080004"
        "008c0900041800a3831a000500a3831c000b0001a3831d000400ab00640200008009000000275d73c90b808100080000"
        "000a000000e09c3b300b8a80000c0004000b00000013cf8c730b8e8100100008000c000000709d275f0180810014000c"
        "000d000000bd0e31fc018a801114000c000e0000002bb8a813018e812214000c000000ac001702535400025054000245"
        "54000252550002494e000151000000a2a200000000"
    )
    IMAGE = {
        "idle": bytes.fromhex("1f00000200000000c0cd55a3b20c00000000000000000000"),
        "timing": bytes.fromhex("1f00000200000000f51756a3b20c00002a00000003000000"),
        "done": bytes.fromhex("1f00000200000000f51756a3b20c0000b20c000006000000"),
    }
    BY_NAME = {
        "idle": {"PT": 3250, "RU": False, "IN": False, "Q": False},
        "timing": {"PT": 3250, "RU": True, "IN": True, "Q": False},
        "done": {"PT": 3250, "RU": False, "IN": True, "Q": True},
    }

    def test_bool_bits_match_the_values_read_by_name_and_the_flags(self) -> None:
        root = _root("GT_Timer_Opt", 0x8A0E0073, 0x0200401F)
        ti.build_tree([root], ti.extract_type_info_objects(self.REPLY))
        infos = {v.name.removeprefix("GT_Timer_Opt."): v for v in ti.build_flat_list([root])}
        assert {
            state: {
                "PT": int.from_bytes(image[infos["PT"].opt_address :][:4], "little"),
                **{m: bool((image[infos[m].opt_address] >> infos[m].opt_bitoffset) & 1) for m in ("RU", "IN", "Q")},
            }
            for state, image in self.IMAGE.items()
        } == self.BY_NAME
        # Standard access follows BitoffsetinfoFlags 0x00, 0x11 and 0x22, not the AttributeFlags' low bits (1, 0, 1).
        assert {m: (infos[m].nonopt_address, infos[m].nonopt_bitoffset) for m in ("RU", "IN", "Q")} == {
            "RU": (12, 0),
            "IN": (12, 1),
            "Q": (12, 2),
        }


class TestCapturedStructBools:
    """The struct ``Flags`` of a standard DB, captured from an S7-1500 (6ES7 512-1CK01-0AB0, FW V2.9).

    ``GT_Struct_Std`` is s7-ground-truth's standard-access struct DB (DB108 on that PLC, access area
    0x8A0E006C). Its member ``Flags`` sits at byte 100 and holds the Bools F0..F9. Their records in the
    struct's type object 0x9205006C are struct members (POffsetInfoType 1) with AttributeFlags 0x1A80 to
    0x1A87, then 0x1A80 and 0x1A81, and BitoffsetinfoFlags 0x00: unlike a top-level member, a struct
    member carries its bit in the low bits of the AttributeFlags.

    ``REPLY`` is the reply body to an EXPLORE of the OMS type-info container, cut to that type object; the
    bytes around the container's child are unchanged, its other 504 children are left out. The tree is
    rooted at the struct's type object, so its offsets count from ``Flags``. ``IMAGE`` is bytes 100 and
    101 of the DB (``db_read``), and ``BY_NAME`` the Bools read by name, both at their start values.
    """

    REPLY = bytes.fromhex(
        "00000000c98178a10000021984163000a38169001500a19205006c837f2000a38169001500a38308000c80000003a383"
        "14000400a3841100059ff9dbb69efca0dcc2a38b5e000402a38b5f000800a384630017000006068c070004028c080004"
        "0a8c0900040a00a3831a00058cbca6b1e88fa7aa74a3831c000b0001a3831d000400ab00a40200008009000000ff24cc"
        "8b011a8000000000000a000000f49d8120011a8100000001000b000000faadfb29011a8200000002000c000000f114b6"
        "82011a8300000003000d000000e6cd0f3b011a8400000004000e000000ed744290011a8500000005000f000000e34438"
        "99011a86000000060010000000e8fd7532011a87000000070011000000de0de71e011a80000100080012000000d5b4aa"
        "b5011a8100010009000000ac002802463000024631000246320002463300024634000246350002463600024637000246"
        "3800024639000000a2a200000000"
    )
    IMAGE = bytes.fromhex("b902")
    BY_NAME = {
        "F0": True,
        "F1": False,
        "F2": False,
        "F3": True,
        "F4": True,
        "F5": True,
        "F6": False,
        "F7": True,
        "F8": False,
        "F9": True,
    }

    def test_standard_bits_match_the_values_read_by_name(self) -> None:
        root = _root("Flags", 0x8A0E006C, 0x9205006C)
        ti.build_tree([root], ti.extract_type_info_objects(self.REPLY))
        infos = {v.name.removeprefix("Flags."): v for v in ti.build_flat_list([root])}
        assert {
            name: bool((self.IMAGE[info.nonopt_address] >> info.nonopt_bitoffset) & 1) for name, info in infos.items()
        } == self.BY_NAME


class TestCapturedStandardBools:
    """Eight top-level Bools in one byte of a standard DB, captured from an S7-1500 (6ES7 512-1CK01-0AB0, FW V2.9).

    ``Read_only`` is s7-ground-truth's DB1 (access area 0x8A0E0001, type object 0x92000001). Its Bools
    bool0..bool7 sit at bits 0..7 of byte 36 in both layouts, as s7-ground-truth expects. Their records are
    top-level (POffsetInfoType 8) with AttributeFlags 0x8AC0 and BitoffsetinfoFlags 0x08, 0x19, .. 0x7F: the
    classic flag, the standard-access bit in bits 4..6 and the optimized bit in bits 0..2.

    ``REPLY`` is the reply body to an EXPLORE of the OMS type-info container, cut to that type object; the
    bytes around the container's child are unchanged, its other children are left out.
    """

    REPLY = bytes.fromhex(
        "00000000c98172a10000021984163000a38169001500a192000001837f2000a38169001500a38308000c80000003a383"
        "14000400a384110005859885f5dfdbfe9406a38b5e000426a38b5f000801a384630017000006068c070004268c080004"
        "008c0900040400a3831a00058cbbdd81b8afbe9a08a3831c000b0001a3831d000400ab00e40200008009000000e50059"
        "fb058ac008000000000a000000eb3023f2058ac008020002000b000000e2768f64088ac008040004000c000000ec46f5"
        "6d088ac008080008000d00000037650e06028ac0080c000c000e0000003955740f028ac0080d000d000f0000001e005b"
        "5c048ac0080e000e001000000010302155048ac0081000100011000000746f2e37068ac00812001200120000007a5f54"
        "3e068ac0081600160013000000a592fce0078ac0081a001a0014000000aba286e9078ac0081e001e0015000000f922c6"
        "97038ac0082200220016000000f712bc9e038ac008230023000080170000004a661457018ac008240024001800000041"
        "df59fc018ac01924002400190000004fef23f5018ac02a240024001a00000044566e5e018ac03b240024001b00000053"
        "8fd7e7018ac04c240024001c00000058369a4c018ac05d240024001d0000005606e045018ac06e240024001e0000005d"
        "bfadee018ac07f240024000000ac009c04696e74310004696e74320006666c6f6174310006666c6f6174320005627974"
        "6531000562797465320005776f7264310005776f726432000664776f726431000664776f726432000564696e74310005"
        "64696e743200056368617231000563686172320005626f6f6c300005626f6f6c310005626f6f6c320005626f6f6c3300"
        "05626f6f6c340005626f6f6c350005626f6f6c360005626f6f6c37000000a2a200000000"
    )

    def test_both_layouts_put_the_bools_at_their_bits(self) -> None:
        root = _root("Read_only", 0x8A0E0001, 0x92000001)
        ti.build_tree([root], ti.extract_type_info_objects(self.REPLY))
        infos = {v.name.removeprefix("Read_only."): v for v in ti.build_flat_list([root])}
        assert {
            name: (infos[name].opt_address, infos[name].opt_bitoffset, infos[name].nonopt_address, infos[name].nonopt_bitoffset)
            for name in (f"bool{bit}" for bit in range(8))
        } == {f"bool{bit}": (36, bit, 36, bit) for bit in range(8)}


def _array(count: int, lower: int = 0, **fields: Any) -> "ti.OffsetInfo":
    fields.setdefault("code", 10)
    return ti.OffsetInfo(array_lower_bound=lower, array_element_count=count, is_1dim=True, **fields)


def _mdim(counts: list[int], lowers: list[int], **fields: Any) -> "ti.OffsetInfo":
    return ti.OffsetInfo(
        code=11,
        array_element_count=math.prod(counts),
        mdim_element_count=counts + [0] * (6 - len(counts)),
        mdim_lower_bounds=lowers + [0] * (6 - len(lowers)),
        is_mdim=True,
        **fields,
    )


def _struct(relation_id: int, **fields: Any) -> "ti.OffsetInfo":
    fields.setdefault("code", 12)
    return ti.OffsetInfo(relation_id=relation_id, has_relation=True, **fields)


def _type(relation_id: int, members: dict[str, "ti.VartypeListElement"], size: int = 0) -> "ti.PObject":
    return ti.PObject(
        relation_id=relation_id,
        attributes={1502: struct.pack(">I", size)} if size else {},
        vartype_list=list(members.values()),
        varname_list=list(members),
    )


def _program() -> tuple[list["ti.Node"], list["ti.PObject"]]:
    """A synthetic DB: a scalar, 1-dim and 2-dim arrays, a Bool matrix, an array of structs, nesting and a dotted name."""
    sdt = ti.Softdatatype
    motor = _type(
        0x300,
        {
            "On": _vte(1, sdt.BOOL, ti.OffsetInfo(code=1)),
            "Rpm": _vte(2, sdt.REAL, ti.OffsetInfo(code=1, opt_addr=4, nonopt_addr=4)),
        },
        size=8,
    )
    cell = _type(
        0x400,
        {
            "Motor": _vte(1, sdt.STRUCT, _struct(0x300, code=5, opt_addr=2, nonopt_addr=2)),
            "Count": _vte(2, sdt.DINT, ti.OffsetInfo(code=1, opt_addr=10, nonopt_addr=10)),
        },
    )
    prog = _type(
        0x100,
        {
            "Speed": _vte(0xA, sdt.INT, ti.OffsetInfo(code=8)),
            "Line": _vte(0xB, sdt.REAL, _array(10, lower=1, opt_addr=4, nonopt_addr=4), symbol_crc=0x1234),
            "Grid": _vte(0xC, sdt.INT, _mdim([4, 3], [1, 0], opt_addr=44, nonopt_addr=44)),
            "Bits": _vte(0xD, sdt.BOOL, _mdim([3, 2], [0, 0], opt_addr=70, nonopt_addr=70)),
            "Motors": _vte(
                0xE,
                sdt.STRUCT,
                ti.OffsetInfo(code=13, opt_addr=80, nonopt_addr=80, array_element_count=4, opt_struct_size=8, relation_id=0x300),
            ),
            "a.b": _vte(0xF, sdt.INT, ti.OffsetInfo(code=8, opt_addr=120, nonopt_addr=120)),
            "Cell": _vte(0x10, sdt.STRUCT, _struct(0x400, opt_addr=130, nonopt_addr=130)),
        },
    )
    prog.vartype_list[4].offset_info.has_relation = prog.vartype_list[4].offset_info.is_1dim = True
    roots = [_root("Prog", 0x8A0E0001, 0x100)]
    roots += [_root(name, access_rid, ti_rid) for name, access_rid, ti_rid in ti.PROCESS_AREAS]
    marea = _type(ti.PROCESS_AREAS[2][2], {"Flag": _vte(0x1, sdt.BYTE, ti.OffsetInfo(code=8, opt_addr=3, nonopt_addr=3))})
    return roots, [prog, motor, cell, marea]


def _plant() -> tuple[list["ti.Node"], list["ti.PObject"]]:
    """A synthetic DB of struct arrays, multi-dim arrays and nested UDTs, each inside the others."""
    sdt = ti.Softdatatype
    valve = _type(
        0x500,
        {
            "Open": _vte(1, sdt.BOOL, ti.OffsetInfo(code=1)),
            "Pos": _vte(2, sdt.REAL, ti.OffsetInfo(code=1, opt_addr=4, nonopt_addr=4)),
        },
        size=8,
    )
    station = _type(
        0x600,
        {
            "Valve": _vte(1, sdt.STRUCT, _struct(0x500, code=5)),
            "Temps": _vte(2, sdt.REAL, _array(3, code=3, opt_addr=8, nonopt_addr=8)),
            "Valves": _vte(
                3,
                sdt.STRUCT,
                ti.OffsetInfo(
                    code=6,
                    opt_addr=20,
                    nonopt_addr=20,
                    array_element_count=2,
                    opt_struct_size=8,
                    nonopt_struct_size=8,
                    relation_id=0x500,
                    has_relation=True,
                    is_1dim=True,
                ),
            ),
        },
        size=36,
    )
    plant = _type(
        0x700,
        {
            "Stations": _vte(
                0xA,
                sdt.STRUCT,
                ti.OffsetInfo(
                    code=13,
                    array_lower_bound=1,
                    array_element_count=2,
                    opt_struct_size=36,
                    nonopt_struct_size=36,
                    relation_id=0x600,
                    has_relation=True,
                    is_1dim=True,
                ),
            ),
            "Bays": _vte(
                0xB,
                sdt.STRUCT,
                ti.OffsetInfo(
                    code=14,
                    opt_addr=72,
                    nonopt_addr=72,
                    array_element_count=6,
                    mdim_element_count=[3, 2, 0, 0, 0, 0],
                    mdim_lower_bounds=[0, 1, 0, 0, 0, 0],
                    opt_struct_size=36,
                    nonopt_struct_size=36,
                    relation_id=0x600,
                    has_relation=True,
                    is_mdim=True,
                ),
            ),
            "Rack": _vte(0xC, sdt.INT, _mdim([2, 2, 2], [0, 0, -1], opt_addr=288, nonopt_addr=288)),
        },
    )
    return [_root("Plant", 0x8A0E0002, 0x700)], [plant, station, valve]


class TestSymbolTree:
    def tree(self) -> "ti.SymbolTree":
        return ti.SymbolTree(*_program())

    def test_matches_the_flat_list(self) -> None:
        roots, type_objects = _program()
        ti.build_tree(roots, type_objects)
        assert len(ti.build_flat_list(roots)) == 42
        assert_tree_matches_flat_list(roots, type_objects)

    def test_struct_arrays_multi_dim_arrays_and_nested_udts_match_the_flat_list(self) -> None:
        roots, type_objects = _plant()
        ti.build_tree(roots, type_objects)
        flat = ti.build_flat_list(roots)
        assert_tree_matches_flat_list(roots, type_objects)
        tree = ti.SymbolTree(roots, type_objects)
        # A station holds 2 + 3 + 2 * 2 = 9 tags: 2 stations, 6 bays and an 8-element Int cube.
        assert (len(flat), tree.count("Plant.Stations"), tree.count("Plant.Bays"), tree.count("Plant.Rack")) == (80, 18, 54, 8)
        deepest = [info.name for info in flat if info.name.startswith("Plant.Bays[") and info.name.endswith(".Pos")]
        assert len(deepest) == 6 * 3  # each bay's nested Valve and its two Valves
        assert [info.name for info in tree.iter_leaves("Plant.Stations[2]")] == [
            "Plant.Stations[2].Valve.Open",
            "Plant.Stations[2].Valve.Pos",
            "Plant.Stations[2].Temps[0]",
            "Plant.Stations[2].Temps[1]",
            "Plant.Stations[2].Temps[2]",
            "Plant.Stations[2].Valves[0].Open",
            "Plant.Stations[2].Valves[0].Pos",
            "Plant.Stations[2].Valves[1].Open",
            "Plant.Stations[2].Valves[1].Pos",
        ]

    def test_one_dim_element(self) -> None:
        assert self.tree().resolve("Prog.Line[10]") == ti.VarInfo(
            name="Prog.Line[10]",
            access_sequence="8A0E0001.B.9",
            softdatatype=int(ti.Softdatatype.REAL),
            opt_address=40,
            nonopt_address=40,
            symbol_crc=0x1234,
            array_dimensions=((1, 10),),
            attribute_flags=0,
            bitoffsetinfo_flags=0,
        )

    def test_multi_dim_element_is_named_slowest_axis_first(self) -> None:
        info = self.tree().resolve("Prog.Grid[2,4]")  # axis 0 counts 4 from 1 and steps fastest: position 2 * 4 + 3
        assert (info.access_sequence, info.opt_address, info.array_dimensions) == ("8A0E0001.C.B", 66, ((1, 4), (0, 3)))

    def test_bool_matrix_rows_pad_to_a_byte(self) -> None:
        tree = self.tree()
        info = tree.resolve("Prog.Bits[1,0]")  # position 3 starts row 1: access id 8, standard-access bit 8
        assert (info.access_sequence, info.nonopt_address, info.nonopt_bitoffset) == ("8A0E0001.D.8", 71, 0)
        info = tree.resolve("Prog.Bits[0,2]")
        assert (info.access_sequence, info.nonopt_address, info.nonopt_bitoffset) == ("8A0E0001.D.2", 70, 2)

    def test_struct_array_element(self) -> None:
        info = self.tree().resolve("Prog.Motors[3].Rpm")
        assert (info.access_sequence, info.opt_address, info.nonopt_address) == ("8A0E0001.E.3.1.2", 108, 108)
        assert info.array_dimensions == ((0, 4),)

    def test_nested_structs(self) -> None:
        info = self.tree().resolve("Prog.Cell.Motor.Rpm")
        assert (info.access_sequence, info.opt_address, info.nonopt_address) == ("8A0E0001.10.1.2", 136, 136)

    def test_member_name_holding_a_dot(self) -> None:
        assert self.tree().resolve("Prog.a.b").access_sequence == "8A0E0001.F"

    def test_process_area_root(self) -> None:
        assert self.tree().resolve("MArea.Flag").access_sequence == f"{ti.PROCESS_AREAS[2][1]:X}.1"

    @pytest.mark.parametrize(
        "path",
        [
            "Prog.Line[0]",
            "Prog.Line[11]",
            "Prog.Line[01]",
            "Prog.Grid[3,1]",
            "Prog.Grid[0,0]",
            "Prog.Grid[1]",
            "Prog.Motors[4].On",
        ],
    )
    def test_index_out_of_range(self, path: str) -> None:
        with pytest.raises(KeyError):
            self.tree().resolve(path)

    @pytest.mark.parametrize(
        "path", ["Prog.Nope", "Prog.Speed.x", "Prog.Speed[0]", "Prog.a", "Other.Speed", "Prog", "Prog.Cell", "Prog.Line", ""]
    )
    def test_unknown_member_or_not_a_tag(self, path: str) -> None:
        with pytest.raises(KeyError):
            self.tree().resolve(path)

    def test_children_list_one_level_with_an_array_as_one_node(self) -> None:
        tree = self.tree()
        line = ti.SymbolNode("Prog.Line", int(ti.Softdatatype.REAL), ((1, 10),), True)
        assert tree.children("Prog")[1] == line
        assert [node.name for node in tree.children("Prog")] == [
            "Prog.Speed",
            "Prog.Line",
            "Prog.Grid",
            "Prog.Bits",
            "Prog.Motors",
            "Prog.a.b",
            "Prog.Cell",
        ]
        assert tree.children("Prog.Motors[2]") == [
            ti.SymbolNode("Prog.Motors[2].On", int(ti.Softdatatype.BOOL), (), False),
            ti.SymbolNode("Prog.Motors[2].Rpm", int(ti.Softdatatype.REAL), (), False),
        ]
        assert [(node.name, node.has_children) for node in tree.children("")][:4] == [
            ("Prog", True),
            ("IArea", False),
            ("QArea", False),
            ("MArea", True),
        ]
        assert tree.children("Prog.Speed") == []
        with pytest.raises(ValueError, match="array"):
            tree.children("Prog.Line")
        with pytest.raises(KeyError):
            tree.children("Prog.Nope")

    def test_count(self) -> None:
        tree = self.tree()
        assert tree.count() == 42
        assert {
            path: tree.count(path) for path in ["Prog", "Prog.Line", "Prog.Grid", "Prog.Motors", "Prog.Cell", "Prog.Speed"]
        } == {
            "Prog": 41,
            "Prog.Line": 10,
            "Prog.Grid": 12,
            "Prog.Motors": 8,
            "Prog.Cell": 3,
            "Prog.Speed": 1,
        }
        assert tree.count("IArea") == 0

    def test_iter_leaves_below_a_path(self) -> None:
        assert [info.name for info in self.tree().iter_leaves("Prog.Motors[1]")] == ["Prog.Motors[1].On", "Prog.Motors[1].Rpm"]


def _big() -> tuple[list["ti.Node"], list["ti.PObject"]]:
    """A DB of an Array[0..999999] of Real and an Array[1..1000] of a struct that holds an Array[0..999] of Real."""
    sdt = ti.Softdatatype
    batch = _type(
        0x500,
        {"Samples": _vte(1, sdt.REAL, _array(1000, code=3)), "Id": _vte(2, sdt.INT, ti.OffsetInfo(code=1, opt_addr=4000))},
        size=4002,
    )
    batches = ti.OffsetInfo(
        code=13, opt_addr=8, array_lower_bound=1, array_element_count=1000, opt_struct_size=4002, relation_id=0x500
    )
    batches.has_relation = batches.is_1dim = True
    big = _type(0x100, {"Values": _vte(1, sdt.REAL, _array(1_000_000)), "Batches": _vte(2, sdt.STRUCT, batches)})
    return [_root("Big", 0x8A0E0002, 0x100)], [big, batch]


def _count_nodes(monkeypatch: pytest.MonkeyPatch) -> list[None]:
    """One entry for each Node made from now on."""
    made: list[None] = []

    class CountingNode(ti.Node):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            made.append(None)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(ti, "Node", CountingNode)
    return made


class TestSymbolTreeBound:
    """A million array elements resolve and count without a node per element."""

    def test_a_million_elements_and_an_array_of_structs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        tree = ti.SymbolTree(*_big())
        made = _count_nodes(monkeypatch)
        assert tree.count("Big.Values") == 1_000_000
        assert tree.count() == 1_000_000 + 1000 * 1001
        values = tree.resolve("Big.Values[999999]")
        assert (values.access_sequence, values.opt_address) == ("8A0E0002.1.F423F", 3_999_996)
        sample = tree.resolve("Big.Batches[1000].Samples[999]")
        assert (sample.access_sequence, sample.opt_address) == ("8A0E0002.2.3E7.1.1.3E7", 8 + 999 * 4002 + 999 * 4)
        assert len(made) < 50

    def test_the_catalog_takes_no_entry_per_element(self, monkeypatch: pytest.MonkeyPatch) -> None:
        tree = ti.SymbolTree(*_big())
        made = _count_nodes(monkeypatch)
        catalog = SymbolCatalog._from_tree(tree)
        assert len(catalog) == 1_000_000 + 1000 * 1001
        values = catalog.resolve("Big.Values[999999]")
        assert (values.lids, values.opt_address, values.array_dimensions) == (
            (1, 0xF423F),
            3_999_996,
            (ArrayDimension(0, 1_000_000),),
        )
        sample = catalog.resolve("Big.Batches[1000].Samples[999]")
        assert (sample.lids, sample.opt_address) == ((2, 0x3E7, 1, 1, 0x3E7), 8 + 999 * 4002 + 999 * 4)
        assert [tag.name for tag in catalog.members("Big.Batches[1000].Id")] == []
        assert len(made) < 50


_LEAF_TYPES = [int(code) for code in ti.Softdatatype if code in (0, 1, 3, 4, 5, 8, 17, 19, 61, 62, 67)] + [0x7F]
_NAMES = ["a", "b", "a.b", "b[0]", "x]", "", "ä"]
_ROOT_NAMES = ["DB1", "DB1.a", "DB1[0]", "DB2", ""]


@st.composite
def _type_graphs(
    draw: st.DrawFn, names: list[str] = _NAMES, root_names: list[str] = _ROOT_NAMES, unique: bool = False
) -> tuple[list["ti.Node"], list["ti.PObject"]]:
    """A random program: types whose members are scalars, structs, arrays and arrays of structs of later types.

    A member points only at a later type or at a missing one, so the graph has no cycle. Member and
    root names come from ``names`` and ``root_names``; with ``unique``, no two siblings share one.
    """
    rids = [0x91000000 + i for i in range(draw(st.integers(1, 4)))]
    small = st.integers(0, 40)
    type_objects = []
    for t, rid in enumerate(rids):
        vtes = []
        for _ in range(draw(st.integers(0, 4))):
            kind = draw(st.sampled_from(["scalar", "struct", "array", "mdim"]))
            oi = ti.OffsetInfo(code=draw(st.integers(1, 14)), opt_addr=draw(small), nonopt_addr=draw(small))
            oi.unspecified1 = draw(st.integers(0, 4))
            if kind == "struct" or (kind != "scalar" and draw(st.booleans())):
                oi.has_relation = True
                oi.relation_id = draw(st.sampled_from([*rids[t + 1 :], 0x9DEAD]))
                oi.opt_struct_size = draw(st.integers(0, 12))
            if kind == "array":
                oi.is_1dim = True
                oi.array_lower_bound = draw(st.integers(-3, 3))
                oi.array_element_count = draw(st.integers(0, 4))
            elif kind == "mdim":
                counts = draw(st.lists(st.integers(1, 3), min_size=1, max_size=3))
                oi.is_mdim = True
                oi.array_element_count = math.prod(counts)
                oi.mdim_element_count = counts + [0] * (6 - len(counts))
                oi.mdim_lower_bounds = [draw(st.integers(-2, 2)) for _ in range(6)]
            vtes.append(
                ti.VartypeListElement(
                    lid=draw(st.integers(1, 30)),
                    symbol_crc=draw(st.integers(0, 0xFFFFFFFF)),
                    softdatatype=draw(st.sampled_from(_LEAF_TYPES)),
                    attribute_flags=draw(st.integers(0, 0xFFFF)),
                    bitoffsetinfo_flags=draw(st.integers(0, 0xFF)),
                    offset_info=oi,
                )
            )
        named = len(vtes) - draw(st.integers(0, min(1, len(vtes))))
        varnames = draw(st.lists(st.sampled_from(names), min_size=named, max_size=named, unique=unique))
        size = draw(st.integers(0, 16))
        type_objects.append(
            ti.PObject(relation_id=rid, attributes={1502: struct.pack(">I", size)}, vartype_list=vtes, varname_list=varnames)
        )
    roots = [
        _root(name, draw(st.integers(1, 0xFFFFFFFF)), draw(st.sampled_from([*rids, 0x9BEEF])))
        for name in draw(st.lists(st.sampled_from(root_names), min_size=1, max_size=3, unique=unique))
    ]
    return roots, type_objects


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(_type_graphs())
def test_a_random_program_resolves_every_tag_by_name(graph: tuple[list["ti.Node"], list["ti.PObject"]]) -> None:
    roots, type_objects = graph
    ti.build_tree(roots, type_objects)
    assert_tree_matches_flat_list(roots, type_objects)


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    _type_graphs(names=["a", "b.c", "b.d", "c[0]", "x]", "ä"], root_names=["DB1", "DB2.a", "DB2.b", "DB3[0]", ""], unique=True)
)
def test_a_random_program_with_no_name_inside_another_is_looked_up_in_its_tree(
    graph: tuple[list["ti.Node"], list["ti.PObject"]],
) -> None:
    roots, type_objects = graph
    assert ti.SymbolTree(roots, type_objects)._one_path_per_name()  # so its catalog indexes no tag
    ti.build_tree(roots, type_objects)
    assert_tree_matches_flat_list(roots, type_objects)
