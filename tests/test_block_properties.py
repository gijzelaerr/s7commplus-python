"""block_properties(): decoding an EXPLORE of a data block, and both clients against the emulator."""

from __future__ import annotations

import datetime
import logging
import os
import struct
from collections.abc import Generator
from typing import Any
from unittest.mock import patch

import pytest

from s7commplus import AsyncClient, BlockProperties, Client, DataBlockKind, S7ReturnValueError, Server
from s7commplus.blob_decompressor import compress_blob
from s7commplus.block_properties import BLOCK_PROPERTY_ATTRIBUTES, language_tag, parse_block_properties
from s7commplus.client import ProgramObject, _build_explore_request
from s7commplus.codec import decode_pvalue_sparse_array, encode_pvalue_blob, encode_pvalue_sparse_wstrings
from s7commplus.protocol import DataType, ElementID, Ids, ProtocolVersion
from s7commplus.vlq import encode_uint32_vlq
from s7commplus.zlib_dicts import ZLIB_DICT_IDENTITIES
from tests.fixtures import block_properties_1512sp_v184 as captured
from tests.test_s7_tls import _generate_self_signed_cert

UTC = datetime.timezone.utc
DB40 = 0x8A0E0028

# Attribute values as one of the two S7-1500 (FW V2.9 or FW V3.0) sent them for DB40, [flags][datatype][value].
CODE_MODIFIED = bytes.fromhex("00058cbbc2fb9ec78bb1e4")  # ULInt VLQ
LOAD_MEMORY = bytes.fromhex("0004ad36")  # UDInt VLQ, 5814 bytes
LAST_LOADED = bytes.fromhex("001018ee1a24ae389bc4")  # Timestamp
NUMBER = bytes.fromhex("00030028")  # UInt, DB40
# The title as the PLC sent it, keys 1032 and 1034 (de-DE and en-US plus one). Reconstructed: the
# capture was quoted up to the second element; the closing key 0 is where the codec ends a sparse array.
TITLE = (
    bytes.fromhex("4015")
    + bytes.fromhex("8808")
    + bytes([28])
    + b"GT_Array_Opt - Title [de-DE]"
    + bytes.fromhex("880a")
    + bytes([28])
    + b"GT_Array_Opt - Title [en-US]"
    + b"\x00"
)

IDENT_ES = (
    '<IdentES version="1.0"><CoreSubtype>DB</CoreSubtype><ObjectTypeInfo>DataBlockData</ObjectTypeInfo>'
    "<CompileTime>639004000000000000</CompileTime><OnlySymbolicAccess>True</OnlySymbolicAccess>"
    '<HeaderData Author="Tester" Family="Recipes" Name="RCP_01" Version="0.3" /><IsSystem>false</IsSystem></IdentES>'
)


def _ident_es_blob(xml: str = IDENT_ES) -> bytes:
    """Attribute 2449 in the shape the PLC sent it: a BLOB of a 4-byte version, then the preset-dictionary stream.

    Reconstructed: the capture was quoted only up to the zlib header, so the stream is compressed here.
    """
    return encode_pvalue_blob(bytes.fromhex("98000002") + compress_blob(xml, ZLIB_DICT_IDENTITIES[0x5814B03B]))


def _attribute(attribute: int, value: bytes) -> bytes:
    return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute) + value


def _reply(*attributes: bytes, rid: int = DB40, preamble: bytes = b"", class_id: int = Ids.DB_CLASS_RID) -> bytes:
    """An EXPLORE reply holding one object `rid` with `attributes`, ending as the PLC ends it."""
    obj = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + encode_uint32_vlq(class_id) + b"\x00\x00"
    return b"\x00" + preamble + obj + b"".join(attributes) + bytes([ElementID.TERMINATING_OBJECT]) + struct.pack(">I", 0)


FULL_REPLY = _reply(
    _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, bytes([0x00, DataType.WSTRING, 12]) + b"GT_Array_Opt"),
    _attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER),
    _attribute(Ids.BLOCK_BLOCK_LANGUAGE, bytes.fromhex("00030005")),
    _attribute(Ids.BLOCK_LOAD_MEMORY, LOAD_MEMORY),
    _attribute(Ids.BLOCK_WORK_MEMORY, bytes.fromhex("0004827c")),  # 380
    _attribute(Ids.BLOCK_CODE_MODIFIED, CODE_MODIFIED),
    _attribute(Ids.BLOCK_INTERFACE_MODIFIED, CODE_MODIFIED),
    _attribute(Ids.BLOCK_DATA_MODIFIED, CODE_MODIFIED),
    _attribute(Ids.BLOCK_LAST_LOADED, LAST_LOADED),
    _attribute(8201, bytes.fromhex("001018ee1a24b4300000")),  # unknown, not decoded
    _attribute(Ids.AS_OBJECT_ES_TITLE, TITLE),
    _attribute(Ids.AS_OBJECT_ES_COMMENT, encode_pvalue_sparse_wstrings({1034: "Comment"})),
    _attribute(Ids.BLOCK_IDENT_ES, _ident_es_blob()),
)


class TestDecoding:
    def test_every_field(self) -> None:
        props = parse_block_properties(FULL_REPLY, DB40)

        assert props.name == "GT_Array_Opt"
        assert props.number == 40
        assert props.language == 5
        assert props.language_name == "DB"
        assert props.load_memory == 5814
        assert props.work_memory == 380
        assert props.block_modified_ns == 1796399362453385700
        assert props.block_modified == datetime.datetime(2026, 12, 4, 15, 49, 22, 453385, tzinfo=UTC)
        assert props.interface_modified == props.data_modified == props.block_modified
        assert props.last_loaded_ns == 0x18EE1A24AE389BC4
        assert props.last_loaded == datetime.datetime(2026, 12, 4, 16, 34, 6, 211496, tzinfo=UTC)
        assert props.title == {"de-DE": "GT_Array_Opt - Title [de-DE]", "en-US": "GT_Array_Opt - Title [en-US]"}
        assert props.comment == {"en-US": "Comment"}
        assert (props.author, props.family, props.user_defined_id, props.version) == ("Tester", "Recipes", "RCP_01", "0.3")
        assert props.block_type == "DB"
        # an IdentES document without DatablockType and no attribute 7833 say nothing about the kind
        assert (props.db_kind, props.datablock_type, props.type_info_rid) == (DataBlockKind.UNKNOWN, None, None)

    def test_title_keys_are_lcid_plus_one(self) -> None:
        elements, consumed = decode_pvalue_sparse_array(TITLE, 0)
        assert [key for key, _ in elements] == [1032, 1034]
        assert consumed == len(TITLE)

    def test_absent_attributes_are_none(self) -> None:
        props = parse_block_properties(_reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER)), DB40)

        assert props == BlockProperties(number=40, block_type="DB", db_kind=DataBlockKind.UNKNOWN)
        assert props.language_name is None

    def test_an_attribute_of_an_unexpected_type_is_none(self) -> None:
        reply = _reply(
            _attribute(Ids.BLOCK_BLOCK_NUMBER, bytes([0x00, DataType.REAL]) + bytes(4)),
            _attribute(Ids.BLOCK_LAST_LOADED, bytes([0x00, DataType.UDINT, 5])),
            _attribute(Ids.AS_OBJECT_ES_TITLE, bytes([0x00, DataType.WSTRING, 1]) + b"x"),
            _attribute(Ids.BLOCK_IDENT_ES, encode_pvalue_blob(b"not a stream")),
            _attribute(Ids.DB_TYPE_INFO_RID, bytes([0x00, DataType.UDINT, 5])),
        )

        assert parse_block_properties(reply, DB40) == BlockProperties(block_type="DB", db_kind=DataBlockKind.UNKNOWN)

    def test_header_without_fields(self) -> None:
        reply = _reply(
            _attribute(Ids.BLOCK_IDENT_ES, _ident_es_blob('<IdentES version="1.0"><HeaderData Version="0.1" /></IdentES>'))
        )

        props = parse_block_properties(reply, DB40)
        assert (props.author, props.family, props.user_defined_id, props.version) == (None, None, None, "0.1")

    def test_only_the_explored_object_counts(self) -> None:
        child = (
            bytes([ElementID.START_OF_OBJECT])
            + struct.pack(">I", 0x12345678)
            + b"\x01\x00\x00"
            + _attribute(Ids.BLOCK_BLOCK_NUMBER, bytes.fromhex("00030063"))
            + bytes([ElementID.TERMINATING_OBJECT])
        )
        # an 0xA1 byte in the preamble is not the start of the object
        reply = _reply(child, _attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), preamble=b"\xa1\x00")

        assert parse_block_properties(reply, DB40).number == 40

    def test_a_relation_inside_the_block_is_stepped_over(self) -> None:
        # A relation's target is four bytes of any value; read as tags, 0xA2 here would end the
        # block (found by the s7commplus-lean differential fuzzer).
        relation = bytes([ElementID.RELATION]) + encode_uint32_vlq(1) + bytes.fromhex("a2a3a100")
        reply = _reply(relation, _attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER))

        assert parse_block_properties(reply, DB40).number == 40

    def test_no_such_object(self) -> None:
        with pytest.raises(ValueError, match="no object 0x8A0E0001"):
            parse_block_properties(FULL_REPLY, 0x8A0E0001)

    @pytest.mark.parametrize("cut", [1, 6, 9, 40, len(FULL_REPLY) - 6])
    def test_truncated(self, cut: int) -> None:
        with pytest.raises(ValueError):
            parse_block_properties(FULL_REPLY[:cut], DB40)

    def test_a_value_the_codec_cannot_read_keeps_what_came_before(self, caplog: pytest.LogCaptureFixture) -> None:
        reply = _reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), _attribute(Ids.BLOCK_LOAD_MEMORY, b"\x00\xee\x00"))

        with caplog.at_level(logging.WARNING):
            assert parse_block_properties(reply, DB40) == BlockProperties(
                number=40, block_type="DB", db_kind=DataBlockKind.UNKNOWN
            )
        assert "partial" in caplog.text

    def test_an_unreadable_object_inside_keeps_what_came_before(self, caplog: pytest.LogCaptureFixture) -> None:
        child = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", 0x12345678) + b"\x01\x00\x00" + _attribute(1, b"\x00\xee")
        reply = _reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), child, _attribute(Ids.BLOCK_LOAD_MEMORY, LOAD_MEMORY))

        with caplog.at_level(logging.WARNING):
            assert parse_block_properties(reply, DB40) == BlockProperties(
                number=40, block_type="DB", db_kind=DataBlockKind.UNKNOWN
            )
        assert "object inside it is unreadable" in caplog.text

    def test_language_tags(self) -> None:
        assert language_tag(1033) == "en-US"
        assert language_tag(1031) == "de-DE"
        assert language_tag(1081) == "1081"


# --- Replies captured from a CPU 1512SP F-1 PN FW V1.8.4 (tests/fixtures/block_properties_1512sp_v184.py) ---


class TestCaptured:
    @pytest.mark.parametrize(
        ("reply", "rid", "kind", "datablock_type", "type_name", "type_number", "type_info_rid"),
        [
            (captured.global_db10, 0x8A0E000A, DataBlockKind.GLOBAL, "SharedDB", None, None, 0x9200000A),
            (captured.udt_db52, 0x8A0E0034, DataBlockKind.UDT, "DBOfType", "GT_UDT_Sample", 3, 0x91FD0003),
            (captured.instance_db60, 0x8A0E003C, DataBlockKind.INSTANCE, "IDBofFB", "GT_FB_Counter", 60, 0x9300003C),
        ],
    )
    def test_data_block_kinds(
        self,
        reply: bytes,
        rid: int,
        kind: DataBlockKind,
        datablock_type: str,
        type_name: str | None,
        type_number: int | None,
        type_info_rid: int,
    ) -> None:
        props = parse_block_properties(reply, rid)

        assert (props.block_type, props.number, props.language_name) == ("DB", rid & 0xFFFF, "DB")
        assert props.db_kind is kind
        assert (props.datablock_type, props.db_type_name, props.db_type_number) == (datablock_type, type_name, type_number)
        assert props.type_info_rid == type_info_rid

    def test_instance_db(self) -> None:
        props = parse_block_properties(captured.instance_db60, 0x8A0E003C)

        assert props.name == "GT_FB_Counter_DB"
        assert (props.load_memory, props.work_memory) == (2506, 204)
        assert props.title == {"de-DE": "GT_FB_Counter_DB - Title [de-DE]"}
        assert props.comment == {"de-DE": "GT_FB_Counter_DB - Comment [de-DE]"}
        assert (props.author, props.family, props.user_defined_id, props.version) == (
            "GT_FB_Counter_DB_Author",
            "GT_FB_Counter_DB_Family",
            "60",
            "60.0",
        )
        assert str(props.db_kind) == "instance"

    def test_function_block(self) -> None:
        props = parse_block_properties(captured.fb60, 0x8A12003C)

        assert (props.name, props.number, props.block_type, props.language_name) == ("GT_FB_Counter", 60, "FB", "SCL")
        assert (props.load_memory, props.work_memory) == (5516, 127)
        assert props.block_modified == props.data_modified == datetime.datetime(2026, 12, 4, 16, 3, 37, 243711, tzinfo=UTC)
        assert props.interface_modified == datetime.datetime(2026, 12, 4, 16, 3, 16, 508961, tzinfo=UTC)
        assert props.last_loaded is not None
        assert props.title == {"de-DE": "GT_FB_Counter - Title [de-DE]"}
        assert (props.author, props.version) == ("GT_FB_Counter_Author", "60.0")
        # what tells data blocks apart is not sent for an FB
        assert (props.db_kind, props.datablock_type, props.type_info_rid) == (None, None, None)

    def test_function(self) -> None:
        props = parse_block_properties(captured.fc60, 0x8A13003C)

        assert (props.name, props.number, props.block_type, props.language_name) == ("GT_Cyclic", 60, "FC", "SCL")
        assert (props.load_memory, props.work_memory) == (3637, 131)
        assert props.comment == {"de-DE": "GT_Cyclic - Comment [de-DE]"}
        assert props.db_kind is None

    def test_organization_block(self) -> None:
        # Built, not captured: the attributes and wire types the program-cycle OB of both PLCs sent, with neutral texts
        ident_es = (
            '<IdentES version="2.0"><AutoNumber>False</AutoNumber><OnlySymbolicAccess>True</OnlySymbolicAccess>'
            '<HeaderData Author="Tester" Version="0.1" /><OB_Constant Name="OB_Main" />'
            "<OBInterfaceType>Improved</OBInterfaceType><IsSystem>False</IsSystem></IdentES>"
        )
        reply = _reply(
            _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, bytes([0x00, DataType.WSTRING, 4]) + b"Main"),
            _attribute(Ids.BLOCK_BLOCK_NUMBER, bytes.fromhex("00030001")),
            _attribute(Ids.BLOCK_BLOCK_LANGUAGE, bytes.fromhex("00030003")),  # FBD
            _attribute(Ids.BLOCK_LOAD_MEMORY, bytes.fromhex("0004ba32")),  # 7474
            _attribute(Ids.AS_OBJECT_ES_TITLE, encode_pvalue_sparse_wstrings({1032: "Main program"})),
            _attribute(Ids.BLOCK_IDENT_ES, _ident_es_blob(ident_es)),
            rid=0x8A320001,
            class_id=Ids.PROGRAM_CYCLE_OB_CLASS_RID,
        )

        props = parse_block_properties(reply, 0x8A320001)

        assert (props.name, props.number, props.block_type, props.language_name) == ("Main", 1, "OB", "FBD")
        assert props.load_memory == 7474
        assert props.title == {"de-DE": "Main program"}
        assert (props.author, props.version, props.db_kind) == ("Tester", "0.1", None)

    def test_an_unknown_class_has_no_block_type(self) -> None:
        props = parse_block_properties(_reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), class_id=9999), DB40)

        assert (props.number, props.block_type, props.db_kind) == (40, None, None)

    @pytest.mark.parametrize("cut", [1, 12, 200, len(captured.instance_db60) - 6])
    def test_truncated(self, cut: int) -> None:
        with pytest.raises(ValueError):
            parse_block_properties(captured.instance_db60[:cut], 0x8A0E003C)


def _datablock_type(element: str) -> bytes:
    return _attribute(
        Ids.BLOCK_IDENT_ES, _ident_es_blob(f'<IdentES version="2.0">{element}<HeaderData Version="0.1" /></IdentES>')
    )


def _type_info(rid: int) -> bytes:
    return _attribute(Ids.DB_TYPE_INFO_RID, bytes([0x00, DataType.RID]) + struct.pack(">I", rid))


class TestDataBlockKind:
    def test_a_kind_not_seen_before_is_unknown(self) -> None:
        reply = _reply(
            _datablock_type('<DatablockType type="NotSeenBefore" oftype="Undef" ofnumber="0" />'), _type_info(0x92000028)
        )

        props = parse_block_properties(reply, DB40)
        assert (props.db_kind, props.datablock_type, props.db_type_name) == (DataBlockKind.UNKNOWN, "NotSeenBefore", None)

    def test_a_known_type_with_another_oftype_is_unknown(self) -> None:
        reply = _reply(_datablock_type('<DatablockType type="IDBofFB" oftype="SFB" ofnumber="4" ofname="X" />'))

        props = parse_block_properties(reply, DB40)
        assert (props.db_kind, props.db_type_name, props.db_type_number) == (DataBlockKind.UNKNOWN, None, None)

    def test_a_technology_object(self) -> None:
        # The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600, language 201 (lab, 2026-12-17)
        reply = _reply(
            _datablock_type('<DatablockType type="IDBofFBT" oftype="FBT" />'),
            _type_info(0x02040035),
            rid=0x8A0E014D,
            class_id=Ids.TECHNOLOGY_OBJECT_CLASS_RID,
        )

        props = parse_block_properties(reply, 0x8A0E014D)
        assert (props.block_type, props.db_kind, props.datablock_type) == ("DB", DataBlockKind.TECHNOLOGY_OBJECT, "IDBofFBT")
        assert str(props.db_kind) == "technology_object"

    def test_the_document_wins_over_the_type_info(self) -> None:
        reply = _reply(
            _datablock_type('<DatablockType type="IDBofFB" oftype="FB" ofnumber="7" ofname="Motor" />'), _type_info(0x92000028)
        )

        props = parse_block_properties(reply, DB40)
        assert (props.db_kind, props.db_type_name, props.db_type_number) == (DataBlockKind.INSTANCE, "Motor", 7)

    def test_a_number_that_is_not_a_number(self) -> None:
        reply = _reply(_datablock_type('<DatablockType type="DBOfType" oftype="UDT" ofnumber="x" ofname="Point" />'))

        props = parse_block_properties(reply, DB40)
        assert (props.db_kind, props.db_type_name, props.db_type_number) == (DataBlockKind.UDT, "Point", None)

    @pytest.mark.parametrize(
        ("rid", "kind"),
        [
            (0x92000028, DataBlockKind.GLOBAL),
            (0x92000029, DataBlockKind.UNKNOWN),  # another DB's type info
            (0x9300003C, DataBlockKind.INSTANCE),
            (0x91FD0003, DataBlockKind.UDT),
            (0x91FF0003, DataBlockKind.UDT),
            (0x02040035, DataBlockKind.TECHNOLOGY_OBJECT),
            (0x90010000, DataBlockKind.UNKNOWN),
        ],
    )
    def test_without_a_document_the_type_info_decides(self, rid: int, kind: DataBlockKind) -> None:
        props = parse_block_properties(_reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), _type_info(rid)), DB40)

        assert (props.db_kind, props.type_info_rid, props.db_type_name) == (kind, rid, None)

    def test_a_global_db_needs_its_number(self) -> None:
        assert parse_block_properties(_reply(_type_info(0x92000028)), DB40).db_kind is DataBlockKind.UNKNOWN


def test_request_layout() -> None:
    # ExploreId, request id 0, recursive, flag, no parents, no filter, 13 attribute ids, trailer
    assert _build_explore_request(DB40, list(BLOCK_PROPERTY_ATTRIBUTES)).hex() == (
        "8a0e002800010100000d81699359935b931693139315936f9361bf03a13fa1409311bd190000000000"
    )


def test_sparse_wstrings_round_trip() -> None:
    encoded = encode_pvalue_sparse_wstrings({1032: "Titel", 1034: "Title"})

    assert encoded == bytes.fromhex("4015880805") + b"Titel" + bytes.fromhex("880a05") + b"Title" + b"\x00"
    assert decode_pvalue_sparse_array(encoded, 0) == ([(1032, b"Titel"), (1034, b"Title")], len(encoded))
    with pytest.raises(ValueError, match="cannot be 0"):
        encode_pvalue_sparse_wstrings({0: "x"})


# --- Both clients against the emulator ---------------------------------------------------------

EXPECTED = BlockProperties(
    name="Recipe",
    number=3,
    language=5,
    load_memory=5814,
    work_memory=64,
    block_modified=datetime.datetime(2026, 12, 4, 15, 49, 22, 453385, tzinfo=UTC),
    interface_modified=datetime.datetime(2026, 1, 1, tzinfo=UTC),
    data_modified=datetime.datetime(2026, 1, 1, tzinfo=UTC),
    last_loaded=datetime.datetime(2026, 12, 4, 16, 34, 6, 211496, tzinfo=UTC),
    title={"en-US": "Recipe data", "de-DE": "Rezeptdaten"},
    comment={"en-US": "Ä comment"},
    author="Tester",
    family="Recipes",
    user_defined_id="RCP_01",
    version="0.3",
    block_modified_ns=1796399362453385700,
    interface_modified_ns=1_767_225_600 * 10**9,
    data_modified_ns=1_767_225_600 * 10**9,
    last_loaded_ns=0x18EE1A24AE389BC4,
    block_type="DB",
    db_kind=DataBlockKind.GLOBAL,
    type_info_rid=0x92000003,
)


@pytest.fixture(params=["v1", "v2-tls"])
def server(request: pytest.FixtureRequest) -> Generator[tuple[Server, dict[str, Any]], None, None]:
    """The emulator with a DB3 whose properties are set, and the keyword arguments to connect to it."""
    tls = request.param == "v2-tls"
    srv = Server(protocol_version=ProtocolVersion.V2 if tls else ProtocolVersion.V1)
    srv.register_raw_db(1, bytearray(16))
    db = srv.register_raw_db(3, bytearray(64))
    db.name = "Recipe"
    db.load_memory = 5814
    db.code_modified_ns = 1796399362453385700
    db.last_loaded_ns = 0x18EE1A24AE389BC4
    db.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}
    db.comments = {1033: "Ä comment"}
    db.ident_es = IDENT_ES
    srv.register_program_object(0x8A12003C, Ids.FB_CLASS_RID, "Counter", number=60)
    srv.register_program_object(0x8A2002BC, Ids.FB_CLASS_RID, "Program_Alarm", number=700, class_flags=0x22)
    srv.register_program_object(0x8A207FFF, Ids.FB_CLASS_RID, "F_CTRL_1", number=32767, class_flags=0x40000022)
    srv.register_program_object(0x8A218000, Ids.FC_CLASS_RID, "F_JL_CORR", number=32768, class_flags=0x40000022)
    srv.register_program_object(0x8A32005B, Ids.MC_SERVO_OB_CLASS_RID, "MC_Servo", number=91, class_flags=0x20)
    srv.register_program_object(0x8A130001, Ids.FC_CLASS_RID, "Scale", number=1)
    srv.register_program_object(0x8A320001, Ids.PROGRAM_CYCLE_OB_CLASS_RID, "Main", number=1)
    if tls:
        cert_path, key_path = _generate_self_signed_cert()
        srv.start(port=0, use_tls=True, tls_cert=cert_path, tls_key=key_path)
        options: dict[str, Any] = {"port": srv.port, "use_tls": True, "tls_ca": cert_path}
    else:
        srv.start(port=0)
        options = {"port": srv.port}
    yield srv, options
    srv.stop()
    if tls:
        os.unlink(cert_path)
        os.unlink(key_path)


def test_sync_by_name_and_number(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        assert client.block_properties("Recipe") == EXPECTED
        assert client.block_properties(3) == EXPECTED
        default = client.block_properties("DB1")
    assert (default.name, default.number, default.work_memory, default.load_memory) == ("DB1", 1, 16, 16 + 4096)
    assert default.title == default.comment == {}
    assert (default.author, default.version) == (None, "0.1")
    assert default.db_kind is DataBlockKind.GLOBAL


@pytest.mark.parametrize(
    ("block", "block_type", "rid"),
    [
        ("Counter", "FB", 0x8A12003C),
        (60, "FB", 0x8A12003C),
        (700, "SFB", 0x8A2002BC),
        ("F_JL_CORR", "SFC", 0x8A218000),
        (1, "FC", 0x8A130001),
        ("Main", "OB", 0x8A320001),
        (91, "OB", 0x8A32005B),
    ],
)
def test_sync_code_blocks(server: tuple[Server, dict[str, Any]], block: str | int, block_type: str, rid: int) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        connection = client._connection
        with patch.object(connection, "send_request", wraps=connection.send_request) as send_request:
            props = client.block_properties(block, block_type=block_type)
    # the program to find the block, then the block
    assert send_request.call_count == 2
    assert send_request.call_args.args[1] == _build_explore_request(rid, list(BLOCK_PROPERTY_ATTRIBUTES))
    assert (props.number, props.block_type, props.db_kind) == (rid & 0xFFFF, block_type, None)


def test_fb_and_fc_find_a_system_block_without_another_match(server: tuple[Server, dict[str, Any]]) -> None:
    server[0].register_program_object(0x8A128000, Ids.FB_CLASS_RID, "FB1_C", number=32767)
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        alarm = client.block_properties("Program_Alarm", block_type="FB")
        fc = client.block_properties(32768, block_type="FC")
        # a block of the program goes before a system block with the same number, which is listed first
        both = client.block_properties(32767, block_type="FB")
    assert (alarm.block_type, alarm.class_flags, alarm.is_failsafe) == ("SFB", 0x22, False)
    assert (fc.block_type, fc.class_flags, fc.is_failsafe) == ("SFC", 0x40000022, True)
    assert (both.name, both.block_type) == ("FB1_C", "FB")


def test_listed_blocks_have_a_type_and_say_whether_they_are_failsafe(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        blocks = {obj.name: (obj.block_type, obj.is_failsafe) for obj in client.program_objects()}
    assert blocks["Recipe"] == ("DB", False)
    assert blocks["Counter"] == ("FB", False)
    assert blocks["Program_Alarm"] == ("SFB", False)
    assert blocks["F_CTRL_1"] == ("SFB", True)
    assert blocks["F_JL_CORR"] == ("SFC", True)
    assert blocks["MC_Servo"] == ("OB", False)
    assert blocks["PLCProgram"] == (None, False)


def test_class_flags_that_are_unknown() -> None:
    listed = ProgramObject(0x8A0E0001, Ids.DB_CLASS_RID, "DB1")
    assert listed.is_failsafe is None and BlockProperties().is_failsafe is None
    # as type_info_rid: not part of the deprecated dict interface, and no difference between two blocks
    assert "class_flags" not in dict.fromkeys(listed)
    assert listed == ProgramObject(0x8A0E0001, Ids.DB_CLASS_RID, "DB1", class_flags=0x40000020)


async def test_async_code_blocks(server: tuple[Server, dict[str, Any]]) -> None:
    async with AsyncClient() as client:
        await client.connect("127.0.0.1", **server[1])
        fb = await client.block_properties("Counter", block_type="FB")
        ob = await client.block_properties(1, block_type="OB")
    assert (fb.name, fb.number, fb.block_type) == ("Counter", 60, "FB")
    assert (ob.name, ob.number, ob.block_type) == ("Main", 1, "OB")


async def test_async_by_name_and_number(server: tuple[Server, dict[str, Any]]) -> None:
    async with AsyncClient() as client:
        await client.connect("127.0.0.1", **server[1])
        assert await client.block_properties("Recipe") == EXPECTED
        assert await client.block_properties(3) == EXPECTED


def test_sync_sends_one_explore_for_a_number(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        connection = client._connection
        with patch.object(connection, "send_request", wraps=connection.send_request) as send_request:
            client.block_properties(3)
    assert send_request.call_count == 1
    assert send_request.call_args.args[1] == _build_explore_request(0x8A0E0003, list(BLOCK_PROPERTY_ATTRIBUTES))


def test_sync_errors(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        with pytest.raises(S7ReturnValueError):
            client.block_properties(9)
        with pytest.raises(KeyError, match="No data block named 'Missing'"):
            client.block_properties("Missing")
        with pytest.raises(ValueError, match="not 1 to 65535"):
            client.block_properties(0)
        with pytest.raises(TypeError):
            client.block_properties(True)
        with pytest.raises(KeyError, match="No FB named 'Scale'"):
            client.block_properties("Scale", block_type="FB")
        with pytest.raises(KeyError, match="No OB numbered 2"):
            client.block_properties(2, block_type="OB")
        with pytest.raises(ValueError, match="FC number 0 is not 1 to 65535"):
            client.block_properties(0, block_type="FC")
        with pytest.raises(ValueError, match="Block type 'UDT' is not one of DB, FB, FC, OB, SFB, SFC"):
            client.block_properties(1, block_type="UDT")
        with pytest.raises(KeyError, match="No SFB named 'Counter'"):
            client.block_properties("Counter", block_type="SFB")


async def test_async_errors(server: tuple[Server, dict[str, Any]]) -> None:
    async with AsyncClient() as client:
        await client.connect("127.0.0.1", **server[1])
        with pytest.raises(S7ReturnValueError):
            await client.block_properties(9)
        with pytest.raises(KeyError, match="No data block named 'Missing'"):
            await client.block_properties("Missing")
        with pytest.raises(ValueError, match="not 1 to 65535"):
            await client.block_properties(70000)
        with pytest.raises(KeyError, match="No FC named 'Counter'"):
            await client.block_properties("Counter", block_type="FC")
        with pytest.raises(ValueError, match="Block type 'db'"):
            await client.block_properties(1, block_type="db")


def test_the_emulator_sends_only_the_attributes_asked_for(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        reply = client.explore(0x8A0E0003, [Ids.BLOCK_BLOCK_NUMBER])
        everything = client.explore(0x8A0E0003)
    assert parse_block_properties(reply, 0x8A0E0003) == BlockProperties(number=3, block_type="DB", db_kind=DataBlockKind.UNKNOWN)
    assert parse_block_properties(everything, 0x8A0E0003) == EXPECTED
    # the unknown timestamp 8201 comes only with every attribute
    assert bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(8201) in everything
    assert bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(8201) not in reply
