"""Text lists, languages, alarm texts and classes, communication limits and the program's folders."""

import asyncio
import struct
import zlib
from collections.abc import Generator
from typing import Any

import pytest

from tests.fixtures.program_texts_lab_20270102 import (
    ALARM_TEXTS_1211C,
    FREE_1511,
    LANGUAGES_1211C,
    LANGUAGES_1511,
    LIMITS_1211C,
    LIMITS_1511,
    TEXT_LIST_NAMES_1511,
)
from s7commplus import (
    AlarmClass,
    AlarmHmiInfo,
    AlarmText,
    AsyncClient,
    Client,
    CommunicationLimits,
    S7ProtocolError,
    S7ReturnValueError,
    Server,
    StructureBlock,
    StructureTagTable,
    TextList,
    TextLists,
)
from s7commplus.alarm import _alarm_texts, _Blob, _interpolate_associated_values, parse_alarm_classes, parse_hmi_info
from s7commplus.codec import encode_pvalue_blob, encode_pvalue_sparse_blobs
from s7commplus.cpu_limits import limits_read_payload
from s7commplus.cpu_usage import variables_from_reply
from s7commplus.program_structure import encode_program_structure, parse_program_structure
from s7commplus.protocol import Ids, ProtocolVersion
from s7commplus.server import _object
from s7commplus.text_library import (
    encode_alarm_texts,
    encode_text_list_names,
    encode_text_lists,
    parse_alarm_texts,
    parse_languages,
    parse_text_list_names,
    parse_text_lists,
)
from s7commplus.vlq import encode_uint32_vlq

NO_ADDITIONAL = ("",) * 9


def _library(rid: int, tables: list[bytes], texts: bytes) -> bytes:
    index = b"\x10\x14" + encode_uint32_vlq(len(tables))
    index += b"".join(b"\x00" + encode_uint32_vlq(len(table)) + table for table in tables)
    return _object(rid, 606, {608: index, 609: encode_pvalue_blob(texts)})


# -- languages and names ------------------------------------------------------


def test_languages_of_real_plcs() -> None:
    assert parse_languages(LANGUAGES_1211C) == (1031,)  # an S7-1200 has no attribute 2717, only one child per language
    assert parse_languages(LANGUAGES_1511) == (1031, 1033)
    with pytest.raises(ValueError):
        parse_languages(LANGUAGES_1511[:40])
    with pytest.raises(ValueError):
        parse_languages(b"\x00")


def test_text_list_names_of_a_real_plc() -> None:
    def parse(value: bytes) -> dict[str, int]:
        return parse_text_list_names(_object(0x8A7E0000, 2686, {3613: encode_pvalue_blob(value)}))

    names = parse(TEXT_LIST_NAMES_1511)
    assert names["SYSTEM_SDiagS7P_CPUTextLib"] == 2
    assert names["SYSTEM_SDiag_AlarmCatShort"] == 253
    assert len(names) == 6
    assert parse(encode_text_list_names(names)) == names
    assert parse_text_list_names(_object(0x8A7E0000, 2686, {})) == {}
    for value in (TEXT_LIST_NAMES_1511[:20], TEXT_LIST_NAMES_1511[:-1], b"\xff\xff\xff\xff"):
        with pytest.raises(ValueError):
            parse(value)


# -- text libraries -----------------------------------------------------------


def test_alarm_texts_of_a_real_plc() -> None:
    texts = parse_alarm_texts(ALARM_TEXTS_1211C, 1031)
    assert len(texts) == 26
    assert texts[0x8A7E0000_000D_0000] == AlarmText(1031, "", "CPU-Betriebszustandsereignis:@1W%t#7W@ @5W%t#7W@", NO_ADDITIONAL)
    assert parse_alarm_texts(_library(0x8A360407, *encode_alarm_texts(texts)), 1031) == texts
    with pytest.raises(ValueError):
        parse_alarm_texts(ALARM_TEXTS_1211C, 1033)  # another language


def test_text_lists_round_trip() -> None:
    lists = {2: {4: "STOP", 8: "RUN"}, 300: {0: "", 65535: "größer"}, 301: {}}
    parsed = parse_text_lists(_library(0x8A370407, *encode_text_lists(lists)), 1031)
    assert parsed == tuple(TextList(number, 1031, texts) for number, texts in lists.items())


@pytest.mark.parametrize("table, offset", [(0, 0), (0, 12), (0, 16), (0, 22), (1, 0), (1, 16), (1, 22)])
def test_damaged_library(table: int, offset: int) -> None:
    tables, texts = encode_text_lists({2: {4: "STOP", 8: "RUN"}})
    damaged = bytearray(tables[table])
    damaged[offset : offset + 4] = b"\xff\xff\xff\x7f"
    tables[table] = bytes(damaged)
    with pytest.raises(ValueError):
        parse_text_lists(_library(0x8A370407, tables, texts), 1031)


def test_truncated_library() -> None:
    tables, texts = encode_text_lists({2: {4: "STOP", 8: "RUN"}})
    for bad in (tables[:1], [tables[0], tables[1][:-1]], [b"", b""]):
        with pytest.raises(ValueError):
            parse_text_lists(_library(0x8A370407, bad, texts), 1031)
    for bad_texts in (b"", texts[:-1], struct.pack("<II", 2, 10) + b"\x40\x00"):
        with pytest.raises(ValueError):
            parse_text_lists(_library(0x8A370407, tables, bad_texts), 1031)


def test_library_whose_lists_share_one_large_index_is_refused() -> None:
    """A small reply must not make the client build many large lists."""
    _, second = encode_text_lists({1: {value: "x" for value in range(1000)}})[0]
    first = struct.pack("<I", 1000) + b"".join(struct.pack("<HI", number, 16) for number in range(1000))
    first = struct.pack("<IIII", 2, 0, 16, 16 + len(first)) + first
    texts = encode_text_lists({1: {value: "x" for value in range(1000)}})[1]
    with pytest.raises(ValueError, match="does not fit"):
        parse_text_lists(_library(0x8A370407, [first, second], texts), 1031)


def test_find_falls_back_to_the_texts_of_no_language() -> None:
    lists = TextLists((1031,), (TextList(2, 1031, {4: "STOP"}), TextList(2, 0, {4: "-", 5: "any"})), {"Modes": 2})
    assert lists.find(2, 4, 1031) == "STOP"
    assert lists.find("Modes", 5, 1031) == "any"
    assert lists.find(2, 4, 1033) == "-"
    assert lists.find(2, 6, 1031) is None
    assert lists.find("Other", 4) is None


# -- alarm texts --------------------------------------------------------------

LISTS = TextLists(
    (1031, 1033),
    (
        TextList(519, 1033, {1: "open", 0: "closed", 65535: "fault"}),
        TextList(2, 1033, {4: "STOP", 8: "RUN with @3W%d@ errors"}),
        TextList(9, 1033, {1: "@1%t#9K@ and @1%t#9K@"}),
    ),
    {"Modes": 2},
)
DINT, UINT, REAL, INT = 0x02000007, 0x02000005, 0x02000008, 0x02000005


def _fill(text: str, *values: _Blob, lists: TextLists | None = LISTS) -> str:
    return _interpolate_associated_values(text, values, lists, 1033)


def test_text_list_tokens() -> None:
    one = [_Blob(0, b""), _Blob(0x02000006, b"\x00\x00\x00\x01")]
    assert _fill("Valve @1%t#519K@", *one) == "Valve open"
    assert _fill("Valve @1%t#519@", *one) == "Valve open"
    assert _fill("Valve @1%t#519K@", *one, lists=None) == "Valve @1%t#519K@"
    assert _fill("@1%t#520K@ @1%t#Other@ @2%t#519K@", *one) == "@1%t#520K@ @1%t#Other@ @2%t#519K@"
    assert _fill("Mode @1%t#Modes@", *one[:1], _Blob(0x02000006, b"\x00\x00\x00\x04")) == "Mode STOP"


def test_packed_values_of_a_system_diagnostics_alarm() -> None:
    """Its bytes come in one untyped BLOB, and word 7 names the text list."""
    words = [8, 0xFFFE, 12, 0x4142, 0x0304, 260, 2]
    values = [_Blob(0, b"\x00\x0e"), _Blob(0, struct.pack(">7H", *words))]
    assert _fill("CPU: @1W%t#7W@\n HW_ID= @6W%5u@", *values) == "CPU: RUN with 12 errors\n HW_ID=   260"
    assert _fill("@2W%d@ @2W%u@ @2I%d@ @3B%X@", *values) == "-2 65534 -2 FF"
    assert _fill("@9Y%2X@-@10Y%2X@", *values) == "03-04"  # a MAC address, padded with zeros
    assert _fill("@4W%s@ @2W%16b@", *values) == "AB 1111111111111110"
    assert _fill("@8W%d@ @0W%d@ @2%d@", *values) == "@8W%d@ @0W%d@ @2%d@"


def test_typed_tokens() -> None:
    values = [_Blob(0x02000008, struct.pack(">f", 21.5)), _Blob(0x02000007, b"\xff\xff\xff\xfe")]
    assert _fill("@0R%.1f@ @1D%d@ @1D%u@", *values) == "21.5 -2 4294967294"


def test_text_lists_that_use_each_other_end() -> None:
    values = [_Blob(0, b""), _Blob(0x02000006, b"\x00\x00\x00\x01")]
    assert _fill("@1%t#9K@", *values).count("and") < 1000


def test_invariant_texts_are_translated_for_each_language() -> None:
    texts = {127 << 16 | 2: _Blob(0, b"Valve @1%t#519K@")}
    values = [_Blob(0, b""), _Blob(0x02000006, b"\x00\x00\x00\x01")]
    assert _alarm_texts(texts, None, values, LISTS)[1033].alarm_text == "Valve open"
    assert set(_alarm_texts(texts, None, values)) == {127}


def test_hmi_info() -> None:
    assert parse_hmi_info(bytes.fromhex("0102 0001 0000002a 03 000000 0022 05 01 00")) == AlarmHmiInfo(258, 1, 42, 3, 34, 5, 1, 0)
    assert parse_hmi_info(bytes.fromhex("0100 0001 0000002a 03")) == AlarmHmiInfo(256, 1, 42, 3)
    for raw in ("", "0102 0001 0000002a 03 000000", "0003 686d69 00000000 00"):
        assert parse_hmi_info(bytes.fromhex(raw)) is None


def test_alarm_classes() -> None:
    def reply(*documents: bytes) -> bytes:
        return _object(3, 2520, {7853: encode_pvalue_sparse_blobs(documents)})

    # what a CPU 1511-1 PN FW V2.9.9 sends
    real = b'<AlarmClassList><AlarmClass Name="No Acknowledgement" Id="34" Ack="false" Prio="0" /></AlarmClassList>'
    standard = (AlarmClass(33, "Acknowledgement", 0, True), AlarmClass(34, "No Acknowledgement", 0, False))
    assert parse_alarm_classes(reply(real, b'<Alarm Name="A" ClassId="34" />')) == standard
    own = '<AlarmClassList><AlarmClass Name="Own" Id="40"><DisplayName LCID="1031">Störung</DisplayName></AlarmClass>'
    own += "</AlarmClassList>"
    assert parse_alarm_classes(reply(own.encode())) == (*standard, AlarmClass(40, "Own", display_names={1031: "Störung"}))
    assert parse_alarm_classes(_object(3, 2520, {})) == standard
    for bad in (b"<AlarmClassList>", b'<AlarmClassList><AlarmClass Name="x"/></AlarmClassList>'):
        with pytest.raises(ValueError):
            parse_alarm_classes(reply(bad))


# -- communication limits -----------------------------------------------------


def test_limits_of_real_plcs() -> None:
    values = variables_from_reply(LIMITS_1211C, range(10), "Read")
    assert list(values.values()) == [40, 400, 102_400, 50, 50]
    values = variables_from_reply(LIMITS_1511, range(10), "Read")
    assert list(values.values()) == [250, 2000, 524_288, 100, 100]
    assert list(variables_from_reply(FREE_1511, range(10), "Read").values()) == [250, 2000, 524_288]
    with pytest.raises(S7ProtocolError):
        variables_from_reply(LIMITS_1511[:12], range(10), "Read")


def test_limits_request() -> None:
    payload = limits_read_payload(ProtocolVersion.V2)
    assert payload.startswith(bytes.fromhex("00000000 08 28 00 8149 02 880d 8768 00 8149 02 880d 8769"))


# -- program structure --------------------------------------------------------

# The document of a CPU 1511-1 PN FW V2.9.9, cut down to two blocks and a data type, without fingerprints and with a nested
# group and a unit added as TIA Portal projects have them
STRUCTURE = """<PlcContentInfo><Entity Id="Target" Rid="0"><TagTables><TagTables RetainMarker="0"><Container Unit="">
<LastModified Area="3" TS="2020-06-23T17:52:14.4373198Z" />
<TagTable Name="11_Merker" Default="False" LoadRelevantModifiedTime="2020-06-23T19:40:52.1262129Z" Access="Undefined" />
</Container></TagTables></TagTables><GroupStructureV2><Unit Name=""><ProgramBlocks><Group Name="Datenbausteine">
<OnlineId>_x0032_316173412</OnlineId><Group Name="Rezepte"><OnlineId>_x0032_316173413</OnlineId></Group></Group></ProgramBlocks>
<PlcTagTables><Group Name="Tags"><OnlineId>_x0031_1_Merker</OnlineId></Group></PlcTagTables></Unit></GroupStructureV2></Entity>
<Entity Id="Block" Rid="2316173412"><Header Name="DB100_Daten" Number="100" Type="DB" SubType="DB" ProgrammingLanguage="DB"
 LastModified="2026-11-26T11:18:00.5426623Z" /></Entity>
<Entity Id="Block" Rid="2316173413"><Header Name="DB101" Number="101" Type="DB" SubType="DB.Safety" ProgrammingLanguage="F_DB"
 LastModified="2026-11-07T09:06:09.6747875Z" /></Entity>
<Entity Id="Block" Rid="2442395648"><Header Name="UDT_Motor" Number="0" Type="UDT" SubType="UDT"
 LastModified="2026-11-07T09:06:09.6747875Z" /></Entity></PlcContentInfo>"""


def _structure(document: bytes) -> bytes:
    return _object(0x8A11FFFF, 4273, {4275: encode_pvalue_blob(document)})


def _packed(text: str) -> bytes:
    stream = zlib.compressobj()
    return stream.compress(text.encode()) + stream.flush(zlib.Z_SYNC_FLUSH)  # without an end, as PLCs send it


def test_program_structure() -> None:
    structure = parse_program_structure(_structure(_packed(STRUCTURE)))
    assert structure.blocks[:2] == (
        StructureBlock(0x8A0E0064, "DB100_Daten", 100, "DB", "DB", "DB", "2026-11-26T11:18:00.5426623Z", ("Datenbausteine",)),
        StructureBlock(
            0x8A0E0065, "DB101", 101, "DB", "DB.Safety", "F_DB", "2026-11-07T09:06:09.6747875Z", ("Datenbausteine", "Rezepte")
        ),
    )
    assert structure.in_folder() == (structure.blocks[2],)
    assert structure.blocks[2].language == ""
    assert structure.tag_tables == (StructureTagTable("11_Merker", "2020-06-23T19:40:52.1262129Z", ("Tags",)),)
    assert structure.folders() == (("Datenbausteine",), ("Datenbausteine", "Rezepte"), ("Tags",))
    assert structure.xml == STRUCTURE
    assert parse_program_structure(_structure(encode_program_structure(structure.blocks))).blocks == structure.blocks


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        _object(0x8A11FFFF, 4273, {}),
        _structure(b"no zlib"),
        _structure(_packed("<PlcContentInfo>")),
        _structure(_packed('<P><Entity Id="Block" Rid="x"><Header Number="1"/></Entity></P>')),
    ],
)
def test_malformed_program_structure(reply: bytes) -> None:
    with pytest.raises(ValueError):
        parse_program_structure(reply)


def test_program_structure_that_unpacks_to_too_much(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("s7commplus.program_structure.MAX_DOCUMENT_SIZE", 100)
    with pytest.raises(ValueError, match="larger than 100 bytes"):
        parse_program_structure(_structure(_packed(STRUCTURE)))


# -- both clients on the emulator ---------------------------------------------


@pytest.fixture()
def server() -> Generator[Server, None, None]:
    srv = Server()
    srv.register_db(1, {"a": ("Int", 0)})
    srv.register_db(2, {"a": ("Int", 0)})
    db = srv.get_db(2)
    assert db is not None
    db.folder = ("Recipes", "Old")
    srv.start(port=0)
    yield srv
    srv.stop()


def _check(results: dict[str, Any]) -> None:
    lists = results["get_text_lists"]
    assert results["get_languages"] == lists.languages == (1031, 1033)
    assert lists.find("SYSTEM_SDiagS7P_CPUTextLib", 2, 1033) == "RUN"
    assert lists.find(300, 0, 1031) == "geschlossen"
    (texts,) = results["get_alarm_texts"].values()
    assert texts[1033].alarm_text == "Valve @1%d@ is @2%t#300K@"
    assert [alarm_class.id for alarm_class in results["get_alarm_classes"]] == [33, 34]
    assert results["get_communication_limits"] == CommunicationLimits(100, 100, 250, 250, 2000, 2000, 524_288, 524_288)
    assert [block.folder for block in results["get_program_structure"].blocks] == [(), ("Recipes", "Old")]


METHODS = (
    "get_languages",
    "get_text_lists",
    "get_alarm_texts",
    "get_alarm_classes",
    "get_communication_limits",
    "get_program_structure",
)


def test_sync_client(server: Server) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        _check({name: getattr(client, name)() for name in METHODS})
        assert client.get_text_lists([1031]).languages == (1031,)
        assert client.read_alarms(text_lists=client.get_text_lists()) == []
        for read in (client.get_text_lists, client.get_alarm_texts):
            with pytest.raises(S7ReturnValueError):
                read([1036])
        server.text_lists[1036] = {}  # a language without alarm texts
        assert set(next(iter(client.get_alarm_texts().values()))) == {1031, 1033}
        del server.communication_limits[Ids.SYSTEM_LIMITS, 1000]
        assert client.get_communication_limits().tags_per_read is None


def test_async_client(server: Server) -> None:
    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=server.port)
            _check({name: await getattr(client, name)() for name in METHODS})
            with pytest.raises(S7ReturnValueError):
                await client.get_text_lists([1036])

    asyncio.run(run())
