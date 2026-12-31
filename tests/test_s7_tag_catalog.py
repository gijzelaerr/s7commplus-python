"""Typed, name-based S7CommPlus tag catalog tests."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.catalog import ArrayDimension, SymbolCatalog, SymbolicTag, _browse_entry
from s7commplus.client import S7CommPlusClient, _build_multi_symbolic_write_payload
from s7commplus.error import S7ConnectionError
from s7commplus.protocol import DataType, ProtocolVersion
from s7commplus.typeinfo import Node, NodeType, OffsetInfo, PObject, Softdatatype, SymbolTree, VarInfo, VartypeListElement
from s7commplus.vlq import encode_uint32_vlq, encode_uint64_vlq
from tests.symbol_tree_check import tree_of


def _browse_item(
    name: str = "DB1.Motor.Speed",
    *,
    crc: int = 0x12345678,
    access_sequence: str = "8A0E0001.A.2",
    data_type: str = "REAL",
) -> dict[str, object]:
    return {
        "name": name,
        "access_sequence": access_sequence,
        "data_type": data_type,
        "symbol_crc": crc,
        "array_dimensions": ((1, 4),),
        "string_length": 0,
        "opt_address": 12,
        "opt_bitoffset": 0,
        "nonopt_address": 20,
        "nonopt_bitoffset": 0,
    }


def _layout() -> tuple[object, list[object], dict[int, bytes]]:
    """What ``_browse_layout`` returns for a program of one tag, ``DB1.Motor.Speed``."""
    return tree_of(("DB1.Motor.Speed", "8A0E0001.A.2", Softdatatype.REAL)), [], {}


class TestSymbolCatalog:
    def test_descriptor_preserves_address_type_crc_and_array_metadata(self) -> None:
        catalog = SymbolCatalog.from_browse([_browse_item()])

        tag = catalog.resolve("DB1.Motor.Speed")

        assert tag.access_area == 0x8A0E0001
        assert tag.lids == (0xA, 0x2)
        assert tag.softdatatype is Softdatatype.REAL
        assert tag.datatype is DataType.REAL
        assert tag.symbol_crc == 0x12345678
        assert tag.array_dimensions == (ArrayDimension(1, 4),)
        assert tag.opt_address == 12
        assert tag.nonopt_address == 20

    def test_unknown_name_has_clear_error(self) -> None:
        with pytest.raises(KeyError, match="Unknown symbolic tag"):
            SymbolCatalog([]).resolve("missing")

    def test_duplicate_name_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="Duplicate symbolic tag"):
            SymbolCatalog.from_browse([_browse_item(), _browse_item()])

    def test_browse_entry_carries_each_field_of_the_tag(self) -> None:
        info = VarInfo("DB1.s", "8A0E0001.3", int(Softdatatype.STRING), 1, 2, 3, 4, 5, ((6, 7),), 8)
        entry = {"name": "DB1.s", "access_sequence": "8A0E0001.3", "data_type": "STRING", "string_length": 8}
        entry |= {"opt_address": 1, "opt_bitoffset": 2, "nonopt_address": 3, "nonopt_bitoffset": 4, "symbol_crc": 5}
        entry |= dict.fromkeys(("retain", "accessible", "writable", "visible", "attribute_flags", "bitoffsetinfo_flags"))
        assert _browse_entry(info) == entry | {"array_dimensions": ((6, 7),)}

    def test_descriptor_without_flags_does_not_know_its_attributes(self) -> None:
        tag = SymbolicTag.from_browse(_browse_item())
        assert (tag.retain, tag.accessible, tag.writable, tag.visible) == (None, None, None, None)


def _int(lid: int) -> VartypeListElement:
    return VartypeListElement(lid=lid, softdatatype=int(Softdatatype.INT), offset_info=OffsetInfo(code=8))


def _db(name: str, rid: int, access_id: int = 0x8A0E0001) -> Node:
    return Node(node_type=NodeType.ROOT, name=name, access_id=access_id, relation_id=rid)


class TestDeclaredAttributes:
    """The settings of TIA Portal's block editor, from a member's flags."""

    @pytest.mark.parametrize(
        ("attribute_flags", "bitoffsetinfo_flags", "expected"),
        [
            # retain, accessible, writable, visible
            (0x8000, 0x00, (False, False, False, False)),
            (0x8E00, 0x00, (False, True, False, True)),
            (0x8200, 0x00, (False, True, True, False)),
            (0x8A00, 0x80, (True, True, True, True)),
            (0x8600, 0x7F, (False, True, False, False)),
            # a tag that is not accessible is neither writable nor visible, whatever its bits say
            (0x8800, 0x80, (True, False, False, False)),
        ],
    )
    def test_flags(self, attribute_flags: int, bitoffsetinfo_flags: int, expected: tuple[bool, ...]) -> None:
        item = _browse_item() | {"attribute_flags": attribute_flags, "bitoffsetinfo_flags": bitoffsetinfo_flags}
        tag = SymbolicTag.from_browse(item)
        assert (tag.retain, tag.accessible, tag.writable, tag.visible) == expected
        assert (tag.attribute_flags, tag.bitoffsetinfo_flags) == (attribute_flags, bitoffsetinfo_flags)

    def test_a_nested_tag_has_the_attributes_of_the_blocks_own_member(self) -> None:
        """The flags of a reusable type do not override those of the member that has the type."""
        struct = OffsetInfo(code=12, relation_id=2, has_relation=True)
        array = OffsetInfo(code=13, relation_id=2, has_relation=True, is_1dim=True, array_element_count=2)
        motor = VartypeListElement(1, 0, int(Softdatatype.STRUCT), 0xC600, 0x80, struct)
        motors = VartypeListElement(2, 0, int(Softdatatype.STRUCT), 0xDA00, 0x00, array)
        speed = VartypeListElement(1, 0, int(Softdatatype.INT), 0x1A00, 0x00, OffsetInfo(code=1))
        objects = [
            PObject(relation_id=1, vartype_list=[motor, motors], varname_list=["motor", "motors"]),
            PObject(relation_id=2, vartype_list=[speed], varname_list=["speed"]),
        ]
        catalog = SymbolCatalog._from_tree(SymbolTree([_db("DB1", 1)], objects))

        found = {tag.name: (tag.retain, tag.accessible, tag.writable, tag.visible) for tag in catalog}

        assert found == {
            "DB1.motor.speed": (True, True, False, False),
            "DB1.motors[0].speed": (False, True, True, True),
            "DB1.motors[1].speed": (False, True, True, True),
        }
        assert catalog.resolve("DB1.motor.speed").attribute_flags == 0xC600
        assert catalog.resolve("DB1.motors[1].speed").retain is False


class TestTreeCatalog:
    """The catalog that refresh_tag_catalog() builds on the program's SymbolTree."""

    def test_a_name_two_data_blocks_share_is_refused(self) -> None:
        objects = [PObject(relation_id=rid, vartype_list=[_int(1)], varname_list=["x"]) for rid in (1, 2)]
        with pytest.raises(ValueError, match="Duplicate symbolic tag name: 'DB1.x'"):
            SymbolCatalog._from_tree(SymbolTree([_db("DB1", 1), _db("DB1", 2, 0x8A0E0002)], objects))

    def test_a_name_two_members_share_is_refused(self) -> None:
        objects = [PObject(relation_id=1, vartype_list=[_int(1), _int(2)], varname_list=["x", "x"])]
        with pytest.raises(ValueError, match="Duplicate symbolic tag name: 'DB1.x'"):
            SymbolCatalog._from_tree(SymbolTree([_db("DB1", 1)], objects))

    def test_a_member_named_as_an_element_of_its_sibling_is_refused(self) -> None:
        array = OffsetInfo(code=9, array_lower_bound=0, array_element_count=2)
        array.is_1dim = True
        b = VartypeListElement(lid=1, softdatatype=int(Softdatatype.INT), offset_info=array)
        objects = [PObject(relation_id=1, vartype_list=[b, _int(2)], varname_list=["b", "b[0]"])]
        with pytest.raises(ValueError, match=r"Duplicate symbolic tag name: 'DB1.b\[0\]'"):
            SymbolCatalog._from_tree(SymbolTree([_db("DB1", 1)], objects))

    def test_a_member_name_holding_a_dot_is_a_member_of_its_first_part(self) -> None:
        struct = OffsetInfo(code=12, relation_id=2, has_relation=True)
        a = VartypeListElement(lid=2, softdatatype=int(Softdatatype.STRUCT), offset_info=struct)
        objects = [
            PObject(relation_id=1, vartype_list=[_int(1), a], varname_list=["a.b", "a"]),
            PObject(relation_id=2, vartype_list=[_int(1)], varname_list=["c"]),
        ]
        catalog = SymbolCatalog._from_tree(SymbolTree([_db("DB1", 1)], objects))
        assert [tag.name for tag in catalog.members("DB1.a")] == ["DB1.a.b", "DB1.a.c"]
        assert catalog.resolve("DB1.a.b").lids == (1,)

    def test_clock_memory_names_are_looked_up_in_the_tree(self) -> None:
        """TIA names four of the clock memory bits with a dot. None starts another name, so no tag is indexed."""
        names = [
            "Clock_10Hz",
            "Clock_5Hz",
            "Clock_2.5Hz",
            "Clock_2Hz",
            "Clock_1.25Hz",
            "Clock_1Hz",
            "Clock_0.625Hz",
            "Clock_0.5Hz",
        ]
        objects = [PObject(relation_id=1, vartype_list=[_int(i) for i in range(1, 9)], varname_list=names)]
        catalog = SymbolCatalog._from_tree(SymbolTree([_db("MArea", 1)], objects))
        assert catalog._tree is not None
        assert catalog._tags == {}
        assert [tag.name for tag in catalog] == [f"MArea.{name}" for name in names]
        assert catalog.resolve("MArea.Clock_2.5Hz").lids == (3,)
        assert [tag.name for tag in catalog.members("MArea")] == [f"MArea.{name}" for name in names]
        # As in a flat catalog, a name's part before a "." has the rest as its members.
        assert [tag.name for tag in catalog.members("MArea.Clock_0")] == ["MArea.Clock_0.625Hz", "MArea.Clock_0.5Hz"]
        assert catalog.members("MArea.Clock_2.5Hz") == catalog.members("MArea.Clock_5") == []

    def test_a_poll_looks_each_name_up_in_the_tree_once(self) -> None:
        catalog = SymbolCatalog._from_tree(tree_of(("DB1.Motor.Speed", "8A0E0001.A.2", Softdatatype.REAL)))
        assert catalog._tree is not None
        with patch.object(catalog._tree, "resolve", wraps=catalog._tree.resolve) as lookup:
            for _ in range(3):
                assert catalog.resolve("DB1.Motor.Speed").name == "DB1.Motor.Speed"
        lookup.assert_called_once_with("DB1.Motor.Speed")
        assert (len(catalog), len(list(catalog)), len(catalog.members("DB1"))) == (1, 1, 1)


class TestNamedTagIO:
    def test_resolve_catalog_is_cached(self) -> None:
        client = S7CommPlusClient()
        client._browse_layout = MagicMock(return_value=_layout())  # type: ignore[method-assign]

        assert client.resolve_tag("DB1.Motor.Speed") is client.resolve_tag("DB1.Motor.Speed")
        client._browse_layout.assert_called_once()

    def test_read_tags_returns_per_item_results(self) -> None:
        client = S7CommPlusClient()
        client._symbol_catalog = SymbolCatalog.from_browse(
            [_browse_item("DB1.Good", crc=0), _browse_item("DB1.Bad", crc=0, access_sequence="8A0E0001.B")]
        )
        client.read_symbolic_multi = MagicMock(return_value=[b"\x00\x01", None])  # type: ignore[method-assign]

        results = client.read_tags(["DB1.Good", "DB1.Bad"])

        assert results[0].success and results[0].value == b"\x00\x01"
        assert not results[1].success and results[1].error is not None

    def test_read_sends_zero_symbol_crc_despite_browsed_crc(self) -> None:
        # Regression: real CPUs (S7-1512 FW 2.9.8) reject the browsed per-entry CRC.
        client = S7CommPlusClient()
        client._symbol_catalog = SymbolCatalog.from_browse([_browse_item(crc=0x12345678)])
        client.read_symbolic_multi = MagicMock(return_value=[b"\x00"])  # type: ignore[method-assign]

        client.read_tag("DB1.Motor.Speed")

        assert client.read_symbolic_multi.call_args.args[0] == [(0x8A0E0001, [0xA, 0x2], 0)]

    def test_write_sends_zero_symbol_crc_despite_browsed_crc(self) -> None:
        client = S7CommPlusClient()
        client._connection = MagicMock(protocol_version=ProtocolVersion.V2)
        client._symbol_catalog = SymbolCatalog.from_browse([_browse_item(crc=0x12345678)])
        client._connection.send_request.return_value = encode_uint64_vlq(0) + encode_uint32_vlq(0)

        with patch("s7commplus.client._build_multi_symbolic_write_payload", wraps=_build_multi_symbolic_write_payload) as build:
            client.write_tag("DB1.Motor.Speed", b"\x3f\x80\x00\x00")

        assert [item[3] for item in build.call_args.args[0]] == [0]
        assert client._connection.send_request.call_args.args[1] == _build_multi_symbolic_write_payload(
            [(0x8A0E0001, [0xA, 0x2], b"\x3f\x80\x00\x00", 0, DataType.REAL)], ProtocolVersion.V2
        )

    def test_failed_read_is_reported_without_refresh_or_retry(self) -> None:
        client = S7CommPlusClient()
        client._browse_layout = MagicMock(return_value=_layout())  # type: ignore[method-assign]
        client.read_symbolic_multi = MagicMock(return_value=[None])  # type: ignore[method-assign]

        with pytest.raises(RuntimeError, match="Symbolic read failed"):
            client.read_tag("DB1.Motor.Speed")
        client.read_symbolic_multi.assert_called_once()
        client._browse_layout.assert_called_once()

    def test_write_uses_resolved_datatype_and_reports_item_errors(self) -> None:
        client = S7CommPlusClient()
        client._connection = MagicMock(protocol_version=ProtocolVersion.V2)
        client._symbol_catalog = SymbolCatalog.from_browse(
            [_browse_item("DB1.Real"), _browse_item("DB1.Count", data_type="DINT", access_sequence="8A0E0001.B")]
        )
        client._connection.send_request.return_value = (
            encode_uint64_vlq(0) + encode_uint32_vlq(2) + encode_uint64_vlq(0xDEAD) + encode_uint32_vlq(0)
        )

        with patch("s7commplus.client._build_multi_symbolic_write_payload", wraps=_build_multi_symbolic_write_payload) as build:
            results = client.write_tags({"DB1.Real": b"\x3f\x80\x00\x00", "DB1.Count": b"\x00\x00\x00\x01"})

        items = build.call_args.args[0]
        assert [item[4] for item in items] == [DataType.REAL, DataType.DINT]
        assert results[0].success
        assert not results[1].success

    def test_write_is_never_retried_after_ambiguous_transport_failure(self) -> None:
        client = S7CommPlusClient()
        client._connection = MagicMock(protocol_version=ProtocolVersion.V2)
        client._symbol_catalog = SymbolCatalog.from_browse([_browse_item()])
        client._connection.send_request.side_effect = S7ConnectionError("connection lost")

        with pytest.raises(S7ConnectionError, match="connection lost"):
            client.write_tag("DB1.Motor.Speed", b"\x3f\x80\x00\x00")
        client._connection.send_request.assert_called_once()

    def test_global_plc_write_error_is_reported_for_every_item(self) -> None:
        client = S7CommPlusClient()
        client._connection = MagicMock(protocol_version=ProtocolVersion.V2)
        client._symbol_catalog = SymbolCatalog.from_browse(
            [_browse_item("DB1.Real"), _browse_item("DB1.Count", data_type="DINT", access_sequence="8A0E0001.B")]
        )
        client._connection.send_request.return_value = encode_uint64_vlq(0x05A9)

        results = client.write_tags({"DB1.Real": b"\x3f\x80\x00\x00", "DB1.Count": b"\x00\x00\x00\x01"})

        assert len(results) == 2
        assert all(not result.success and result.error is not None for result in results)


@pytest.mark.asyncio
async def test_async_read_tag_sends_zero_crc_without_retry() -> None:
    client = S7CommPlusAsyncClient()
    client._browse_layout = AsyncMock(return_value=_layout())  # type: ignore[method-assign]
    client.read_symbolic_multi = AsyncMock(return_value=[None])  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="Symbolic read failed"):
        await client.read_tag("DB1.Motor.Speed")
    client.read_symbolic_multi.assert_awaited_once_with([(0x8A0E0001, [0xA, 0x2], 0)])
    client._browse_layout.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_write_tag_sends_zero_symbol_crc() -> None:
    client = S7CommPlusAsyncClient()
    client._connection._connected = True
    client._connection._protocol_version = ProtocolVersion.V2
    client._symbol_catalog = SymbolCatalog.from_browse([_browse_item(crc=0x12345678)])
    client._connection.send_request = AsyncMock(return_value=encode_uint64_vlq(0) + encode_uint32_vlq(0))  # type: ignore[method-assign]

    await client.write_tag("DB1.Motor.Speed", b"\x3f\x80\x00\x00")

    assert client._connection.send_request.await_args.args[1] == _build_multi_symbolic_write_payload(
        [(0x8A0E0001, [0xA, 0x2], b"\x3f\x80\x00\x00", 0, DataType.REAL)], ProtocolVersion.V2
    )


def test_public_descriptor_can_be_constructed_directly() -> None:
    tag = SymbolicTag(
        name="DB1.Value",
        access_area=0x8A0E0001,
        lids=(1,),
        softdatatype=Softdatatype.INT,
        datatype=DataType.INT,
    )
    assert tag.name == "DB1.Value"
