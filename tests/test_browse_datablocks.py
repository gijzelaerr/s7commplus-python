"""browse(datablocks=...): the tags of named data blocks, read type by type.

The struct arrays are an S7-1500's own (``TestCapturedStructArrays`` in tests/test_typeinfo.py). DB15 has the
type of its UDT 0x9100000F, whose member types are all in that capture. DB105's type has members whose types
the capture leaves out, so it stands for a PLC that does not answer for one type.
"""

import inspect
import struct
from collections.abc import Generator
from typing import Any

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.client import S7CommPlusClient
from s7commplus.error import S7ProtocolError, S7RequestError
from s7commplus.protocol import FunctionCode, Ids
from s7commplus.server import S7CommPlusServer
from s7commplus.typeinfo import extract_type_info_objects, find_type_object, member_type_ids

from .test_typeinfo import TestCapturedStructArrays

CAPTURED = TestCapturedStructArrays.REPLY
UDT, FLAGS, GRID = 0x9100000F, 0x9101000F, 0x9102000F


@pytest.fixture(scope="module")
def server() -> Generator[S7CommPlusServer]:
    server = S7CommPlusServer()
    server.register_db(5, {"speed": ("Real", 0), "running": ("Bool", 4)}, size=6)
    server.register_db(6, {"count": ("Int", 0)}, size=2)
    server.register_raw_db(7, bytearray(4))  # no type info to read, as a block that is in load memory only
    server.register_symbolic_db(15, bytearray(64), UDT, CAPTURED, {})
    server.register_symbolic_db(105, bytearray(256), 0x92000069, CAPTURED, {})
    server.start(port=0)
    try:
        yield server
    finally:
        server.stop()


async def _browse(
    server: S7CommPlusServer, asynchronous: bool, *args: Any, client_options: dict[str, Any] | None = None
) -> tuple[Any, list[tuple[int, int]]]:
    """What browse(*args) gives, and the function code and first four bytes of each request that it sends."""
    client: Any = S7CommPlusAsyncClient() if asynchronous else S7CommPlusClient()
    sent: list[tuple[int, int]] = []

    async def done(value: Any) -> Any:
        return await value if inspect.isawaitable(value) else value

    for name, value in (client_options or {}).items():
        setattr(client, name, value)
    await done(client.connect("127.0.0.1", port=server.port))
    try:
        connection = client._connection
        send = connection.send_request
        client.max_parallel = 1  # so that every request passes through send_request

        def recorded(function_code: int, payload: bytes = b"", **options: Any) -> Any:
            sent.append((function_code, struct.unpack_from(">I", payload)[0]))
            return send(function_code, payload, **options)

        connection.send_request = recorded
        return await done(client.browse(*args)), sent
    finally:
        await done(client.disconnect())


def _explored(sent: list[tuple[int, int]]) -> list[int]:
    return [rid for function_code, rid in sent if function_code == FunctionCode.EXPLORE]


both = pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])


@both
@pytest.mark.parametrize("named", [[5], ["DB5"], [15], [6, 15], [15, "DB6", 6], (5, 6), []], ids=str)
async def test_named_blocks_give_the_tags_that_a_full_browse_gives(
    server: S7CommPlusServer, asynchronous: bool, named: list[str | int]
) -> None:
    everything, _ = await _browse(server, asynchronous)
    roots = {name if isinstance(name, str) else f"DB{name}" for name in named}
    expected = [tag for tag in everything if tag["name"].split(".")[0] in roots]
    assert bool(expected) == bool(named)
    found, _ = await _browse(server, asynchronous, named)
    assert found == expected


@both
async def test_only_the_types_of_the_named_blocks_are_read(server: S7CommPlusServer, asynchronous: bool) -> None:
    found, sent = await _browse(server, asynchronous, [15])
    assert "DB15.Grid[1,2].Flag" in [tag["name"] for tag in found]
    blocks, *types = _explored(sent)
    assert sorted(types) == [UDT, FLAGS, GRID]
    assert Ids.OBJECT_OMS_TYPE_INFO_CONTAINER not in [blocks, *types]


@both
async def test_a_type_that_the_plc_does_not_answer_for_is_read_from_the_container(
    server: S7CommPlusServer, asynchronous: bool
) -> None:
    everything, _ = await _browse(server, asynchronous)
    found, sent = await _browse(server, asynchronous, [105])
    assert found == [tag for tag in everything if tag["name"].startswith("DB105.")] != []
    assert _explored(sent)[-1] == Ids.OBJECT_OMS_TYPE_INFO_CONTAINER


@both
@pytest.mark.parametrize(
    ("named", "error", "says"),
    [
        (["Motor"], KeyError, "No data block named 'Motor'"),
        ([5, 99], KeyError, "No data block numbered 99"),
        ([7], S7RequestError, "'DB7' has no type info"),
        ("DB5", TypeError, "Expected a list"),
        (5, TypeError, "Expected a list"),
        pytest.param(iter([5]), TypeError, "Expected a list", id="iterator"),
        ([True], TypeError, "Expected a block name or number"),
        ([0], ValueError, "is not 1 to 65535"),
    ],
    ids=str,
)
async def test_a_block_that_cannot_be_browsed_is_an_error(
    server: S7CommPlusServer, asynchronous: bool, named: Any, error: type[Exception], says: str
) -> None:
    with pytest.raises(error, match=says):
        await _browse(server, asynchronous, named)


@both
@pytest.mark.parametrize(("at_most", "requests"), [(50, 1), (2, 3), (0, 1)])
async def test_the_blocks_type_info_rids_are_read_together(
    server: S7CommPlusServer, asynchronous: bool, at_most: int, requests: int
) -> None:
    """A full browse asks for all five blocks, and the block that has none costs the others nothing."""
    found, sent = await _browse(server, asynchronous, client_options={"max_items_per_request": at_most})
    assert [code for code, _ in sent].count(FunctionCode.GET_MULTI_VARIABLES) == requests
    assert {tag["name"].split(".")[0] for tag in found} == {"DB5", "DB6", "DB15", "DB105"}


@both
async def test_a_refused_batch_is_read_block_by_block(
    server: S7CommPlusServer, asynchronous: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected, _ = await _browse(server, asynchronous)

    def refuse(*_: Any) -> Any:
        raise S7RequestError("refused as a whole")

    monkeypatch.setattr(S7CommPlusAsyncClient if asynchronous else S7CommPlusClient, "read_symbolic_multi", refuse)
    found, sent = await _browse(server, asynchronous)
    assert found == expected
    assert [code for code, _ in sent].count(FunctionCode.GET_MULTI_VARIABLES) == 5


@both
async def test_a_plc_that_names_types_without_end_is_an_error(
    server: S7CommPlusServer, asynchronous: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = inspect.getmodule(S7CommPlusAsyncClient if asynchronous else S7CommPlusClient)
    monkeypatch.setattr(module, "MAX_BROWSED_TYPES", 2)
    with pytest.raises(S7ProtocolError, match="more than 2 types"):
        await _browse(server, asynchronous, [15])


def test_member_types_and_one_type_object_are_read_from_the_capture() -> None:
    types = {obj.relation_id: obj for obj in extract_type_info_objects(CAPTURED)}
    assert member_type_ids(types[UDT]) == [FLAGS, GRID]
    assert member_type_ids(types[FLAGS]) == []
    found = find_type_object(CAPTURED, GRID)
    assert found is not None and found.varname_list == types[GRID].varname_list
    assert find_type_object(CAPTURED, 0x91FF000F) is None
    assert find_type_object(b"\x01" + CAPTURED[1:], GRID) is None  # a non-zero ReturnValue
