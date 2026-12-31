"""The CPU's cycle time and memory usage: replies of real PLCs, malformed replies and both clients on the emulator."""

import asyncio
from collections.abc import Generator

import pytest

from s7commplus import AsyncClient, Client, CycleTime, MemoryArea, MemoryUsage, S7ProtocolError, S7ReturnValueError, Server
from s7commplus.cpu_usage import (
    CYCLE_TIME_VARIABLES,
    MEMORY_CARD_VARIABLES,
    MEMORY_VARIABLES,
    cycle_time_from_values,
    memory_usage_from_values,
    variables_from_reply,
    variables_read_payload,
)
from s7commplus.protocol import Ids, ProtocolVersion

# Read-only GetMultiVariables replies over TLS (lab, 2026-12-31), from the ReturnValue on
CPU_1211C_MEMORY = (
    "00010005c080000200058fa247030004f0000400048c7805000484d80006000481e1010700040008000400090004000a00040000001000000000"
)
CPU_1211C_CARD = "0001000400020004aeb00000001200000000"
CPU_1211C_CYCLE = "0001001180c7c3a3000200110003001180fa8900040011bd8440050011bd844000001400000000"
CPU_1511_MEMORY = (
    "00010005000200050003000485c5200400048e1c050004c9b00006000483830f07000489b000080004c0800009000482b2600a0004d02f00000b00000000"
)
CPU_1511_CARD = "000100048280d000020004d7d00000000d00000000"
CPU_1511_CYCLE = "0001001180c7c3a300020011bd844003001183a2ae6f04001180fad03a0500118189e26500000f00000000"


def _memory(memory: str, card: str) -> MemoryUsage:
    values = variables_from_reply(bytes.fromhex(memory), MEMORY_VARIABLES, "Read")
    return memory_usage_from_values(values | variables_from_reply(bytes.fromhex(card), MEMORY_CARD_VARIABLES))


def test_memory_usage_of_an_s7_1200_has_no_code_and_data() -> None:
    assert _memory(CPU_1211C_MEMORY, CPU_1211C_CARD) == MemoryUsage(
        load=MemoryArea(1_048_576, 250_183),
        work=MemoryArea(76_800, 28_801),
        retain=MemoryArea(14_336, 1_656),
    )


def test_memory_usage_of_an_s7_1500_takes_the_load_memory_from_the_card() -> None:
    usage = _memory(CPU_1511_MEMORY, CPU_1511_CARD)
    assert usage.load is not None and usage.load.total == 4_204_544
    assert usage.code == MemoryArea(153_600, 10_287)
    assert usage.data == MemoryArea(1_048_576, 39_264)
    assert usage.work == MemoryArea(153_600 + 1_048_576, 10_287 + 39_264)
    assert usage.retain == MemoryArea(90_784, 1_820)
    assert usage.retain.free == 88_964


def test_cycle_time_is_in_milliseconds() -> None:
    def cycle(reply: str) -> CycleTime:
        return cycle_time_from_values(variables_from_reply(bytes.fromhex(reply), CYCLE_TIME_VARIABLES, "Read"))

    assert cycle(CPU_1211C_CYCLE) == CycleTime(current=1, shortest=1, longest=2, minimum=0, monitoring=150)
    assert cycle(CPU_1511_CYCLE) == CycleTime(
        current=2.257253, shortest=2.009146, longest=6_854_511 / 1_000_000, minimum=1, monitoring=150
    )


def test_request_is_the_one_tia_sends() -> None:
    # TIA Portal V21's GetMultiVariables of one variable of its session, 0x3D7, up to the IntegrityId
    expected = "000003d701018e32000004e88969001200000000896a001300896b00040000" + "00000000"
    assert variables_read_payload(0x3D7, [Ids.EFFECTIVE_PROTECTION_LEVEL], ProtocolVersion.V2).hex() == expected


@pytest.mark.parametrize(
    "reply",
    [
        "",
        "0001",  # cut short
        "00010004",
        "00090004010000",  # an item that was not asked for
        "0001001501410000",  # a WString
        "00011004010100",  # an array
    ],
)
def test_malformed_reply(reply: str) -> None:
    with pytest.raises(S7ProtocolError):
        variables_from_reply(bytes.fromhex(reply), MEMORY_CARD_VARIABLES)


def test_a_refused_request_raises_only_when_it_is_named() -> None:
    refused = bytes.fromhex("affd90808089bfff9c" + "0000")  # any non-zero ReturnValue, no values
    assert variables_from_reply(refused, MEMORY_CARD_VARIABLES) == {}
    with pytest.raises(S7ReturnValueError):
        variables_from_reply(refused, MEMORY_VARIABLES, "Read of the memory usage")


@pytest.fixture()
def server() -> Generator[Server, None, None]:
    srv = Server()
    srv.start(port=0)
    yield srv
    srv.stop()


# What TIA Portal's pages showed for the CPU the emulator's values are from; the cycle times are those of the capture
EMULATOR_MEMORY = MemoryUsage(
    load=MemoryArea(12_593_152, 1_661_440),
    work=MemoryArea(1_355_776, 49_535),
    code=MemoryArea(307_200, 10_287),
    data=MemoryArea(1_048_576, 39_248),
    retain=MemoryArea(90_784, 1_820),
)
EMULATOR_CYCLE = CycleTime(current=2.434351, shortest=1.737031, longest=6.255244, minimum=1, monitoring=150)


def test_sync_client(server: Server) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.get_cycle_time() == EMULATOR_CYCLE
        assert client.get_memory_usage() == EMULATOR_MEMORY


def test_async_client(server: Server) -> None:
    async def run() -> tuple[CycleTime, MemoryUsage]:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=server.port)
            return await client.get_cycle_time(), await client.get_memory_usage()

    assert asyncio.run(run()) == (EMULATOR_CYCLE, EMULATOR_MEMORY)


def test_variables_the_plc_refuses_are_left_out(server: Server) -> None:
    for key in list(server.cpu_variables):
        if key[0] == Ids.NATIVE_THE_CARD_READER_WRITER_RID or key[1] == Ids.CPU_EXEC_UNIT_CURRENT_CYCLE_TIME:
            del server.cpu_variables[key]
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.get_cycle_time().current is None
        assert client.get_memory_usage().load == MemoryArea(12_593_152, 451_247)
