"""The station name and the network parameters of interface X1 (issue #298).

The two RID 0x4D replies are read-only EXPLOREs of every attribute from a CPU 1512SP F-1 PN FW V1.8.4 and a
CPU 1211C FW V4.7 (lab, 2026-12-17), with the lab's IP addresses replaced: 192.168.0.1 (PLC), 255.255.255.0 and
192.168.0.254 (router). The CPU 1211C also sends record 4102 and, in attribute 3587, 6-byte forms of records
4098 and 4101. Attribute 7921 in the station reply is a CPU 1511-1 PN FW V2.9.9's.
"""

from __future__ import annotations

import asyncio
import struct
import time
from collections.abc import Generator

import pytest

from s7commplus import AsyncClient, Client, NetworkParameters
from s7commplus.network import (
    decode_network_parameter_records,
    encode_network_parameter_records,
    parse_network_parameters,
    parse_station_name,
)
from s7commplus.protocol import DataType, ElementID
from s7commplus.server import S7CommPlusServer
from s7commplus.vlq import encode_uint32_vlq


def _lab(hex_text: str) -> bytes:
    return bytes.fromhex(hex_text.replace("c0a8895b", "c0a80001").replace("c0a8895a", "c0a80001").replace("c0a889fe", "c0a800fe"))


S7_1500_V18 = _lab(
    "00000000400ba10000004d9c053800a381690015124e6574776f726b20506172616d6574657273a39315000500a39316000400"
    "a39c034014a00100143000001001000000c0a8895bffffff00c0a889fea002000c300600080101000000000000a004001ca2010018"
    "01000000000d0000706c63322d313530302d763138000000a005000c30090008010100000000000000"
    "a39c044014a00100143000001001000000c0a8895bffffff00c0a889fea004001ca201001801000000000d0000706c63322d31353030"
    "2d76313800000000"
    "a39c024014a00100143000001001000000c0a8895bffffff00c0a889fea002000c300600080101000000000000a004001ca2010018"
    "01000000000d0000706c63322d313530302d763138000000a005000c30090008010100000000000000a200000000"
)

S7_1200_V47 = _lab(
    "000000004010a10000004d9c053000a381690015124e6574776f726b20506172616d6574657273a39315000500a39316000400"
    "a39c034014a00100143000001001000000c0a8895affffff00c0a889fea002000a30060006010000000000a004001ca2010018010000"
    "00000d0000706c63312d313230302d763437000000a005000a30090006010000000000a006001880000014010000001001000c0100"
    "0000020100000000000a00"
    "a39c044014a00100143000001001000000c0a8895affffff00c0a889fea004001ca201001801000000000d0000706c63312d31323030"
    "2d76343700000000"
    "a39c024014a00100143000001001000000c0a8895affffff00c0a889fea002000c300600080101000000000000a004001ca2010018"
    "01000000000d0000706c63312d313230302d763437000000a005000c300900080101000000000000a006001880000014010000001001"
    "000c01000000020100000000000a00a200000000"
)

# Attribute 7921 of a CPU 1511-1 PN FW V2.9.9's CPU object: a type-safe BLOB with flags 0
ATTRIBUTE_7921 = bytes.fromhex(
    "a3bd7100148e38000000000000000000"
    "8e39001400008e3a00140054"
    "0100000101000002000007d000000020e2042900d68f4d99864872284ada895cc7cc86c42e1fc2c04c6b9f557d4144cd"
    "00000020c697c1c98244be9ab2fd3af3afda75bc99b42f2b46c9c40faac6da8b85ed19eb00"
)


def _station_reply(name: bytes) -> bytes:
    """An EXPLORE reply of the CPU object: name (one byte per character, as a PLC sends it), then attribute 7921."""
    reply = b"\x00" + bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", 0x30) + encode_uint32_vlq(2166) + b"\x00\x00"
    reply += (
        bytes([ElementID.ATTRIBUTE])
        + encode_uint32_vlq(233)
        + bytes([0x00, DataType.WSTRING])
        + encode_uint32_vlq(len(name))
        + name
    )
    return reply + ATTRIBUTE_7921 + bytes([ElementID.TERMINATING_OBJECT]) + bytes(4)


@pytest.mark.parametrize(
    "reply, name",
    [(S7_1500_V18, "plc2-1500-v18"), (S7_1200_V47, "plc1-1200-v47")],
)
def test_network_parameters_from_plc_replies(reply: bytes, name: str) -> None:
    assert parse_network_parameters(reply) == NetworkParameters("192.168.0.1", "255.255.255.0", "192.168.0.254", name)


def test_station_name_from_a_plc_reply() -> None:
    assert parse_station_name(_station_reply(b"PLC3-1500-V29")) == "PLC3-1500-V29"


def test_station_name_is_utf8() -> None:
    """A PLC sends names as UTF-8, as it does a block's (issue #325)."""
    assert parse_station_name(_station_reply("Förderband".encode())) == "Förderband"
    assert parse_station_name(_station_reply("Förderband".encode("latin-1"))) == "Förderband"


def test_station_name_absent() -> None:
    reply = b"\x00" + bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", 0x30) + encode_uint32_vlq(2166) + b"\x00\x00"
    assert parse_station_name(reply + ATTRIBUTE_7921 + bytes([ElementID.TERMINATING_OBJECT])) is None


@pytest.mark.parametrize(
    "parameters",
    [
        NetworkParameters("10.0.0.5", "255.0.0.0", "10.0.0.1", "a"),
        NetworkParameters("192.168.1.10", "255.255.255.0", "0.0.0.0", "plc-with-a-name-of-sixteen"),
        NetworkParameters("172.16.0.2", "255.255.0.0", "0.0.0.0", ""),
        NetworkParameters("172.16.0.2", "255.255.0.0", "0.0.0.0", None),
    ],
)
def test_records_round_trip(parameters: NetworkParameters) -> None:
    records = encode_network_parameter_records(parameters)
    assert all(len(record) % 4 == 0 for _, record in records)
    assert decode_network_parameter_records(records) == parameters


IP = bytes.fromhex("3000001001000000c0a80001ffffff00c0a800fe")
NAME = bytes.fromhex("a201000c01000000000300006162630000")[:-1]


@pytest.mark.parametrize(
    "records, message",
    [
        ([], "no IP record"),
        ([(4100, NAME)], "no IP record"),
        ([(4097, IP[:3])], "cut short"),
        ([(4097, IP[:-1])], "says 16 bytes but holds 15"),
        ([(4097, b"\x30\x01" + IP[2:])], "not an IP record"),
        ([(4097, IP[:4] + b"\x02" + IP[5:])], "not an IP record"),
        ([(4097, IP), (4100, b"\xa2\x02" + NAME[2:])], "not a name record"),
        ([(4097, IP), (4100, NAME[:8] + b"\x00\x05" + NAME[10:])], "a name of 5 bytes in 4"),
        ([(4097, IP), (4100, NAME[:-1] + b"\x01")], "a name of 3 bytes in 4"),
    ],
)
def test_malformed_records(records: list[tuple[int, bytes]], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        decode_network_parameter_records(records)


def test_other_records_are_skipped() -> None:
    records = [(4098, b"\xff"), (4097, IP), (4102, b""), (4100, NAME)]
    assert decode_network_parameter_records(records) == NetworkParameters("192.168.0.1", "255.255.255.0", "192.168.0.254", "abc")


def test_reply_without_the_parameters() -> None:
    reply = S7_1500_V18.replace(bytes.fromhex("a39c02"), bytes.fromhex("a39c01"))
    with pytest.raises(ValueError, match="attribute 3586"):
        parse_network_parameters(reply)
    with pytest.raises(ValueError, match="holds no object"):
        parse_network_parameters(b"\x00")


# -- Against the emulator --


@pytest.fixture()
def server() -> Generator[S7CommPlusServer, None, None]:
    srv = S7CommPlusServer()
    srv.start(port=0)
    time.sleep(0.1)
    yield srv
    srv.stop()


def test_client_reads_station_and_network(server: S7CommPlusServer) -> None:
    server.station_name = "Station_7"
    server.network_parameters = NetworkParameters("192.168.0.10", "255.255.255.0", "192.168.0.1", "station-7")
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.get_station_name() == "Station_7"
        assert client.get_network_parameters() == server.network_parameters
        assert len(client.program_objects()) >= 1  # the session goes on after the full CPU object


def test_async_client_reads_station_and_network(server: S7CommPlusServer) -> None:
    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=server.port)
            assert await client.get_station_name() == "PLC_1"
            assert await client.get_network_parameters() == NetworkParameters("192.168.0.1", "255.255.255.0", "0.0.0.0", "plc_1")

    asyncio.run(run())


def test_emulator_without_network_parameters(server: S7CommPlusServer) -> None:
    from s7commplus.error import S7ReturnValueError

    server.network_parameters = None
    server.station_name = None
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.get_station_name() is None
        with pytest.raises(S7ReturnValueError):
            client.get_network_parameters()
