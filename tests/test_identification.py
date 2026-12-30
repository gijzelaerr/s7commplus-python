"""The CPU identification (I&M records, module name) and the PLC clock.

The request and reply bytes come from TIA Portal V21 captures of a CPU 1512SP
F-1 PN FW V1.8.4 and a CPU 1211C FW V4.5.2 (2026-12-01): the frames' data after
the transport flags, with the IntegrityId the connection inserts left out. The
PLC's serial number is replaced by a made-up one of the same length.
"""

from __future__ import annotations

import asyncio
import datetime
import time
from collections.abc import Generator

import pytest

from s7commplus import AsyncClient, Client, PlcIdentification
from s7commplus.error import S7ProtocolError, S7ReturnValueError
from s7commplus.identification import (
    MODULE_NAME_KEY,
    clock_from_reply,
    clock_read_payload,
    clock_write_payload,
    datetime_to_timestamp,
    identification_from_replies,
    identification_reads,
    parse_im0,
    parse_im1,
    parse_im2,
    parse_im3,
)
from s7commplus.protocol import Ids
from s7commplus.server import S7CommPlusServer, default_identification_records

UTC = datetime.timezone.utc
_QUALIFIER = "000004e88969001200000000896a001300896b00040000"

# GetVarSubStreamed of I&M0 (CPU 1512SP frame 22) and of the module name (frame 259).
IM0_REQUEST = bytes.fromhex("000000312004019d29" + _QUALIFIER + "000100000000")
MODULE_NAME_REQUEST = bytes.fromhex("000000322004018169" + _QUALIFIER + "000100000000")
# SetVariable of the clock to 2026-11-30 23:00:00 UTC (CPU 1512SP set-time frame 107).
SET_TIME_REQUEST = bytes.fromhex("00000032019275001018ecf4e152536000" + _QUALIFIER + "0000000000")
# The replies: ReturnValue 0, a zero byte, then the PValue (frames 23, 280, 278, 282 and 262).
SERIAL = b"S C-ABC123456789"
IM0_RECORD = bytes.fromhex("002000380100002a" + b"6ES7 512-1SK01-0AB0 ".hex() + SERIAL.hex() + "0003560108040000000000000101000e")
IM0_REPLY = bytes.fromhex("00000014003c") + IM0_RECORD
IM1_REPLY = bytes.fromhex(
    "00000014003c00210038010043505532202d205044202020202020202020202020202020202020202020202043505532202d204c4920202020202020202020202020"
)
IM2_REPLY = bytes.fromhex("000000140016002200120100323032362d31312d32362031323a3331")
IM3_REPLY = bytes.fromhex(
    "00000014003c00230038010043505532202d204149202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020"
)
MODULE_NAME_REPLY = bytes.fromhex("000000150d") + b"PLC2-1500-V18"
# The ReturnValue a CPU 1211C sent for a read it refused before a login (frame 39).
ACCESS_DENIED_REPLY = bytes.fromhex("d7fd90b08089d3ff9c00")


def test_requests_match_tia() -> None:
    reads = dict(identification_reads())
    assert reads[Ids.IM0_DATA] == IM0_REQUEST
    assert reads[MODULE_NAME_KEY] == MODULE_NAME_REQUEST
    assert list(reads) == [Ids.IM0_DATA, Ids.IM1_DATA, Ids.IM2_DATA, Ids.IM3_DATA, MODULE_NAME_KEY]
    assert clock_write_payload(datetime.datetime(2026, 11, 30, 23, tzinfo=UTC)) == SET_TIME_REQUEST


def test_the_clock_is_written_in_utc() -> None:
    local = datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=1)))
    assert clock_write_payload(local) == SET_TIME_REQUEST


def test_identification_from_tia_replies() -> None:
    replies = {
        Ids.IM0_DATA: IM0_REPLY,
        Ids.IM1_DATA: IM1_REPLY,
        Ids.IM2_DATA: IM2_REPLY,
        Ids.IM3_DATA: IM3_REPLY,
        MODULE_NAME_KEY: MODULE_NAME_REPLY,
    }
    assert identification_from_replies(replies) == PlcIdentification(
        order_number="6ES7 512-1SK01-0AB0",
        serial_number=SERIAL.decode(),
        hardware_revision=3,
        firmware="V1.8.4",
        plant_designation="CPU2 - PD",
        location="CPU2 - LI",
        installation_date="2026-11-26 12:31",
        additional_information="CPU2 - AI",
        module_name="PLC2-1500-V18",
    )


def test_a_refused_read_leaves_its_fields_none(caplog: pytest.LogCaptureFixture) -> None:
    replies = {Ids.IM0_DATA: IM0_REPLY, Ids.IM1_DATA: ACCESS_DENIED_REPLY, MODULE_NAME_KEY: ACCESS_DENIED_REPLY}
    caplog.set_level("INFO", logger="s7commplus.identification")
    result = identification_from_replies(replies)
    assert result.serial_number == SERIAL.decode() and result.firmware == "V1.8.4"
    assert result.plant_designation is None and result.location is None and result.module_name is None
    assert "ACCESS_DENIED" in caplog.text


@pytest.mark.parametrize("empty", [Ids.IM1_DATA, Ids.IM2_DATA, Ids.IM3_DATA])
def test_an_empty_record_leaves_its_fields_none(empty: int, caplog: pytest.LogCaptureFixture) -> None:
    replies = {Ids.IM0_DATA: IM0_REPLY, Ids.IM1_DATA: IM1_REPLY, Ids.IM2_DATA: IM2_REPLY, Ids.IM3_DATA: IM3_REPLY}
    replies[empty] = bytes.fromhex("000000140000")
    caplog.set_level("INFO", logger="s7commplus.identification")
    result = identification_from_replies(replies)
    assert result.firmware == "V1.8.4"
    assert (result.plant_designation is None) == (empty == Ids.IM1_DATA)
    assert (result.installation_date is None) == (empty == Ids.IM2_DATA)
    assert (result.additional_information is None) == (empty == Ids.IM3_DATA)
    assert "is empty" in caplog.text


def test_an_empty_im0_record_is_still_an_error() -> None:
    replies = {Ids.IM0_DATA: bytes.fromhex("000000140000"), Ids.IM1_DATA: IM1_REPLY}
    with pytest.raises(S7ProtocolError, match="I&M record 0x0020 is 0 bytes"):
        identification_from_replies(replies)


@pytest.mark.parametrize(
    "reply",
    [
        bytes.fromhex("00000014003c") + IM0_RECORD[:-1],  # cut short
        bytes.fromhex("00000014003b") + IM0_RECORD[:59],  # record shorter than I&M0
        bytes.fromhex("000000150d") + b"PLC2-1500-V18",  # a WString where a BLOB belongs
    ],
)
def test_malformed_identification_replies(reply: bytes) -> None:
    with pytest.raises(S7ProtocolError):
        identification_from_replies({Ids.IM0_DATA: reply})


def test_module_name_must_be_a_wstring() -> None:
    with pytest.raises(S7ProtocolError, match="WString"):
        identification_from_replies({MODULE_NAME_KEY: IM0_REPLY})


def test_im_records_check_their_block_type() -> None:
    with pytest.raises(ValueError, match="0x0020"):
        parse_im0(IM1_REPLY[6:])
    with pytest.raises(ValueError, match="0x0021"):
        parse_im1(IM3_REPLY[6:])
    with pytest.raises(ValueError, match="0x0022"):
        parse_im2(IM0_RECORD)
    with pytest.raises(ValueError, match="0x0023"):
        parse_im3(IM1_REPLY[6:])


def test_im0_firmware_prefix() -> None:
    assert parse_im0(IM0_RECORD).firmware == "V1.8.4"
    assert parse_im0(IM0_RECORD[:46] + b"R" + IM0_RECORD[47:]).firmware == "R1.8.4"
    with pytest.raises(ValueError, match="prefix"):
        parse_im0(IM0_RECORD[:46] + b"\x00" + IM0_RECORD[47:])


def test_blank_text_fields_are_empty() -> None:
    record = default_identification_records(plant_designation="", location="")[Ids.IM1_DATA]
    assert parse_im1(record) == ("", "")


def test_clock_reply() -> None:
    reply = bytes.fromhex("00001018ecf4e152536000")
    assert clock_from_reply(reply) == datetime.datetime(2026, 11, 30, 23, tzinfo=UTC)
    with pytest.raises(S7ReturnValueError):
        clock_from_reply(ACCESS_DENIED_REPLY)
    with pytest.raises(S7ProtocolError):
        clock_from_reply(bytes.fromhex("000000150d") + b"PLC2-1500-V18")


def test_clock_read_request() -> None:
    assert clock_read_payload() == bytes.fromhex("000000322004019275" + _QUALIFIER + "000100000000")


def test_clock_keeps_microseconds() -> None:
    value = datetime.datetime(2026, 11, 30, 23, 0, 0, 123456, tzinfo=UTC)
    assert datetime_to_timestamp(value) == 0x18ECF4E152536000 + 123_456_000


@pytest.mark.parametrize(
    "value",
    [datetime.datetime(2026, 12, 1), datetime.datetime(1969, 12, 31, 23, 59, tzinfo=UTC)],
)
def test_clock_write_refuses(value: datetime.datetime) -> None:
    with pytest.raises(ValueError):
        clock_write_payload(value)


# -- Against the emulator --


@pytest.fixture()
def server() -> Generator[S7CommPlusServer, None, None]:
    srv = S7CommPlusServer()
    srv.start(port=0)
    time.sleep(0.1)
    yield srv
    srv.stop()


EMULATOR_IDENTIFICATION = PlcIdentification(
    order_number="6ES7 215-1AG40-0XB0",
    serial_number="S C-EMULATOR0001",
    hardware_revision=5,
    firmware="V4.2.0",
    plant_designation="Plant",
    location="Location",
    installation_date="2026-01-01 00:00",
    additional_information="Emulator",
    module_name="PLC_1",
)


def test_client_reads_identification_and_sets_the_clock(server: S7CommPlusServer) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.read_identification() == EMULATOR_IDENTIFICATION
        new_time = datetime.datetime(2030, 1, 2, 3, 4, 5, 678000, tzinfo=UTC)
        client.set_plc_time(new_time)
        assert client.get_plc_time() == new_time
        assert server.plc_time_ns == datetime_to_timestamp(new_time)


def test_client_with_refused_reads(server: S7CommPlusServer) -> None:
    server.refused_reads = {Ids.IM1_DATA, Ids.IM3_DATA, Ids.OBJECT_VARIABLE_TYPE_NAME, Ids.CPU_COMMON_TIME}
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        result = client.read_identification()
        assert result.serial_number == "S C-EMULATOR0001" and result.installation_date == "2026-01-01 00:00"
        assert result.plant_designation is None and result.additional_information is None and result.module_name is None
        with pytest.raises(S7ReturnValueError, match="ACCESS_DENIED"):
            client.get_plc_time()
        with pytest.raises(S7ReturnValueError):
            client.set_plc_time(datetime.datetime.now(UTC))


def test_async_client_reads_identification_and_sets_the_clock(server: S7CommPlusServer) -> None:
    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=server.port)
            assert await client.read_identification() == EMULATOR_IDENTIFICATION
            new_time = datetime.datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)
            await client.set_plc_time(new_time)
            assert await client.get_plc_time() == new_time
            with pytest.raises(ValueError):
                await client.set_plc_time(datetime.datetime(2030, 1, 2))

    asyncio.run(run())
