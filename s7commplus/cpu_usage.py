"""The CPU's cycle time and memory usage, without I/O.

.. warning:: This module is **experimental** and may change.

TIA Portal's "Online & diagnostics" pages "Cycle time" and "Memory" follow these variables with a
subscription. The clients read them once instead, with one GetMultiVariables for each object:

- theCPUexecUnit (52): the cycle times, TimeSpans in nanoseconds
- theCPUcommon (50): the load, work and retain memory in bytes. An S7-1500 splits the work memory into code and
  data; an S7-1200 answers 0 for these.
- the card reader/writer (51): the size and use of an S7-1500's memory card. TIA shows these two as the load
  memory; the load memory in use that theCPUcommon of the same CPU reports is a smaller number of unknown meaning.

Source: TIA Portal V21 captures of a CPU 1512SP F-1 PN FW V1.8.4 and a CPU 1215C FW V4.0 (2026-12-30), compared with
the two pages. TIA does not read the card on the S7-1200. A CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a
CPU 1512SP F-1 PN FW V4.1.6 (TLS) answer the same requests. The variables have no known names; `Ids` names them after
the row of the page each value matched.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Optional

from .codec import decode_pvalue_to_bytes, encode_object_qualifier, parse_or_raise_for_return_value
from .error import S7ProtocolError
from .protocol import DataType, Ids
from .vlq import decode_uint32_vlq, decode_uint64_vlq, encode_uint32_vlq

#: The variables of theCPUexecUnit that `CycleTime` holds.
CYCLE_TIME_VARIABLES = (
    Ids.CPU_EXEC_UNIT_CYCLE_MONITORING_TIME,
    Ids.CPU_EXEC_UNIT_MINIMUM_CYCLE_TIME,
    Ids.CPU_EXEC_UNIT_LONGEST_CYCLE_TIME,
    Ids.CPU_EXEC_UNIT_SHORTEST_CYCLE_TIME,
    Ids.CPU_EXEC_UNIT_CURRENT_CYCLE_TIME,
)
#: The variables of theCPUcommon that `MemoryUsage` holds.
MEMORY_VARIABLES = (
    Ids.CPU_COMMON_LOAD_MEMORY_SIZE,
    Ids.CPU_COMMON_LOAD_MEMORY_USED,
    Ids.CPU_COMMON_RETAIN_MEMORY_SIZE,
    Ids.CPU_COMMON_RETAIN_MEMORY_USED,
    Ids.CPU_COMMON_WORK_MEMORY_SIZE,
    Ids.CPU_COMMON_WORK_MEMORY_USED,
    Ids.CPU_COMMON_CODE_MEMORY_SIZE,
    Ids.CPU_COMMON_DATA_MEMORY_SIZE,
    Ids.CPU_COMMON_DATA_MEMORY_USED,
    Ids.CPU_COMMON_CODE_MEMORY_USED,
)
#: The variables of the card reader/writer that `MemoryUsage` holds.
MEMORY_CARD_VARIABLES = (Ids.CARD_READER_WRITER_CARD_SIZE, Ids.CARD_READER_WRITER_CARD_USED)


@dataclass(frozen=True)
class CycleTime:
    """The cycle time of the CPU, in milliseconds. A value the PLC did not send is None.

    Attributes:
        current: The current or last cycle time.
        shortest: The shortest cycle time measured.
        longest: The longest cycle time measured.
        minimum: The configured minimum cycle time; 0 when none is set.
        monitoring: The configured cycle monitoring time.
    """

    current: Optional[float] = None
    shortest: Optional[float] = None
    longest: Optional[float] = None
    minimum: Optional[float] = None
    monitoring: Optional[float] = None


@dataclass(frozen=True)
class MemoryArea:
    """The size of one of the CPU's memories and how much of it is in use, in bytes."""

    total: int
    used: int

    @property
    def free(self) -> int:
        """The bytes not in use."""
        return self.total - self.used


@dataclass(frozen=True)
class MemoryUsage:
    """How much of the CPU's memories is in use. A memory the PLC does not report is None.

    Attributes:
        load: The load memory: the memory card of an S7-1500.
        work: The work memory; on an S7-1500 for code and data together.
        code: An S7-1500's work memory for code.
        data: An S7-1500's work memory for data.
        retain: The retain memory.
    """

    load: Optional[MemoryArea] = None
    work: Optional[MemoryArea] = None
    code: Optional[MemoryArea] = None
    data: Optional[MemoryArea] = None
    retain: Optional[MemoryArea] = None


def variables_read_payload(object_id: int, variables: Sequence[int], protocol_version: int) -> bytes:
    """The GetMultiVariables payload that reads several variables of one object, as TIA sends it."""
    payload = struct.pack(">I", object_id) + encode_uint32_vlq(len(variables)) + encode_uint32_vlq(len(variables))
    payload += b"".join(encode_uint32_vlq(variable) for variable in variables)
    return payload + encode_object_qualifier(protocol_version=protocol_version) + struct.pack(">I", 0)


def variables_from_reply(reply: bytes, variables: Sequence[int], operation: Optional[str] = None) -> dict[int, int]:
    """The integer value of each of ``variables`` the PLC answered, from the reply to `variables_read_payload`.

    A variable the PLC refused is left out. When it answered none, the refusal is raised if
    ``operation`` names the read, and else every variable is left out.

    Raises:
        S7ReturnValueError: If the PLC refused a read that ``operation`` names.
        S7ProtocolError: If the reply is malformed.
    """
    try:
        _return_value, offset = decode_uint64_vlq(reply, 0)
        values: dict[int, int] = {}
        while offset < len(reply):
            item, consumed = decode_uint32_vlq(reply, offset)
            offset += consumed
            if item == 0:
                break
            if item > len(variables):
                raise ValueError(f"unexpected item {item}")
            flags, datatype = reply[offset], reply[offset + 1]
            raw, consumed = decode_pvalue_to_bytes(reply, offset)
            offset += consumed
            if flags != 0 or datatype not in _SIZES or len(raw) != _SIZES[DataType(datatype)]:
                raise ValueError(f"variable {variables[item - 1]} has datatype 0x{datatype:02X} and flags 0x{flags:02X}")
            values[variables[item - 1]] = int.from_bytes(raw, "big", signed=datatype in (DataType.DINT, DataType.TIMESPAN))
    except (ValueError, IndexError, struct.error) as error:
        raise S7ProtocolError(f"Malformed reply to a read of CPU variables: {error}") from error
    if not values and operation is not None:
        parse_or_raise_for_return_value(reply, operation)
    return values


_SIZES = {DataType.UDINT: 4, DataType.DINT: 4, DataType.ULINT: 8, DataType.TIMESPAN: 8}


def cycle_time_from_values(values: Mapping[int, int]) -> CycleTime:
    """The cycle times among the values of `CYCLE_TIME_VARIABLES`."""

    def milliseconds(variable: int) -> Optional[float]:
        return values[variable] / 1_000_000 if variable in values else None

    return CycleTime(
        current=milliseconds(Ids.CPU_EXEC_UNIT_CURRENT_CYCLE_TIME),
        shortest=milliseconds(Ids.CPU_EXEC_UNIT_SHORTEST_CYCLE_TIME),
        longest=milliseconds(Ids.CPU_EXEC_UNIT_LONGEST_CYCLE_TIME),
        minimum=milliseconds(Ids.CPU_EXEC_UNIT_MINIMUM_CYCLE_TIME),
        monitoring=milliseconds(Ids.CPU_EXEC_UNIT_CYCLE_MONITORING_TIME),
    )


def memory_usage_from_values(values: Mapping[int, int]) -> MemoryUsage:
    """The memories among the values of `MEMORY_VARIABLES` and `MEMORY_CARD_VARIABLES`."""

    def area(size: int, used: int) -> Optional[MemoryArea]:
        # an S7-1200 answers 0 for the size of a memory it does not have
        return MemoryArea(values[size], values[used]) if values.get(size) and used in values else None

    card = area(Ids.CARD_READER_WRITER_CARD_SIZE, Ids.CARD_READER_WRITER_CARD_USED)
    code = area(Ids.CPU_COMMON_CODE_MEMORY_SIZE, Ids.CPU_COMMON_CODE_MEMORY_USED)
    load = area(Ids.CPU_COMMON_LOAD_MEMORY_SIZE, Ids.CPU_COMMON_LOAD_MEMORY_USED)
    return MemoryUsage(
        load=card if card is not None and code is not None else load,
        work=area(Ids.CPU_COMMON_WORK_MEMORY_SIZE, Ids.CPU_COMMON_WORK_MEMORY_USED),
        code=code,
        data=area(Ids.CPU_COMMON_DATA_MEMORY_SIZE, Ids.CPU_COMMON_DATA_MEMORY_USED),
        retain=area(Ids.CPU_COMMON_RETAIN_MEMORY_SIZE, Ids.CPU_COMMON_RETAIN_MEMORY_USED),
    )
