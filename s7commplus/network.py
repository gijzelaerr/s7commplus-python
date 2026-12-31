"""The PLC's station name and the network parameters of its PROFINET interface, from EXPLORE replies.

.. warning:: This module is **experimental** and may change.

Sources: read-only EXPLOREs, every attribute, of a CPU 1211C FW V4.7, a CPU 1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN
FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6 (lab, 2026-12-15 and 2026-12-17; issue #298):

- RID ``0x30`` (class 2166, the CPU) carries the station name in ObjectVariableTypeName (233), as TIA Portal's
  device name, e.g. ``PLC_1``. RID ``0x32`` (class 2436) carries the same name, RID ``0x31`` (class 3417) with a
  leading space.
- RID ``0x4D`` (class 3589, "Network Parameters") is the PROFINET interface X1. Its attributes 3586, 3587 and 3588
  are sparse arrays of BLOBs, each element one record: a type (UInt16), a length (UInt16) and that many bytes.
  Record 4097 (type ``0x3000``) holds a 4-byte prefix ``01000000`` and the IP address, subnet mask and router;
  record 4100 (type ``0xA201``) a 4-byte prefix, the PROFINET device name's length (UInt16), two zero bytes and
  the name, padded with zeros to four bytes. 3586 and 3587 agree on the S7-1500s; which of the three is the
  configured and which the active setting is not known, so only 3586 is read here. No reply holds the MAC address.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Optional

from .block_properties import _object_attributes
from .codec import decode_object_name, decode_pvalue_sparse_array, decode_pvalue_to_bytes
from .protocol import DataType

#: The CPU object, which names the station.
STATION_RID = 0x30
#: The network parameters of the PROFINET interface X1.
NETWORK_PARAMETERS_RID = 0x4D
#: ObjectVariableTypeName, the station name of the CPU object.
STATION_NAME_ATTRIBUTE = 233
#: The interface's parameter records (3587 and 3588 hold more or fewer of the same records).
NETWORK_PARAMETERS_ATTRIBUTE = 3586
#: Record keys and types of `NETWORK_PARAMETERS_ATTRIBUTE`.
IP_RECORD_KEY = 4097
IP_RECORD_TYPE = 0x3000
NAME_RECORD_KEY = 4100
NAME_RECORD_TYPE = 0xA201

_RECORD_PREFIX = b"\x01\x00\x00\x00"


@dataclass(frozen=True)
class NetworkParameters:
    """The IP settings and PROFINET device name of a PLC's interface.

    Attributes:
        ip_address: The interface's IPv4 address, e.g. ``"192.168.0.1"``.
        subnet_mask: Its subnet mask, e.g. ``"255.255.255.0"``.
        router: The router (default gateway); ``"0.0.0.0"`` when none is set.
        device_name: The PROFINET device name, e.g. ``"plc_1"``; None when the PLC sent no name record.
    """

    ip_address: str
    subnet_mask: str
    router: str
    device_name: Optional[str] = None


def decode_network_parameter_records(elements: list[tuple[int, bytes]]) -> NetworkParameters:
    """The network parameters in the records of attribute 3586, as `decode_pvalue_sparse_array` gives them.

    Records with other keys are skipped.

    Raises:
        ValueError: If a record is cut short, its length or type is not the one its key has, or there is no
            IP record.
    """
    addresses: Optional[tuple[str, str, str]] = None
    name: Optional[str] = None
    for key, record in elements:
        if key not in (IP_RECORD_KEY, NAME_RECORD_KEY):
            continue
        if len(record) < 4:
            raise ValueError(f"Network parameter record {key} is cut short")
        record_type, length = struct.unpack_from(">HH", record)
        payload = record[4:]
        if length != len(payload):
            raise ValueError(f"Network parameter record {key} says {length} bytes but holds {len(payload)}")
        if key == IP_RECORD_KEY:
            if record_type != IP_RECORD_TYPE or length != 16 or payload[:4] != _RECORD_PREFIX:
                raise ValueError(f"Network parameter record {key} is not an IP record (type 0x{record_type:04X})")
            ip, mask, router = (str(ipaddress.IPv4Address(payload[i : i + 4])) for i in (4, 8, 12))
            addresses = (ip, mask, router)
        else:
            if record_type != NAME_RECORD_TYPE or length < 8 or payload[:4] != _RECORD_PREFIX:
                raise ValueError(f"Network parameter record {key} is not a name record (type 0x{record_type:04X})")
            (size,) = struct.unpack_from(">H", payload, 4)
            if 8 + size > length or any(payload[8 + size :]):
                raise ValueError(f"Network parameter record {key} has a name of {size} bytes in {length - 8}")
            name = payload[8 : 8 + size].decode("ascii")
    if addresses is None:
        raise ValueError("The network parameters have no IP record")
    return NetworkParameters(*addresses, device_name=name)


def encode_network_parameter_records(parameters: NetworkParameters) -> list[tuple[int, bytes]]:
    """The records `decode_network_parameter_records` reads back as `parameters`, laid out as a PLC sends them."""
    addresses = b"".join(
        ipaddress.IPv4Address(text).packed for text in (parameters.ip_address, parameters.subnet_mask, parameters.router)
    )
    records = [(IP_RECORD_KEY, struct.pack(">HH", IP_RECORD_TYPE, 16) + _RECORD_PREFIX + addresses)]
    if parameters.device_name is not None:
        name = parameters.device_name.encode("ascii")
        body = _RECORD_PREFIX + struct.pack(">HH", len(name), 0) + name
        body += bytes(-len(body) % 4)
        records.append((NAME_RECORD_KEY, struct.pack(">HH", NAME_RECORD_TYPE, len(body)) + body))
    return records


def parse_station_name(response: bytes) -> Optional[str]:
    """The station name in an EXPLORE reply of the CPU object (`STATION_RID`); None when the reply does not carry it.

    Raises:
        ValueError: If the reply holds no such object or is cut short inside it.
    """
    _class_id, _class_flags, attributes = _object_attributes(response, STATION_RID)
    found = attributes.get(STATION_NAME_ATTRIBUTE)
    if found is None:
        return None
    value, _ = decode_pvalue_to_bytes(response, found[2])
    return decode_object_name(value)


def parse_network_parameters(response: bytes) -> NetworkParameters:
    """The network parameters in an EXPLORE reply of `NETWORK_PARAMETERS_RID`.

    Raises:
        ValueError: If the reply holds no such object, does not carry attribute 3586 as a sparse array of BLOBs,
            or its records are malformed (see `decode_network_parameter_records`).
    """
    _class_id, _class_flags, attributes = _object_attributes(response, NETWORK_PARAMETERS_RID)
    found = attributes.get(NETWORK_PARAMETERS_ATTRIBUTE)
    if found is None:
        raise ValueError("The reply does not carry the network parameters (attribute 3586)")
    if found[1] != DataType.BLOB:
        raise ValueError(f"Network parameters of datatype 0x{found[1]:02X}, expected a sparse array of BLOBs")
    elements, _ = decode_pvalue_sparse_array(response, found[2])
    return decode_network_parameter_records(elements)
