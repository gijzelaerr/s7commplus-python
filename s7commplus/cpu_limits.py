"""How much a CPU lets its clients ask for, without I/O.

.. warning:: This module is **experimental** and may change.

The root object (RID 201) holds two arrays of DInts: the limits of the CPU (attribute 1037) and how much of each is free
(attribute 1081). One GetMultiVariables reads the elements of both.

Source: the ids and the meaning of each element are those of dotnetprojects/S7CommPlusDriver (``S7CommPlusConnection.cs``).
Read from a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6, all with TLS (lab, 2027-01-02):
50 tags in a request for the S7-1200 and 100 for the S7-1500s. 50 is what a CPU 1215C FW V4.2 was seen to accept as well.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Optional

from .codec import encode_item_address, encode_object_qualifier
from .protocol import Ids
from .vlq import encode_uint32_vlq

#: The array and element of each limit, in the order of the fields of `CommunicationLimits`.
LIMIT_VARIABLES: tuple[tuple[int, int], ...] = (
    (Ids.SYSTEM_LIMITS, 1000),
    (Ids.SYSTEM_LIMITS, 1001),
    (Ids.SYSTEM_LIMITS, 0),
    (Ids.FREE_ITEMS, 0),
    (Ids.SYSTEM_LIMITS, 1),
    (Ids.FREE_ITEMS, 1),
    (Ids.SYSTEM_LIMITS, 2),
    (Ids.FREE_ITEMS, 2),
)


@dataclass(frozen=True)
class CommunicationLimits:
    """What a CPU lets its clients ask for. A limit the PLC did not send is None.

    Attributes:
        tags_per_read: The most tags one read request may hold.
        tags_per_write: The most tags one write request may hold.
        subscriptions: The most subscriptions of all clients together.
        subscriptions_free: How many of them are free.
        subscribed_tags: The most tags in all subscriptions together.
        subscribed_tags_free: How many of them are free.
        subscription_memory: The memory for subscriptions, in bytes.
        subscription_memory_free: How much of it is free.
    """

    tags_per_read: Optional[int] = None
    tags_per_write: Optional[int] = None
    subscriptions: Optional[int] = None
    subscriptions_free: Optional[int] = None
    subscribed_tags: Optional[int] = None
    subscribed_tags_free: Optional[int] = None
    subscription_memory: Optional[int] = None
    subscription_memory_free: Optional[int] = None


def limits_read_payload(protocol_version: int) -> bytes:
    """The GetMultiVariables payload that reads `LIMIT_VARIABLES`."""
    addresses = [
        encode_item_address(access_area=Ids.OBJECT_ROOT_RID, access_sub_area=array, lids=[element])
        for array, element in LIMIT_VARIABLES
    ]
    payload = struct.pack(">I", 0) + encode_uint32_vlq(len(addresses))
    payload += encode_uint32_vlq(sum(field_count for _, field_count in addresses))
    payload += b"".join(address for address, _ in addresses)
    return payload + encode_object_qualifier(protocol_version=protocol_version) + struct.pack(">I", 0)


def limits_from_values(values: Mapping[int, int]) -> CommunicationLimits:
    """The limits from the value of each index of `LIMIT_VARIABLES` the PLC answered."""
    return CommunicationLimits(*(values.get(index) for index in range(len(LIMIT_VARIABLES))))
