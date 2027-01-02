"""Trace jobs and block watch jobs of a PLC ("TIS" jobs), without I/O.

.. warning:: This module is **experimental**. Only the reads of a PLC without trace jobs were tested on PLCs.

A trace job records tags in the PLC when its trigger comes; TIA Portal's trace editor shows it. A watch job reports the values
inside a block while it runs; TIA Portal's "Monitoring on" in the block editor uses one. What a job records, and when, is in
byte strings of an unpublished format: the *request* and the *trigger*, and for a trace the *interpretation*, which tells how to
read its samples. This module sends and returns them as they are. Take them from a trace that TIA Portal made (`Trace.request`,
`Trace.trigger`, `Trace.interpretation`) or from a recording of TIA Portal.

- RID 7 holds the trace jobs (class 8138), RID 116 the measurements saved on the memory card (class 8143).
- A job is enabled by writing its attribute 2687. Its result is in attribute 2695 and its samples are in attribute 8142.
- A watch job (class 2709) is an object of the session. It reports through a subscription of function class 1, which sends
  one notification for each credit it is given.

Source: the object and attribute ids, the layout of the subscription and the meaning of the first bytes of a result are those
of dotnetprojects/S7CommPlusDriver (``Core/Ids.cs``, ``S7CommPlusTisTraceSubscriptionService.cs``,
``S7CommPlusTisWatchSubscriptionService.cs`` and ``S7CommPlusTisTrace.cs``). A CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and
a CPU 1512SP F-1 PN FW V4.1.6, all with TLS, answer an EXPLORE of RID 7 with an empty container (lab, 2027-01-02).
"""

from __future__ import annotations

import datetime
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Optional

from .alarm import _attribute, _Blob, _Object, _udint_array, _wstring, explored_object
from .codec import encode_pvalue_blob
from .protocol import DataType, ElementID, Ids, ObjectId
from .subscription import SubscriptionNotification
from .vlq import encode_uint32_vlq

#: What a read of the trace jobs asks for, and what it asks for as well to have the results.
TRACE_ATTRIBUTES = (
    Ids.OBJECT_VARIABLE_TYPE_NAME,
    Ids.TIS_JOB_ENABLED_CONFIGURED,
    Ids.TIS_JOB_ENABLED,
    Ids.TIS_JOB_CONTINUING,
    Ids.TIS_JOB_CREATED,
    Ids.TIS_JOB_REQUEST,
    Ids.TIS_JOB_TRIGGER,
    Ids.TIS_JOB_BUFFER_SIZE,
    Ids.TIS_TRACE_JOB_CLIENT_DATA,
    Ids.TIS_TRACE_JOB_INTERPRETATION,
)
TRACE_RESULT_ATTRIBUTES = (Ids.TIS_JOB_RESULT, Ids.TIS_TRACE_JOB_SAMPLES)
STORED_TRACE_ATTRIBUTES = (
    Ids.OBJECT_VARIABLE_TYPE_NAME,
    Ids.TIS_MEASUREMENT_ACTIVATED,
    Ids.TIS_MEASUREMENT_INTERPRETATION,
    Ids.TIS_MEASUREMENT_BUFFER_SIZE,
    Ids.TIS_MEASUREMENT_SEQUENCE_NUMBER,
    Ids.TIS_MEASUREMENT_REQUEST,
    Ids.TIS_MEASUREMENT_SAVED,
    Ids.TIS_MEASUREMENT_TRIGGER,
)
STORED_TRACE_RESULT_ATTRIBUTES = (Ids.TIS_MEASUREMENT_RESULT, Ids.TIS_MEASUREMENT_SAMPLES)

_RESULT_REFERENCE, _CREDIT_REFERENCE, _ENABLED_REFERENCE = 9, 10, 11
_SUBSCRIPTION_RID = 0x7FFFC001
_TRACE_JOB_CLASS_FLAGS = 0x20
_SUBSCRIPTION_ATTRIBUTE_1055 = 1055  # of unknown meaning, sent as 0


@dataclass(frozen=True)
class Trace:
    """A trace job in a PLC.

    Attributes:
        object_id: The object it is in the PLC, which `Client.set_trace_enabled` and `Client.delete_trace` take.
        name: Its name.
        enabled: Whether it waits for its trigger or records; None when the PLC does not say.
        permanent: Whether it stays when the connection that made it ends; None when the PLC does not say.
        created: When it was made.
        buffer_size: The bytes reserved for its samples.
        request: What it records, as the PLC holds it.
        trigger: When it records, as the PLC holds it.
        interpretation: How to read its samples, as the PLC holds it.
        client_data: What the program that made it stored with it.
        result: The state of the recording as the PLC holds it; empty unless it was read.
        samples: The recorded samples as the PLC holds them; empty unless they were read.
    """

    object_id: int
    name: str
    enabled: Optional[bool]
    permanent: Optional[bool]
    created: Optional[datetime.datetime]
    buffer_size: Optional[int]
    request: bytes
    trigger: bytes
    interpretation: bytes
    client_data: bytes = b""
    result: bytes = b""
    samples: bytes = b""

    @property
    def completed(self) -> bool:
        """Whether the trigger came and the recording ended, by the first bytes of ``result``."""
        return len(self.result) > 18 and self.result[0] == 0x0C and all(self.result[16:19])


@dataclass(frozen=True)
class StoredTrace:
    """A trace measurement saved on the memory card of a PLC.

    Attributes:
        object_id: The object it is in the PLC, which `Client.delete_stored_trace` takes.
        name: Its name.
        activated: When its trace job was enabled.
        saved: When it was saved.
        sequence_number: Its number among those of the same trace.
        buffer_size: The bytes of its samples.
        request, trigger, interpretation, result, samples: As in `Trace`.
    """

    object_id: int
    name: str
    activated: Optional[datetime.datetime]
    saved: Optional[datetime.datetime]
    sequence_number: Optional[int]
    buffer_size: Optional[int]
    request: bytes
    trigger: bytes
    interpretation: bytes
    result: bytes = b""
    samples: bytes = b""


@dataclass(frozen=True)
class BlockWatchResult:
    """One report of a block watch job.

    Attributes:
        watch_id: The watch that `Client.create_block_watch` returned.
        sequence_number: The number of the notification.
        enabled: Whether the job is enabled; None when the PLC did not send it.
        data: The values, at the offsets its request gave them.
    """

    watch_id: int
    sequence_number: int
    enabled: Optional[bool]
    data: bytes

    def rlo(self, offset: int) -> Optional[bool]:
        """The result of logic operation of the watch point at ``offset``; None when the point was not reached.

        Raises:
            ValueError: If the data ends before ``offset`` + 4.
        """
        word = self._word(offset)
        return bool(word >> 31) if word else None

    def executions(self, offset: int) -> int:
        """How often the watch point at ``offset`` was reached.

        Raises:
            ValueError: If the data ends before ``offset`` + 4.
        """
        return self._word(offset) & 0x3FFFFFFF

    def _word(self, offset: int) -> int:
        if not 0 <= offset <= len(self.data) - 4:
            raise ValueError(f"No watch point at {offset} in {len(self.data)} bytes")
        return int.from_bytes(self.data[offset : offset + 4], "big")


def _bytes(obj: _Object, attribute: int) -> bytes:
    """A BLOB attribute, or the first of a sparse array of BLOBs that holds something; empty without it."""
    value = obj.attributes.get(attribute)
    blobs = [value[key] for key in sorted(value)] if isinstance(value, dict) else [value]
    return next((blob.value for blob in blobs if isinstance(blob, _Blob) and blob.value), b"")


def _typed(obj: _Object, attribute: int, wanted: type) -> Any:
    value = obj.attributes.get(attribute)
    return value if type(value) is wanted else None


def _time(obj: _Object, attribute: int) -> Optional[datetime.datetime]:
    """A Timestamp attribute, in nanoseconds since 1970 UTC; None without it or for a zero."""
    value = _typed(obj, attribute, int)
    if not value:
        return None
    return datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=value // 1000)


def _tree(obj: _Object) -> list[_Object]:
    found, pending = [], [obj]
    while pending:
        current = pending.pop()
        found.append(current)
        pending.extend(reversed(current.children))
    return found


def parse_traces(response: bytes) -> tuple[Trace, ...]:
    """The trace jobs, from an EXPLORE reply of `Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID`.

    The class of a trace job is said to differ by firmware, so every job with an interpretation counts.

    Raises:
        ValueError: If the reply is truncated or malformed.
    """
    return tuple(
        decode_trace(obj)
        for obj in _tree(explored_object(response, Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID))
        if obj.class_id == Ids.TIS_TRACE_JOB_CLASS_RID or Ids.TIS_TRACE_JOB_INTERPRETATION in obj.attributes
    )


def decode_trace(obj: _Object) -> Trace:
    """The trace job an object of class `Ids.TIS_TRACE_JOB_CLASS_RID` is."""
    enabled = _typed(obj, Ids.TIS_JOB_ENABLED, bool)
    return Trace(
        obj.relation_id,
        _typed(obj, Ids.OBJECT_VARIABLE_TYPE_NAME, str) or "",
        _typed(obj, Ids.TIS_JOB_ENABLED_CONFIGURED, bool) if enabled is None else enabled,
        _typed(obj, Ids.TIS_JOB_CONTINUING, bool),
        _time(obj, Ids.TIS_JOB_CREATED),
        _typed(obj, Ids.TIS_JOB_BUFFER_SIZE, int),
        _bytes(obj, Ids.TIS_JOB_REQUEST),
        _bytes(obj, Ids.TIS_JOB_TRIGGER),
        _bytes(obj, Ids.TIS_TRACE_JOB_INTERPRETATION),
        _bytes(obj, Ids.TIS_TRACE_JOB_CLIENT_DATA),
        _bytes(obj, Ids.TIS_JOB_RESULT),
        _bytes(obj, Ids.TIS_TRACE_JOB_SAMPLES),
    )


def parse_stored_traces(response: bytes) -> tuple[StoredTrace, ...]:
    """The saved measurements, from an EXPLORE reply of `Ids.NATIVE_THE_MEASUREMENT_CONTAINER_RID`.

    Raises:
        ValueError: If the reply is truncated or malformed.
    """
    return tuple(
        StoredTrace(
            obj.relation_id,
            _typed(obj, Ids.OBJECT_VARIABLE_TYPE_NAME, str) or "",
            _time(obj, Ids.TIS_MEASUREMENT_ACTIVATED),
            _time(obj, Ids.TIS_MEASUREMENT_SAVED),
            _typed(obj, Ids.TIS_MEASUREMENT_SEQUENCE_NUMBER, int),
            _typed(obj, Ids.TIS_MEASUREMENT_BUFFER_SIZE, int),
            _bytes(obj, Ids.TIS_MEASUREMENT_REQUEST),
            _bytes(obj, Ids.TIS_MEASUREMENT_TRIGGER),
            _bytes(obj, Ids.TIS_MEASUREMENT_INTERPRETATION),
            _bytes(obj, Ids.TIS_MEASUREMENT_RESULT),
            _bytes(obj, Ids.TIS_MEASUREMENT_SAMPLES),
        )
        for obj in _tree(explored_object(response, Ids.NATIVE_THE_MEASUREMENT_CONTAINER_RID))
        if obj.class_id == Ids.TIS_MEASUREMENT_CLASS_RID
    )


def _blob_attribute(attribute: int, value: bytes) -> bytes:
    return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute) + encode_pvalue_blob(value)


def _create(parent: int, rid: int, class_id: int, class_flags: int, body: bytes) -> bytes:
    """A CreateObject payload of one object in ``parent``."""
    payload = struct.pack(">I", parent) + bytes([0, DataType.UDINT, 0]) + bytes(4)
    payload += bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid)
    payload += encode_uint32_vlq(class_id) + encode_uint32_vlq(class_flags) + b"\x00"
    return payload + body + bytes([ElementID.TERMINATING_OBJECT]) + bytes(4)


def _check_blobs(**blobs: bytes) -> None:
    for name, blob in blobs.items():
        if not blob:
            raise ValueError(f"A job needs a {name}")


def create_trace_payload(
    name: str,
    request: bytes,
    trigger: bytes,
    interpretation: bytes,
    buffer_size: int,
    client_data: Optional[bytes] = None,
    permanent: bool = True,
) -> bytes:
    """The CreateObject payload of a trace job.

    Raises:
        ValueError: If a byte string is empty or the buffer size is not a UDInt.
    """
    _check_blobs(request=request, trigger=trigger, interpretation=interpretation)
    if not 0 <= buffer_size <= 0xFFFFFFFF:
        raise ValueError(f"buffer_size must be 0 to {0xFFFFFFFF}, got {buffer_size}")
    body = _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING, _wstring(name))
    body += _blob_attribute(Ids.TIS_JOB_REQUEST, request) + _blob_attribute(Ids.TIS_JOB_TRIGGER, trigger)
    body += _attribute(Ids.TIS_JOB_BUFFER_SIZE, DataType.UDINT, encode_uint32_vlq(buffer_size))
    body += _blob_attribute(Ids.TIS_TRACE_JOB_INTERPRETATION, interpretation)
    if client_data is not None:
        body += _blob_attribute(Ids.TIS_TRACE_JOB_CLIENT_DATA, client_data)
    if not permanent:  # a trace job is permanent unless told otherwise
        body += _attribute(Ids.TIS_JOB_CONTINUING, DataType.BOOL, b"\x00")
    container = Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID
    return _create(container, ObjectId.GET_NEW_RID_ON_SERVER, Ids.TIS_TRACE_JOB_CLASS_RID, _TRACE_JOB_CLASS_FLAGS, body)


def create_watch_payload(session_id: int, name: str, request: bytes, trigger: bytes) -> bytes:
    """The CreateObject payload of a block watch job.

    Raises:
        ValueError: If a byte string is empty.
    """
    _check_blobs(request=request, trigger=trigger)
    body = _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING, _wstring(name))
    body += _blob_attribute(Ids.TIS_JOB_REQUEST, request) + _blob_attribute(Ids.TIS_JOB_TRIGGER, trigger)
    body += _attribute(Ids.TIS_JOB_MODIFYING, DataType.BOOL, b"\x00")
    return _create(session_id, ObjectId.GET_NEW_RID_ON_SERVER, Ids.TIS_WATCH_JOB_CLASS_RID, 0, body)


def create_watch_subscription_payload(container_id: int, session_id: int, job_id: int, name: str) -> bytes:
    """The CreateObject payload of the subscription to a block watch job, with its reference object."""
    references = [0x80010000, 0, 3]
    for reference, attribute in (
        (_RESULT_REFERENCE, Ids.TIS_JOB_RESULT),
        (_CREDIT_REFERENCE, Ids.TIS_JOB_NOTIFICATION_CREDIT),
        (_ENABLED_REFERENCE, Ids.TIS_JOB_ENABLED),
    ):
        references += [0x80120001, reference, session_id, job_id, 0, attribute]
    body = _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING, _wstring(f"Subscription_{name}"))
    body += _attribute(Ids.SUBSCRIPTION_FUNCTION_CLASS_ID, DataType.USINT, b"\x01")
    body += _attribute(Ids.SUBSCRIPTION_MISSED_SENDINGS, DataType.UINT, bytes(2))
    body += _attribute(Ids.SUBSCRIPTION_SUBSYSTEM_ERROR, DataType.LINT, b"\x00")
    body += _attribute(Ids.SUBSCRIPTION_ROUTE_MODE, DataType.USINT, b"\x01")
    body += _attribute(Ids.SUBSCRIPTION_ACTIVE, DataType.BOOL, b"\x01")
    body += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.SUBSCRIPTION_REFERENCE_LIST) + _udint_array(references)
    body += _attribute(Ids.SUBSCRIPTION_CYCLE_TIME, DataType.UDINT, b"\x00")
    body += _attribute(Ids.SUBSCRIPTION_DISABLED, DataType.USINT, b"\x00")
    body += _attribute(Ids.SUBSCRIPTION_COUNT, DataType.USINT, b"\x00")
    body += _attribute(Ids.SUBSCRIPTION_CREDIT_LIMIT, DataType.INT, b"\xff\xff")
    body += _attribute(Ids.SUBSCRIPTION_TICKS, DataType.UINT, b"\xff\xff")
    body += _attribute(_SUBSCRIPTION_ATTRIBUTE_1055, DataType.USINT, b"\x00")
    body += bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", ObjectId.GET_NEW_RID_ON_SERVER)
    body += encode_uint32_vlq(Ids.TIS_SUBSCRIPTION_REF_CLASS_RID) + bytes(2)
    body += _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING, _wstring(f"TisSubscriptionRef_{name}"))
    body += _attribute(Ids.SUBSCRIPTION_REFERENCE_TRIGGER_MODE, DataType.USINT, b"\x01")
    body += _attribute(Ids.TIS_SUBSCRIPTION_REF_ADD_CREDIT, DataType.USINT, b"\x00")
    body += bytes([ElementID.RELATION]) + encode_uint32_vlq(Ids.TIS_SUBSCRIPTION_REF_JOB) + struct.pack(">I", job_id)
    body += bytes([ElementID.TERMINATING_OBJECT])
    return _create(container_id, _SUBSCRIPTION_RID, Ids.CLASS_SUBSCRIPTION, 0, body)


def watch_result(notification: SubscriptionNotification) -> BlockWatchResult:
    """The report a notification of a block watch's subscription carries."""
    enabled = notification.values.get(_ENABLED_REFERENCE)
    return BlockWatchResult(
        notification.subscription_id,
        notification.sequence_number,
        bool(enabled[0]) if enabled else None,
        notification.values.get(_RESULT_REFERENCE, b""),
    )


def _object(rid: int, class_id: int, attributes: dict[int, Any]) -> bytes:
    """An object with ``attributes``: byte strings, texts, Bools, UDInts and timestamps; those that are None are left out."""
    body = b""
    for attribute, value in attributes.items():
        if isinstance(value, bytes):
            body += _blob_attribute(attribute, value)
        elif isinstance(value, bool):
            body += _attribute(attribute, DataType.BOOL, bytes([value]))
        elif isinstance(value, int):
            body += _attribute(attribute, DataType.UDINT, encode_uint32_vlq(value))
        elif isinstance(value, str):
            body += _attribute(attribute, DataType.WSTRING, _wstring(value))
        elif isinstance(value, datetime.datetime):
            elapsed = value - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
            microseconds = elapsed // datetime.timedelta(microseconds=1)
            body += _attribute(attribute, DataType.TIMESTAMP, struct.pack(">Q", microseconds * 1000))
    header = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + encode_uint32_vlq(class_id) + bytes(2)
    return header + body + bytes([ElementID.TERMINATING_OBJECT])


def _container(rid: int, class_id: int, objects: Iterable[bytes]) -> bytes:
    return _object(rid, class_id, {})[:-1] + b"".join(objects) + bytes([ElementID.TERMINATING_OBJECT])


def encode_traces(traces: Iterable[Trace]) -> bytes:
    """The container that `parse_traces` reads back as ``traces``, for the emulator."""
    jobs = (
        _object(
            trace.object_id,
            Ids.TIS_TRACE_JOB_CLASS_RID,
            {
                Ids.OBJECT_VARIABLE_TYPE_NAME: trace.name,
                Ids.TIS_JOB_ENABLED: trace.enabled,
                Ids.TIS_JOB_CONTINUING: trace.permanent,
                Ids.TIS_JOB_CREATED: trace.created,
                Ids.TIS_JOB_BUFFER_SIZE: trace.buffer_size,
                Ids.TIS_JOB_REQUEST: trace.request,
                Ids.TIS_JOB_TRIGGER: trace.trigger,
                Ids.TIS_TRACE_JOB_INTERPRETATION: trace.interpretation,
                Ids.TIS_TRACE_JOB_CLIENT_DATA: trace.client_data,
                Ids.TIS_JOB_RESULT: trace.result,
                Ids.TIS_TRACE_JOB_SAMPLES: trace.samples,
            },
        )
        for trace in traces
    )
    return _container(Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID, Ids.TIS_JOB_CONTAINER_CLASS_RID, jobs)


def encode_stored_traces(traces: Iterable[StoredTrace]) -> bytes:
    """The container that `parse_stored_traces` reads back as ``traces``, for the emulator."""
    measurements = (
        _object(
            trace.object_id,
            Ids.TIS_MEASUREMENT_CLASS_RID,
            {
                Ids.OBJECT_VARIABLE_TYPE_NAME: trace.name,
                Ids.TIS_MEASUREMENT_ACTIVATED: trace.activated,
                Ids.TIS_MEASUREMENT_SAVED: trace.saved,
                Ids.TIS_MEASUREMENT_SEQUENCE_NUMBER: trace.sequence_number,
                Ids.TIS_MEASUREMENT_BUFFER_SIZE: trace.buffer_size,
                Ids.TIS_MEASUREMENT_REQUEST: trace.request,
                Ids.TIS_MEASUREMENT_TRIGGER: trace.trigger,
                Ids.TIS_MEASUREMENT_INTERPRETATION: trace.interpretation,
                Ids.TIS_MEASUREMENT_RESULT: trace.result,
                Ids.TIS_MEASUREMENT_SAMPLES: trace.samples,
            },
        )
        for trace in traces
    )
    return _container(Ids.NATIVE_THE_MEASUREMENT_CONTAINER_RID, 0, measurements)
