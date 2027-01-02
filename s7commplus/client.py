"""S7CommPlus client for S7-1200/1500 PLCs.

Reference: thomas-v2/S7CommPlusDriver (C#, LGPL-3.0)
"""

import dataclasses
import datetime
import functools
import logging
import struct
import threading
import time
import warnings
from collections import deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from typing import Any, Concatenate, Literal, Optional, ParamSpec, TypeAlias, TypeVar

from .devices import DeviceInfo
from .cpu_limits import LIMIT_VARIABLES, CommunicationLimits, limits_from_values, limits_read_payload
from .cpu_usage import (
    CYCLE_TIME_VARIABLES,
    MEMORY_CARD_VARIABLES,
    MEMORY_VARIABLES,
    CycleTime,
    MemoryUsage,
    cycle_time_from_values,
    memory_usage_from_values,
    variables_from_reply,
    variables_read_payload,
)
from .identification import (
    PlcIdentification,
    clock_from_reply,
    clock_read_payload,
    clock_write_payload,
    identification_from_replies,
    identification_reads,
)
from .error import (
    S7Error,
    S7ConnectionError,
    S7NotConnectedError,
    S7ProtocolError,
    S7RequestError,
    S7ReturnValueError,
    S7SubscriptionError,
    S7TimeoutError,
    S7TlsHandshakeError,
    S7WriteError,
)

from . import typeinfo
from .alarm import (
    Alarm,
    AlarmClass,
    AlarmNotification,
    AlarmText,
    LanguageId,
    build_alarm_explore_request,
    build_alarm_subscription_request,
    build_delete_alarm_subscription_request,
    parse_alarm_classes,
    parse_alarm_explore_response,
    parse_alarm_notification,
)
from .blob_decompressor import find_and_decompress
from .program_structure import ProgramStructure, parse_program_structure
from .text_library import (
    PRODIAG_TEXT_LISTS,
    TextList,
    TextLists,
    parse_alarm_texts,
    parse_languages,
    parse_text_list_names,
    parse_text_lists,
)
from .trace import (
    STORED_TRACE_ATTRIBUTES,
    STORED_TRACE_RESULT_ATTRIBUTES,
    TRACE_ATTRIBUTES,
    TRACE_RESULT_ATTRIBUTES,
    BlockWatchResult,
    StoredTrace,
    Trace,
    create_trace_payload,
    create_watch_payload,
    create_watch_subscription_payload,
    parse_stored_traces,
    parse_traces,
    watch_result,
)
from .network import (
    NETWORK_PARAMETERS_ATTRIBUTE,
    NETWORK_PARAMETERS_RID,
    STATION_NAME_ATTRIBUTE,
    STATION_RID,
    NetworkParameters,
    parse_network_parameters,
    parse_station_name,
)
from .block_properties import (
    BLOCK_PROPERTY_ATTRIBUTES,
    BLOCK_TYPES,
    BlockProperties,
    block_type_of,
    DataBlockKind,
    datablock_kind_from_type_info,
    failsafe_from_class_flags,
    parse_block_properties,
)
from .comments import CommentCollector, Comments, collect_comments
from .codec import (
    decode_object_name,
    decode_pvalue_to_bytes,
    encode_item_address,
    encode_object_qualifier,
    encode_pvalue_blob,
    PValueArray,
    encode_pvalue_array,
    encode_pvalue_typed,
    parse_create_object_session_id,
    parse_or_raise_for_return_value,
    skip_typed_value,
)
from .catalog import SymbolCatalog, SymbolicTag, TagResult, _browse_entry, _write_type
from .values import assemble, split
from .connection import (
    FamilyOnlyFingerprintError,
    S7CommPlusConnection,
    SessionKeyCandidateRejectedError,
    _build_set_operating_state_payload,
    _build_set_variable_payload,
    _check_certificate_choice,
    _check_certificate_pin,
    _check_username,
    _check_plaintext_fallback,
    _check_timeout,
    _resolve_use_tls,
    _request_frame_overhead,
)
from .protocol import (
    OperatingStateRequest,
    OPERATING_STATE_RUN_OBSERVED,
    OPERATING_STATE_STOP_OBSERVED,
    DataType,
    ElementID,
    FunctionCode,
    Ids,
    ProtocolVersion,
    ReturnValue,
    ServiceResult,
    block_language_name,
    check_session_role,
    remote_tsap_for_connection_type,
)
from .snapshot import (
    PARTS,
    DataBlockSnapshot,
    begin_load_payload,
    check_layout,
    check_load_started,
    end_load_payload,
    layout_from_replies,
    layout_payloads,
    part_from_reply,
    part_payload,
    part_size_from_reply,
    part_size_payload,
    part_write_payloads,
)
from .subscription import (
    SubscriptionDiagnostics,
    SubscriptionItem,
    SubscriptionNotification,
    SubscriptionRegistry,
    SubscriptionRestoreResult,
    build_delete_subscription_request,
    build_subscription_request,
    notification_subscription_id,
    parse_subscription_notification,
)
from .vlq import decode_int32_vlq, decode_uint32_vlq, decode_uint64_vlq, encode_uint32_vlq

logger = logging.getLogger(__name__)

_LEGACY_KEY_CACHE: dict[tuple[str, int], str] = {}

_T = TypeVar("_T")
_P = ParamSpec("_P")
DBWriteItem: TypeAlias = tuple[int, int, bytes, DataType]
SymbolicReadItem: TypeAlias = tuple[int, list[int]] | tuple[int, list[int], int]
SymbolicWriteItem: TypeAlias = tuple[int, list[int], bytes, int, DataType | PValueArray]


@dataclasses.dataclass(frozen=True)
class ProgramObject(Mapping[str, Any]):
    """An object of the PLC program tree, as returned by `S7CommPlusClient.program_objects`.

    `program_objects` and `list_datablocks` ask the PLC only for the name and block number, so
    `language`, `knowhow_protected` and `unlinked` keep their defaults unless the firmware
    sends those attributes unasked.

    Attributes:
        rid: RelationId of the object, e.g. ``0x8A0E0001`` for DB 1.
        class_id: ClassId of the object, e.g. `Ids.DB_CLASS_RID` or `Ids.FB_CLASS_RID`.
        name: ObjectVariableTypeName, or ``""`` when the object carries none.
        language: Block language name, or None when the reply carries no ``Block.BlockLanguage``.
        knowhow_protected: Whether ``Block.KnowhowProtected`` marks the block protected (a non-zero WORD, or the struct form).
        unlinked: Value of ``Block.Unlinked``; False when the reply does not carry it.
        block_number: ``Block.BlockNumber`` as the PLC sent it; None for objects that are not blocks.
            It repeats the low 16 bits of a block's RelationId, so equality ignores it.
        type_info_rid: A data block's type info (attribute 7833), as `BlockProperties.type_info_rid`;
            None when the reply does not carry it. Equality ignores it.
        class_flags: ClassFlags of the object as the PLC sent them (see `is_failsafe`); None for an
            object that did not come from a PLC. Equality ignores it.
    """

    rid: int
    class_id: int
    name: str
    language: str | None = None
    knowhow_protected: bool = False
    unlinked: bool = False
    block_number: int | None = dataclasses.field(default=None, compare=False)
    type_info_rid: int | None = dataclasses.field(default=None, compare=False)
    class_flags: int | None = dataclasses.field(default=None, compare=False)

    @property
    def block_type(self) -> str | None:
        """``"DB"``, ``"FB"``, ``"FC"``, ``"OB"``, ``"SFB"`` or ``"SFC"``, as `BlockProperties.block_type`;
        None for an object that is not a block, or a block of a class not seen before."""
        return block_type_of(self.class_id, self.rid)

    @property
    def is_failsafe(self) -> bool | None:
        """Whether this is a failsafe block, as `class_flags` marks it; None when they are unknown."""
        return failsafe_from_class_flags(self.class_flags)

    @property
    def db_kind(self) -> DataBlockKind | None:
        """For a data block, its kind as its type-info RID (`type_info_rid`) tells it; None for other objects.

        This is the fallback `BlockProperties.db_kind` uses when a block's IdentES document has no
        ``DatablockType``: global, instance and UDT-typed DBs are told apart, anything else, or a
        reply without the attribute, is `DataBlockKind.UNKNOWN`. `block_properties` also names the
        FB or UDT.
        """
        if not self.is_datablock:
            return None
        return datablock_kind_from_type_info(self.type_info_rid, self.number)

    @property
    def number(self) -> int | None:
        """Block number: `block_number` when the PLC sent it, else for a data block the low 16 bits of its RelationId.

        None for objects that are not blocks, such as PLCProgram.
        """
        if self.block_number is not None:
            return self.block_number
        return self.rid & 0xFFFF if self.is_datablock else None

    @property
    def is_datablock(self) -> bool:
        """Whether this is a data block: ClassId `Ids.DB_CLASS_RID`, or `Ids.TECHNOLOGY_OBJECT_CLASS_RID` for a
        technology object's DB, and a RelationId in the DB area (``0x8A0E....``)."""
        return self.class_id in (Ids.DB_CLASS_RID, Ids.TECHNOLOGY_OBJECT_CLASS_RID) and (self.rid >> 16) == 0x8A0E

    def __getitem__(self, key: str) -> Any:
        """Dict-style access, for code written against the dicts `list_datablocks` used to return.

        .. deprecated:: 0.4.0
            Read the attribute instead: ``block.number`` rather than ``block["number"]``.
        """
        if key not in tuple(self):
            raise KeyError(key)
        warnings.warn(f'block["{key}"] is deprecated; read block.{key} instead', DeprecationWarning, stacklevel=2)
        return getattr(self, key)

    def __iter__(self) -> Iterator[str]:
        # the keys of the deprecated dict interface; fields added later are read as attributes only
        yield from (field.name for field in dataclasses.fields(self) if field.name not in _PROGRAM_OBJECT_ATTRIBUTE_ONLY)
        yield "number"

    def __len__(self) -> int:
        return sum(1 for _ in self)


# ProgramObject fields that the deprecated dict interface does not list
_PROGRAM_OBJECT_ATTRIBUTE_ONLY = frozenset({"type_info_rid", "class_flags"})


# How often set_plc_operating_state() reads the state back while it waits.
_OPERATING_STATE_POLL_INTERVAL = 0.2

# The clients' set_plc_operating_state() bodies differ only by await (tests/test_client_parity.py),
# so each module names its own sleep the same way.
_sleep = time.sleep


def _operating_state_target(state: int) -> tuple[OperatingStateRequest, str]:
    """The request and the state ``get_cpu_state()`` reports once it took effect.

    Raises:
        ValueError: ``state`` is not an ``OperatingStateRequest`` value.
        NotImplementedError: ``state`` is one of the values no PLC has confirmed.
    """
    requested = OperatingStateRequest(state)
    if requested == OperatingStateRequest.STOP:
        return requested, "STOP"
    if requested == OperatingStateRequest.RUN:
        return requested, "RUN"
    raise NotImplementedError(
        f"{requested.name} has not been validated on a PLC; only STOP and RUN are "
        "(https://github.com/gijzelaerr/s7commplus-python/issues/8)"
    )


@dataclasses.dataclass(frozen=True)
class OperatingStateChange:
    """Outcome of an experimental operating-state request (see issue #8).

    The fields are raw evidence captured straight off the wire, so a hardware
    run of the acceptance suite can record exactly what was sent and received.

    Attributes:
        state: The ``OperatingStateRequest`` value that was sent.
        request: The SetVariable request body (without transport/integrity framing).
        response: The raw response payload, starting with the ReturnValue.
        return_value: The 64-bit ReturnValue the PLC answered with (0 on success).
    """

    state: int
    request: bytes
    response: bytes
    return_value: int

    @property
    def ok(self) -> bool:
        """Whether the PLC reported success (a zero ReturnValue)."""
        return self.return_value == 0


def _normalize_write_item(item: DBWriteItem) -> tuple[int, int, bytes, DataType]:
    if len(item) != 4:
        raise ValueError("Write items require (db_number, start_offset, data, datatype); use the target PLC datatype")
    db_number, start, data, datatype = item
    return db_number, start, data, DataType(datatype)


def _normalize_symbolic_read_item(item: SymbolicReadItem) -> tuple[int, list[int], int]:
    if len(item) == 2:
        access_area, lids = item
        return access_area, lids, 0
    access_area, lids, symbol_crc = item
    return access_area, lids, symbol_crc


def _chunks(items: Sequence[_T], size: int) -> Iterator[list[_T]]:
    """Yield ``items`` in batches of at most ``size``; ``size <= 0`` means no split."""
    if size <= 0:
        yield list(items)
        return
    for start in range(0, len(items), size):
        yield list(items[start : start + size])


def _request_chunks(
    items: Sequence[_T],
    max_items: int,
    max_request_bytes: int,
    overhead: int,
    build_payload: Callable[[list[_T]], bytes],
) -> list[tuple[list[_T], bytes]]:
    """Split ``items``, in order, into requests and build each payload.

    A request holds at most ``max_items`` items (``<= 0``: no cap) and, unless
    ``max_request_bytes <= 0``, its frame -- the payload plus ``overhead`` bytes
    of framing (:func:`~s7commplus.connection._request_frame_overhead`) -- stays
    within ``max_request_bytes``. All payloads are built before the caller sends
    the first, so an item that cannot be encoded, or that is too large for a
    request on its own, raises before anything reaches the PLC.

    Linear in the number of items: each item is encoded alone once to learn its
    size, and each request is built once, or again in the rare case that its
    variable-length counts outgrow the estimate.

    Raises:
        ValueError: One item alone makes a frame over ``max_request_bytes``.
    """
    if not items:
        return []
    if max_request_bytes <= 0:
        return [(chunk, build_payload(chunk)) for chunk in _chunks(items, max_items)]
    budget = max_request_bytes - overhead
    single = [len(build_payload([item])) for item in items]
    # A payload is a fixed part plus one encoding per item, so two one-item
    # payloads count the fixed part twice. The estimate leaves out the bytes a
    # growing VLQ count adds; the built payload is checked and trimmed instead.
    fixed = single[0] + single[1] - len(build_payload([items[0], items[1]])) if len(items) > 1 else 0
    cap = max_items if max_items > 0 else len(items)
    requests: list[tuple[list[_T], bytes]] = []
    start = 0
    while start < len(items):
        end = start + 1
        estimate = single[start]
        while end < len(items) and end - start < cap and estimate + single[end] - fixed <= budget:
            estimate += single[end] - fixed
            end += 1
        chunk = list(items[start:end])
        payload = build_payload(chunk)
        while len(payload) > budget and len(chunk) > 1:
            chunk.pop()
            payload = build_payload(chunk)
        if len(payload) > budget:
            raise ValueError(
                f"item {start + 1} alone needs a {len(payload) + overhead}-byte request, over "
                f"max_request_bytes={max_request_bytes}; split the value or raise max_request_bytes"
            )
        requests.append((chunk, payload))
        start += len(chunk)
    return requests


def _sized_value(value: bytes, size: int) -> bytes:
    """Return ``value``, raising if it is not the ``size`` bytes that were asked for."""
    if len(value) != size:
        raise S7RequestError(f"The PLC returned {len(value)} bytes for a read of {size}")
    return value


def _db_read_values(response: bytes, sizes: Sequence[int]) -> list[bytes]:
    """Return one value per item of a GetMultiVariables answer for DB regions of ``sizes`` bytes.

    An item the PLC could not read is ``b""``, and so is every item of a request
    it refused as a whole. An answer that does not account for each item exactly
    once raises, so a value can never land on another item, and so does a value
    of another size than its item asked for.
    """
    count = len(sizes)
    parsed = _parse_read_response(response, expected_count=count)
    if not parsed:  # refused as a whole; the parser logged the return value
        parsed = [None] * count
    if len(parsed) != count:
        raise S7RequestError(f"Multi-read failed: PLC returned {len(parsed)} of {count} items")
    return [_sized_value(value, size) if value is not None else b"" for value, size in zip(parsed, sizes)]


def _write_item_errors(response: bytes, count: int) -> dict[int, int]:
    """Return the PLC error of each refused item in a SetMultiVariables answer, numbered from 1.

    A request refused as a whole (see `_write_errors_or_refusal`) refuses each
    of its ``count`` items with the request's return value. An answer naming an
    item outside ``1..count``, or one item twice, raises ``S7RequestError``.
    """
    errors = _write_errors_or_refusal(response, expected_count=count)
    if errors is None:
        return_value, _ = decode_uint64_vlq(response, 0)
        return dict.fromkeys(range(1, count + 1), return_value)
    return errors


def _write_refused(item_errors: dict[int, int]) -> S7WriteError:
    """The error for a batch in which the PLC refused ``item_errors``, keyed by batch position."""
    listed = ", ".join(f"item {position}: error {code}" for position, code in list(item_errors.items())[:10])
    more = f" and {len(item_errors) - 10} more" if len(item_errors) > 10 else ""
    return S7WriteError(f"Write failed: {listed}{more}", item_errors)


def _write_interrupted(item_errors: dict[int, int], answered: int, count: int, total: int, error: Exception) -> S7WriteError:
    """The error for a batch of ``total`` items that ``error`` stopped after ``answered`` items.

    The ``count`` items of the request in flight may or may not have been
    written; the ones after it were never sent.
    """
    unknown = range(answered + 1, answered + count + 1)
    not_sent = range(answered + count + 1, total + 1)
    message = (
        f"Write interrupted after {answered} of {total} items were answered: "
        f"items {unknown.start}-{unknown.stop - 1} may or may not have been written"
    )
    if not_sent:
        message += f" and items {not_sent.start}-{total} were not sent"
    interrupted = S7WriteError(f"{message} ({error})", item_errors, unknown=unknown, not_sent=not_sent)
    interrupted.__cause__ = error
    return interrupted


def _record_tag_writes(results: list[TagResult], start: int, count: int, response: bytes) -> None:
    """Set the outcome of ``results[start:start + count]`` from one SetMultiVariables answer."""
    try:
        errors = _parse_write_response_errors(response, expected_count=count)
    except RuntimeError as error:
        for index in range(start, start + count):
            results[index] = TagResult(tag=results[index].tag, error=error)
        return
    for number, code in errors.items():
        tag = results[start + number - 1].tag
        results[start + number - 1] = TagResult(
            tag=tag, error=S7RequestError(f"Symbolic write failed for {tag.name!r}: PLC error {code}")
        )


def _interrupt_tag_writes(results: list[TagResult], start: int, count: int, error: Exception) -> None:
    """Mark every tag from ``start`` on as unconfirmed after ``error`` stopped the batch."""
    interrupted = _write_interrupted({}, start, count, len(results), error)
    for index in range(start, len(results)):
        results[index] = TagResult(tag=results[index].tag, error=interrupted)


def _plan_tag_writes(tags: Sequence[SymbolicTag], values: Iterable[bytes]) -> list[SymbolicWriteItem]:
    """The SetMultiVariables items for ``write_tags``, one per tag, in order.

    Raises:
        ValueError: A tag has no S7CommPlus wire datatype; nothing is sent.
    """
    unsupported = [tag.name for tag in tags if _write_type(tag) is None]
    if unsupported:
        raise ValueError(f"No S7CommPlus wire datatype mapping for: {', '.join(unsupported)}")
    return [
        (tag.access_area, list(tag.lids), data, 0, write_type)
        for tag, data in zip(tags, values)
        if (write_type := _write_type(tag)) is not None
    ]


def _plan_subscription_groups(
    items: Sequence[SubscriptionItem | SymbolicTag | str],
    container_id: int,
    cycle_ms: int,
    credit_limit: int,
    max_request_bytes: int,
    overhead: int,
) -> list[list[SubscriptionItem]]:
    """The groups ``create_subscriptions`` creates one subscription for each, in item order.

    Raises:
        ValueError: ``items`` is empty, two items share a reference id, or one
            item alone does not fit a request; nothing is sent.
    """
    if not items:
        raise ValueError("a subscription requires at least one item")

    def build(group: list[SubscriptionItem]) -> bytes:
        # The default change counter and relation id encode at least as long
        # as the ones create_subscription() sends.
        return build_subscription_request(container_id, group, cycle_ms=cycle_ms, credit_limit=credit_limit)[0]

    return _subscription_groups(_normalize_subscription_items(items), max_request_bytes, overhead, build)


def _normalize_subscription_items(items: Sequence[SubscriptionItem | SymbolicTag | str]) -> list[SubscriptionItem]:
    return [
        SubscriptionItem.from_access_sequence(item)
        if isinstance(item, str)
        else SubscriptionItem.from_tag(item)
        if isinstance(item, SymbolicTag)
        else item
        for item in items
    ]


def _check_subscription_size(payload: bytes, max_request_bytes: int, overhead: int) -> None:
    """Refuse a subscription CreateObject the PLC would answer by dropping the connection."""
    frame = len(payload) + overhead
    if max_request_bytes > 0 and frame > max_request_bytes:
        raise ValueError(
            f"subscription request is {frame} bytes, over max_request_bytes={max_request_bytes}; "
            "use create_subscriptions() to spread the items over several subscriptions"
        )


def _subscription_groups(
    items: Sequence[SubscriptionItem],
    max_request_bytes: int,
    overhead: int,
    build_payload: Callable[[list[SubscriptionItem]], bytes],
) -> list[list[SubscriptionItem]]:
    """Split subscription items, in order, into groups whose CreateObject fits ``max_request_bytes``.

    Items without an explicit ``reference_id`` get their 1-based position in
    ``items``, so reference ids stay unique across all the groups instead of
    restarting at 1 in each subscription.

    Raises:
        ValueError: Two items share a reference id, or one item alone does not
            fit a request.
    """
    numbered = [
        item if item.reference_id else dataclasses.replace(item, reference_id=index) for index, item in enumerate(items, 1)
    ]
    used: set[int] = set()
    for item in numbered:
        if item.reference_id in used:
            raise ValueError(f"duplicate subscription reference_id {item.reference_id}")
        used.add(item.reference_id)
    return [group for group, _ in _request_chunks(numbered, 0, max_request_bytes, overhead, build_payload)]


def _subscriptions_interrupted(created: list[int], total: int, error: Exception) -> S7SubscriptionError:
    """The error for ``create_subscriptions`` stopped by ``error`` after creating ``created``."""
    return S7SubscriptionError(f"created {len(created)} of {total} subscriptions, then: {error}", created)


# Minimum seconds between two automatic program-change checks (``auto_refresh_tags``).
# A check costs 1 + N requests (N = data blocks with a recorded modification time),
# so a tag that keeps failing, or a misspelt name, must not repeat it on every poll.
_AUTO_REFRESH_MIN_INTERVAL = 10.0


def _block_signature(blocks: Sequence[ProgramObject]) -> list[tuple[str, int, int]]:
    """The identity of a data-block list, for detecting a program change."""
    return sorted((block.name, block.number or 0, block.rid) for block in blocks)


def _type_info_times(root_nodes: Sequence["typeinfo.Node"], type_objects: Sequence["typeinfo.PObject"]) -> dict[int, bytes]:
    """Map each root's type-info RID to its modification time, where the PLC reports one."""
    roots = {node.relation_id for node in root_nodes}
    attribute = Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME
    return {
        obj.relation_id: obj.attributes[attribute]
        for obj in type_objects
        if obj.relation_id in roots and attribute in obj.attributes
    }


# Seconds an automatic reconnect waits after the previous automatic attempt
# ended, so that a PLC that is down, or a request that fails on every fresh
# session, is not flooded with connection attempts.
_AUTO_RECONNECT_MIN_INTERVAL = 1.0

# Clients (by id) with an auto-reconnecting read in progress in this thread or
# task. A wrapped read called from another (read_tag -> read_tags ->
# read_symbolic_multi) leaves a dropped connection to the outermost call, so
# one operation reconnects at most once. Tasks and threads have their own
# context, so concurrent callers do not see each other's calls as nested.
_AUTO_RECONNECT_ACTIVE: ContextVar[frozenset[int]] = ContextVar("s7commplus_auto_reconnect_active", default=frozenset())

_AUTO_RECONNECT_STAND_DOWN = (
    "Connection lost while data or alarm subscriptions depend on the session; auto-reconnect does not "
    "rebuild it silently. Call reconnect(), then resubscribe() (or forget_lost_subscriptions()) and "
    "create alarm subscriptions again."
)

# Attribute set to True on every method that _retry_on_dropped_connection (or
# its async counterpart) wraps, so the retried set can be read off the classes.
_AUTO_RECONNECT_MARKER = "_retries_on_dropped_connection"


def _retry_on_dropped_connection(
    method: Callable[Concatenate["S7CommPlusClient", _P], _T],
) -> Callable[Concatenate["S7CommPlusClient", _P], _T]:
    """Retry a read once on a fresh session when auto-reconnect is on.

    Auto-reconnect retries exactly the methods that carry this decorator, or
    its counterpart in ``async_client``, which follows the same policy:

    - Reads only. Each rebuilds its request, which embeds the session id and
      sequence number, so the retry wraps the operation rather than the raw
      send. Writes are never decorated: a lost write may have been applied,
      so it is never replayed.
    - Only while ``auto_reconnect`` is on, and only after an
      ``S7ConnectionError``; a timeout reaches the caller.
    - Only the outermost decorated call handles a drop (see
      ``_AUTO_RECONNECT_ACTIVE``), so one operation reconnects and runs again
      at most once.
    - ``_recover_dropped_connection`` decides whether to reconnect: it
      serializes reconnects, stands down while subscriptions depend on the
      session, and declines within ``_auto_reconnect_min_interval`` of the
      last automatic attempt.

    The wrapper keeps the method's name, docstring and signature, and sets
    ``_AUTO_RECONNECT_MARKER``.
    """

    @functools.wraps(method)
    def wrapper(self: "S7CommPlusClient", /, *args: _P.args, **kwargs: _P.kwargs) -> _T:
        active = _AUTO_RECONNECT_ACTIVE.get()
        if not self._auto_reconnect or id(self) in active:
            return method(self, *args, **kwargs)
        token = _AUTO_RECONNECT_ACTIVE.set(active | {id(self)})
        try:
            generation = self._generation
            try:
                return method(self, *args, **kwargs)
            except S7ConnectionError as exc:
                if not self._recover_dropped_connection(generation, exc):
                    raise
            logger.info("Retrying %s() on the new session", method.__name__)
            return method(self, *args, **kwargs)
        finally:
            _AUTO_RECONNECT_ACTIVE.reset(token)

    setattr(wrapper, _AUTO_RECONNECT_MARKER, True)
    return wrapper


# A typed-value name, whether it is a leaf tag, and its leaf tags in catalog order.
_ValuePlan: TypeAlias = tuple[str, bool, list[SymbolicTag]]


def _value_tags(catalog: SymbolCatalog, name: str) -> tuple[bool, list[SymbolicTag]]:
    """The leaf tag ``name``, or the leaves of the struct or array ``name`` (``False``)."""
    try:
        return True, [catalog.resolve(name)]
    except KeyError:
        members = catalog.members(name)
        if not members:
            raise
        return False, members


def _value_plans(catalog: SymbolCatalog, names: Iterable[str]) -> list[_ValuePlan]:
    """Look up the leaf tags of each name; raises ``KeyError`` for a name the catalog lacks."""
    return [(name, *_value_tags(catalog, name)) for name in names]


def _raise_failures(results: Sequence[TagResult], action: str) -> None:
    """Raise ``S7RequestError`` naming the failed items of ``results``, from the first one's error."""
    failed = [result for result in results if result.error is not None]
    if failed:
        names = ", ".join(repr(result.tag.name) for result in failed[:5]) + (", ..." if len(failed) > 5 else "")
        raise S7RequestError(f"{len(failed)} of {len(results)} {action} failed: {names}") from failed[0].error


def _assemble_values(plans: Sequence[_ValuePlan], results: Sequence[TagResult]) -> list[Any]:
    """Decode read results and rebuild each requested name's value from its leaves."""
    _raise_failures(results, "reads")
    decoded = iter((result.tag.name, result.tag.decode_value(result.value or b"")) for result in results)
    out: list[Any] = []
    for name, leaf, tags in plans:
        leaves = [next(decoded) for _ in tags]
        out.append(leaves[0][1] if leaf else assemble(name, leaves))
    return out


def _encode_values(plans: Sequence[_ValuePlan], values: Mapping[str, Any]) -> dict[str, bytes]:
    """Map each planned name's Python value in ``values`` onto its leaf tags' raw bytes."""
    encoded: dict[str, bytes] = {}
    for name, leaf, tags in plans:
        value = values[name]
        by_name = {tag.name: tag for tag in tags}
        leaf_values = {name: value} if leaf else split(name, value, list(by_name))
        if not leaf_values:
            raise ValueError(f"Nothing to write for {name!r}")
        for leaf_name, leaf_value in leaf_values.items():
            if leaf_name in encoded:
                raise ValueError(f"{leaf_name!r} is written twice")
            tag = by_name[leaf_name]
            try:
                encoded[leaf_name] = tag.encode_value(leaf_value)
            except (TypeError, ValueError) as exc:
                raise type(exc)(f"{leaf_name!r}: {exc}") from exc
    return encoded


class _ClientMethods:
    """Methods the sync and async clients share word for word, with no I/O.

    Both client classes inherit them; ``tests/test_client_parity.py`` keeps
    the methods that differ only by ``await`` from drifting apart.
    """

    _symbol_catalog: Optional[SymbolCatalog]
    _block_layout_signature: Optional[Any]
    _type_info_times: dict[Any, Any]
    _silent_type_infos: set[int]
    _generation: int
    _subscriptions: SubscriptionRegistry
    _auto_reconnect: bool
    max_items_per_request: int
    max_request_bytes: int
    max_parallel: int

    def _frame_overhead(self) -> int:
        raise NotImplementedError

    def _forget_tag_catalog(self) -> None:
        """Drop the cached catalog together with the layout it was built from."""
        self._symbol_catalog = None
        self._block_layout_signature = None
        self._type_info_times = {}
        self._silent_type_infos = set()

    def _plan_requests(self, items: Sequence[_T], build_payload: Callable[[list[_T]], bytes]) -> list[tuple[list[_T], bytes]]:
        """Split a batch into the requests it needs, in order, with their payloads."""
        return _request_chunks(items, self.max_items_per_request, self.max_request_bytes, self._frame_overhead(), build_payload)

    @property
    def auto_reconnect(self) -> bool:
        """Whether a read that finds the connection dropped reconnects and runs once more.

        Set by ``connect(auto_reconnect=...)``; a change made later outlasts
        reconnects. Writes are never retried. Neither is a read that timed out:
        ``S7TimeoutError`` is not an ``S7ConnectionError``. When the timeout
        ended the session, the next call finds it dropped and reconnects.
        """
        return self._auto_reconnect

    @auto_reconnect.setter
    def auto_reconnect(self, enabled: bool) -> None:
        self._auto_reconnect = enabled

    @property
    def connection_generation(self) -> int:
        """Count of reconnects the client has performed; a change means the session was rebuilt."""
        return self._generation

    def forget_lost_subscriptions(self) -> None:
        """Stop remembering the subscriptions lost with the previous session."""
        self._subscriptions.forget_pending_restore()

    def invalidate_tag_catalog(self) -> None:
        """Discard cached browse metadata after a PLC layout change."""
        self._forget_tag_catalog()


class S7CommPlusClient(_ClientMethods):
    """S7CommPlus client for S7-1200/1500 PLCs.

    Use ``from s7commplus import Client`` to instantiate.

    Attributes:
        max_items_per_request: Most items one multi-item read or write request
            carries (default 50; ``0`` sends a batch in one request). A larger
            batch is split over several requests, in order. A CPU 1215C FW V4.2
            refuses a read of more than 50 items; S7-1500 hardware has not been
            measured.
        max_request_bytes: Largest request frame a multi-item read or write,
            or a subscription, sends (default 900; ``0`` disables the check).
            The frame runs from the S7CommPlus frame header to its trailer and
            includes the 14-byte request header, the IntegrityId at its 5-byte
            maximum and, after SessionKey authentication, the 33-byte HMAC; the
            TLS record, COTP and TPKT around it are not counted. A larger batch
            is split; an item too large for one request raises ``ValueError``
            before anything is sent.
        max_parallel: Most requests of one split read that are on their way at
            once (default 8; ``1`` waits for each reply before the next
            request, as writes always do). Other requests of this client wait
            until such a read is done.
    """

    def __init__(self) -> None:
        self._connection: Optional[S7CommPlusConnection] = None
        # Last-used connect() arguments, kept so operations can transparently
        # reconnect on firmware that RSTs the session after a symbolic read.
        self._connect_params: Optional[dict[str, Any]] = None
        self._subscription_change_counter = 1
        self._subscription_relation_id = 0x7FFFC001
        self._subscriptions = SubscriptionRegistry()
        self._alarm_subscription_ids: set[int] = set()
        # The job and the subscription reference of each block watch, by the id of its subscription.
        self._block_watches: dict[int, tuple[int, int]] = {}
        # Deleted alarm subscriptions whose late frames are dropped, not returned.
        self._retired_alarm_subscription_ids: set[int] = set()
        self._alarm_notification_frames: deque[bytes] = deque(maxlen=100)
        self._symbol_catalog: Optional[SymbolCatalog] = None
        # Most items one multi-item read or write request carries; a larger batch
        # is split over several requests, in order, and 0 sends it in one. A CPU
        # 1215C FW V4.2 (non-TLS V1 SessionKey session) answers a read of 50 items
        # and refuses one of 51 or more with return value 0xA027A6000054FFFC,
        # whatever the request size; PLCSIM Advanced V8 (CPU 1511) is limited by
        # the request size instead. S7-1500 hardware has not been measured.
        self.max_items_per_request = 50
        # Largest request frame (see the class docstring). On PLCSIM Advanced V8
        # (CPU 1511, FW V2.9, TLS) a read with an 834-byte payload, a frame of
        # about 860 bytes, was answered; one with a 1034-byte payload, about 1060
        # bytes, made the PLC drop the connection. Unverified on hardware.
        self.max_request_bytes = 900
        # Requests of one split read sent before the first reply. S7-1500 hardware
        # answered 16 at once; 8 is what the other s7commplus ports use.
        self.max_parallel = 8
        # What the cached catalog was built from, for refresh_caches_if_program_changed:
        # the data-block list, and type-info RID -> VariableTypeStructModificationTime
        # of each data block whose time the PLC reported.
        self._block_layout_signature: Optional[list[tuple[str, int, int]]] = None
        self._type_info_times: dict[int, bytes] = {}
        # Type-info RIDs whose time the browse reported but the filtered EXPLORE never returns.
        self._silent_type_infos: set[int] = set()
        # Opt-in: an unknown tag name, or a failed item in read_tags(), runs that
        # check (once per call, at most every _AUTO_REFRESH_MIN_INTERVAL seconds)
        # and, if the program changed, resolves and reads again. Writes that reached
        # the PLC are never resent.
        self.auto_refresh_tags: bool = False
        self._last_auto_refresh_check: Optional[float] = None
        # Sessions rebuilt by a reconnect. Reconnects are serialized so that one
        # never tears down the session another has just built.
        self._generation = 0
        self._reconnect_lock = threading.Lock()
        # Opt-in: a read that finds the connection dropped reconnects and retries once.
        self._auto_reconnect = False
        self._auto_reconnect_min_interval = _AUTO_RECONNECT_MIN_INTERVAL
        self._last_auto_reconnect = float("-inf")

    @property
    def connected(self) -> bool:
        return self._connection is not None and self._connection.connected

    def _frame_overhead(self) -> int:
        """Bytes this session's request frames add to a payload."""
        assert self._connection is not None
        return _request_frame_overhead(self._connection._with_integrity_id, self._connection._session_key is not None)

    @property
    def protocol_version(self) -> int:
        """Protocol version negotiated with the PLC."""
        if self._connection is None:
            return 0
        return self._connection.protocol_version

    @property
    def session_id(self) -> int:
        """Session ID assigned by the PLC."""
        if self._connection is None:
            return 0
        return self._connection.session_id

    @property
    def session_setup_ok(self) -> bool:
        """Whether the S7CommPlus session setup succeeded for data operations."""
        if self._connection is None:
            return False
        return self._connection.session_setup_ok

    @property
    def tls_active(self) -> bool:
        """Whether TLS is active on the connection."""
        if self._connection is None:
            return False
        return self._connection.tls_active

    @property
    def secured_session(self) -> bool:
        """Whether the PLC advertised a secured session requiring SessionKey auth.

        ``False`` before connect() or when the PLC reports no role attribute.
        """
        if self._connection is None:
            return False
        return self._connection.secured_session

    @property
    def server_session_roles(self) -> Optional[int]:
        """The ServerSession.Roles mask (attribute 305), or ``None``.

        The mask of every role the session may take, as opposed to the single
        `Role` that `secured_session` reads. The individual bit meanings are
        not decoded; ``None`` when the PLC did not send the attribute.
        """
        if self._connection is None:
            return None
        return self._connection.server_session_roles

    @property
    def protection_level(self) -> Optional[int]:
        """Effective protection level reported by the PLC (see `AccessLevel`)."""
        if self._connection is None:
            return None
        return self._connection.protection_level

    @property
    def session_oms_version(self) -> Optional[tuple[int, Optional[int]]]:
        """(SystemOMS, ProjectOMS) negotiated for the session, or ``None``.

        SystemOMS is the OMS session version (64..448, V1..V7); ProjectOMS is
        the loaded project's version, where an explicit 0 means the controller
        has no project loaded and ``None`` means the element was not sent.
        ``None`` for the whole tuple before connect or when unreadable.
        """
        if self._connection is None:
            return None
        return self._connection.session_oms_version

    @property
    def device_info(self) -> Optional[DeviceInfo]:
        """Order number, firmware and module name the PLC reported, or ``None``.

        Read from the device string of the ServerSessionVersion the PLC sends at
        connect, e.g. ``1;6ES7 512-1SK01-0AB0;V1.8``; no extra request is made.
        """
        if self._connection is None:
            return None
        return self._connection.device_info

    @property
    def session_key_fingerprint(self) -> Optional[str]:
        """Public key of the V1 SessionKey in use, ``family:key id``; ``None`` on TLS or without one."""
        if self._connection is None:
            return None
        return self._connection.session_key_fingerprint

    def connect(
        self,
        host: str,
        port: int = 102,
        rack: int = 0,
        slot: int = 1,
        use_tls: bool | Literal["auto"] = False,
        tls_cert: Optional[str] = None,
        tls_key: Optional[str] = None,
        tls_ca: Optional[str] = None,
        password: Optional[str] = None,
        allow_legacy_key_fallback: bool = True,
        legacy_session_key_refresh_interval: Optional[float] = 25 * 60.0,
        *,
        tls_cert_fingerprint: Optional[str] = None,
        tls_allow_untrusted: bool = False,
        username: str = "",
        timeout: float = 5.0,
        request_timeout: Optional[float] = None,
        explore_timeout: Optional[float] = 30.0,
        notification_timeout: Optional[float] = None,
        legacy_s7_1500: bool | None = None,
        connection_type: int | str | None = None,
        session_role: int | None = None,
        auto_reconnect: bool = False,
    ) -> None:
        """Connect to an S7-1200/1500 PLC using S7CommPlus.

        Args:
            host: PLC IP address or hostname
            port: TCP port (default 102)
            rack: PLC rack number (unused, kept for API symmetry)
            slot: PLC slot number (unused, kept for API symmetry)
            use_tls: Whether to activate TLS (required for V2). ``"auto"``
                tries TLS first and continues without it only when the TLS
                handshake does not complete and no pin, CA, client certificate
                or password is given; see :ref:`automatic-tls`. TLS needs
                ``tls_ca``, ``tls_cert_fingerprint`` or ``tls_allow_untrusted``.
            tls_cert: Path to client TLS certificate (PEM)
            tls_key: Path to client private key (PEM)
            tls_ca: Path to CA certificate for PLC verification (PEM)
            tls_cert_fingerprint: Expected SHA-256 fingerprint of the PLC's TLS
                certificate, as hex (``:``/``-``/spaces allowed). Refuses the
                connection unless the PLC presents that exact certificate; use it
                instead of ``tls_ca`` for a self-signed PLC certificate. Requires
                ``use_tls=True``: a pin is never used on a plaintext connection.
            tls_allow_untrusted: Accept any certificate when neither ``tls_ca``
                nor ``tls_cert_fingerprint`` is given. Without one of the three
                a TLS connection is refused with ``ValueError``. The session is
                then encrypted, but someone on the network can pose as the PLC
                and read the password; see :ref:`certificate-check`.
            password: PLC password for legitimation (V2+ with TLS)
            username: User name of a login in the PLC's local user management
                (UMAC), sent with ``password`` in the new legitimation exchange;
                empty (default) for the access-level password. Needs
                ``password`` and TLS; a PLC that only knows the legacy exchange
                refuses it with ``S7ConnectionError``. Kept for :meth:`reconnect`
                as the password is.
            allow_legacy_key_fallback: Try known same-family public keys on
                fresh sessions when a legacy PLC omits its key id.
            legacy_session_key_refresh_interval: Seconds between legacy
                SessionKey renewals, or ``None`` to disable them. S7-1200 (key
                family 01) and S7-1500 (key family 00) sessions without TLS
                renew; PLCSIM refuses the renewal, so none is sent and the PLC
                ends the session when the key expires. An S7-1500 that refuses
                a renewal is not renewed again in this process.
            timeout: Seconds for the TCP connect and the COTP, InitSSL, TLS
                and CreateObject handshake together.
            request_timeout: Seconds to wait for each reply once the handshake
                is done (and for each further part of a multi-part reply), or
                ``None`` to use ``timeout``. A reply that does not arrive in
                time raises ``S7TimeoutError`` and closes the session, as its
                state is then unknown; ``connected`` turns ``False``.
            explore_timeout: The same bound for the reply to an EXPLORE (sent
                by :meth:`browse`, :meth:`list_datablocks`, :meth:`explore`,
                :meth:`get_cpu_state` and :meth:`read_alarms`, among others),
                whose answer can be large; 30 s by default, or ``None`` to use
                the request timeout.
            notification_timeout: Seconds a notification receiver waits by
                default (subscriptions and alarms), or ``None`` to use the
                request timeout.
            legacy_s7_1500: Override the non-TLS V1 SessionKey profile (structured
                browse, V2 object qualifier, trailing IntegrityId, chained fragment
                HMAC). ``None`` (default) selects it automatically for every V1
                SessionKey session, as the S7-1500 FW 2.6 (issue #12) and S7-1200
                FW V4.2 controllers need it; ``False`` forces the classic layout and
                ``True`` is only an explicit spelling of the automatic choice.
            connection_type: COTP identity to connect as: ``"hmi"`` (default,
                the HMI/SCADA data-client role), ``"es"`` (engineering station,
                TIA-Portal style) or ``"pg"`` (programming device). The TSAP
                strings name the client role; whether a given firmware serves
                engineering-style operations differently per role is not
                verified against a PLC, so try ``"es"`` if the default is
                refused.
            session_role: ServerSession.Role (attribute 299) to ask the PLC for.
                ``None`` (default) sends no role. ``1``, which releases up to
                0.11.0 always sent, is what TIA Portal sends; with it an
                S7-1200 was reported to accept either TIA Portal or the
                client, not both. See :ref:`session-role`.
            auto_reconnect: When a read finds the connection dropped, reconnect
                and run it once more (see :attr:`auto_reconnect`). Writes are
                never retried. Off by default.
        """
        tls_first, auto_tls = _resolve_use_tls(use_tls)
        if legacy_s7_1500 and tls_first:
            raise ValueError("legacy_s7_1500 requires use_tls=False")
        _check_certificate_pin(tls_cert_fingerprint, tls_first)  # validate early
        _check_username(username, password, tls_first)
        _check_certificate_choice(tls_first, tls_ca, tls_cert_fingerprint, tls_allow_untrusted)
        remote_tsap_for_connection_type(connection_type)  # validate early
        check_session_role(session_role)
        _check_timeout("timeout", timeout, optional=False)
        _check_timeout("request_timeout", request_timeout)
        _check_timeout("explore_timeout", explore_timeout)
        _check_timeout("notification_timeout", notification_timeout)
        self._forget_tag_catalog()
        self._connect_params = {
            "host": host,
            "port": port,
            "use_tls": tls_first,
            "auto_tls": auto_tls,
            "tls_cert": tls_cert,
            "tls_key": tls_key,
            "tls_ca": tls_ca,
            "tls_cert_fingerprint": tls_cert_fingerprint,
            "tls_allow_untrusted": tls_allow_untrusted,
            "password": password,
            "username": username,
            "allow_legacy_key_fallback": allow_legacy_key_fallback,
            "legacy_session_key_refresh_interval": legacy_session_key_refresh_interval,
            "timeout": timeout,
            "request_timeout": request_timeout,
            "explore_timeout": explore_timeout,
            "notification_timeout": notification_timeout,
            "legacy_s7_1500": legacy_s7_1500,
            "connection_type": connection_type,
            "session_role": session_role,
        }
        self._auto_reconnect = auto_reconnect
        self._open_connection()

    def _open_connection(self) -> None:
        """(Re)open the connection using the stored ``connect()`` arguments.

        With ``use_tls="auto"`` every (re)connect tries TLS first, so a
        fallback to plaintext never outlives the connection it was made for.
        """
        if self._connect_params is None:
            raise S7NotConnectedError("Not connected")
        p = self._connect_params
        if not p["auto_tls"]:
            self._open_connection_with_key_fallback()
            return
        p["use_tls"] = True
        try:
            self._open_connection_with_key_fallback()
        except S7TlsHandshakeError as exc:
            _check_plaintext_fallback(p, exc)
            p["use_tls"] = False
            self._open_connection_with_key_fallback()

    def _open_connection_with_key_fallback(self) -> None:
        """Open the connection, trying bundled same-family keys when the PLC withholds its key id."""
        assert self._connect_params is not None
        p = self._connect_params
        cache_key = (p["host"], p["port"])
        cached = _LEGACY_KEY_CACHE.get(cache_key) if p["allow_legacy_key_fallback"] else None
        if cached is not None:
            try:
                self._open_connection_once(cached)
                return
            except SessionKeyCandidateRejectedError:
                logger.info("Cached SessionKey candidate %s was rejected; trying remaining family keys", cached)
                _LEGACY_KEY_CACHE.pop(cache_key, None)
                from .v1_session_key.keys import parse_fingerprint

                family, _ = parse_fingerprint(cached)
                self._probe_family_keys(family, excluded={cached})
                return

        try:
            self._open_connection_once()
        except FamilyOnlyFingerprintError as exc:
            if not p["allow_legacy_key_fallback"]:
                raise S7ConnectionError(
                    f"PLC advertised family-only key id {exc.family:02X}, but legacy key fallback is disabled"
                ) from exc
            self._probe_family_keys(exc.family)

    def _open_connection_once(self, fingerprint: Optional[str] = None) -> None:
        """Open exactly one transport/session, optionally with one key candidate."""
        assert self._connect_params is not None
        p = self._connect_params
        self._connection = S7CommPlusConnection(
            host=p["host"],
            port=p["port"],
            legacy_s7_1500=p["legacy_s7_1500"],
            connection_type=p["connection_type"],
            session_role=p["session_role"],
        )
        self._connection.connect(
            timeout=p["timeout"],
            request_timeout=p["request_timeout"],
            explore_timeout=p["explore_timeout"],
            notification_timeout=p["notification_timeout"],
            use_tls=p["use_tls"],
            tls_cert=p["tls_cert"],
            tls_key=p["tls_key"],
            tls_ca=p["tls_ca"],
            tls_cert_fingerprint=p["tls_cert_fingerprint"],
            tls_allow_untrusted=p["tls_allow_untrusted"],
            password=p["password"] or "",
            legacy_session_key_refresh_interval=p["legacy_session_key_refresh_interval"],
            _session_key_fingerprint=fingerprint,
        )
        if p["password"] is not None and self._connection.tls_active:
            logger.info("Performing PLC legitimation (password authentication)")
            self._connection.authenticate(p["password"], p["username"])

    def authenticate(self, password: str, username: str = "") -> None:
        """Perform PLC password authentication (legitimation).

        Once the PLC confirms the legitimation, the password and username
        replace those of ``connect()``, so :meth:`reconnect` legitimates the new
        session the same way. A refused attempt changes nothing.

        Args:
            password: PLC password
            username: Username for the new-mode exchange (leave empty for legacy)

        Raises:
            S7NotConnectedError: If not connected.
            S7AuthenticationError: If the PLC refused the password.
            S7ConnectionError: If TLS is not active, the firmware does not
                support legitimation, or the PLC refused the legitimation
                for another reason.
        """
        connection = self._require_connected()
        level_before = connection.protection_level
        connection.authenticate(password, username)
        level_after = connection.protection_level
        # The level only drops when the PLC confirmed a legitimation; a CPU that
        # already grants full access returns early and keeps the old parameters.
        legitimated = level_before is not None and level_after is not None and level_after < level_before
        if legitimated and self._connect_params is not None:
            self._connect_params["password"] = password
            self._connect_params["username"] = username

    def _probe_family_keys(self, family: int, excluded: set[str] | None = None) -> None:
        """Try each same-family key on a new connection and cache the winner."""
        assert self._connect_params is not None
        from .v1_session_key.keys import fingerprints_for_family

        excluded = excluded or set()
        candidates = [fingerprint for fingerprint in fingerprints_for_family(family) if fingerprint not in excluded]
        if not candidates:
            raise S7ConnectionError(f"No bundled SessionKey candidates for public-key family {family:02X}")

        for attempt, fingerprint in enumerate(candidates, 1):
            logger.info("Trying SessionKey candidate %s (%d/%d) on a fresh session", fingerprint, attempt, len(candidates))
            try:
                self._open_connection_once(fingerprint)
            except SessionKeyCandidateRejectedError:
                continue
            _LEGACY_KEY_CACHE[(self._connect_params["host"], self._connect_params["port"])] = fingerprint
            logger.info("Confirmed and cached SessionKey candidate %s", fingerprint)
            return
        raise S7ConnectionError(
            f"PLC rejected all {len(candidates)} bundled SessionKey candidates for public-key family {family:02X}"
        )

    def _reconnect(self) -> None:
        """Tear down and re-establish the connection with the same parameters.

        Some firmware (e.g. S7-1200 FW V4.1) sends a TCP RST after the first
        symbolic ``GetMultiVariables`` read per connection, so multi-step flows
        such as :meth:`browse` need a fresh session to continue.
        """
        with self._reconnect_lock:
            self._rebuild_session()

    def _rebuild_session(self) -> None:
        """Replace the session using the stored parameters; the caller holds the reconnect lock.

        A failed attempt keeps the parameters, so a later reconnect can still
        succeed once the PLC is reachable again.
        """
        self._subscriptions.clear()
        self._alarm_subscription_ids.clear()
        self._block_watches.clear()
        self._retired_alarm_subscription_ids.clear()
        self._alarm_notification_frames.clear()
        if self._connection is not None:
            try:
                self._connection.disconnect()
            except Exception:
                pass
        self._open_connection()
        self._generation += 1

    def reconnect(self) -> None:
        """Re-establish the connection with the parameters from the last connect().

        The new session is legitimated with the password (and user name) given
        to ``connect()``. Data subscriptions that were live are remembered so :meth:`resubscribe`
        can recreate them; alarm subscriptions must be created again, and
        notifications from the gap are not replayed. A failed attempt keeps the
        parameters, so ``reconnect()`` can be repeated once the PLC is back.

        Raises:
            RuntimeError: ``connect()`` was never called, or ``disconnect()``
                cleared its parameters.
        """
        if self._connect_params is None:
            raise S7NotConnectedError("Not connected")
        logger.info("Reconnecting to the PLC")
        self._reconnect()

    def _with_reconnect(self, op: Callable[[], "_T"]) -> "_T":
        """Run ``op``; if the socket was RST by the PLC, reconnect once and retry.

        Well-behaved firmware never triggers the retry (the first call succeeds);
        RST-happy firmware reconnects only when a send actually fails.
        """
        try:
            return op()
        except S7ConnectionError as exc:
            logger.info("Connection dropped by PLC (%s); reconnecting and retrying", exc)
            try:
                self._reconnect()
            finally:
                # Counts as an automatic attempt, so an auto-reconnecting browse()
                # does not try again at once when this one failed.
                self._last_auto_reconnect = time.monotonic()
            return op()

    def _recover_dropped_connection(self, generation: int, exc: S7ConnectionError) -> bool:
        """Prepare the retry of an auto-reconnecting read that found the connection dropped.

        ``generation`` is the session the read started on. Returns ``False``
        to hand the original error to the caller instead of retrying.
        """
        with self._reconnect_lock:
            if self._generation != generation:
                return True  # another call already rebuilt the session; retry on it
            if self._connect_params is None:
                return False
            if self._subscriptions.subscription_ids or self._subscriptions.pending_restore or self._alarm_subscription_ids:
                raise S7ConnectionError(_AUTO_RECONNECT_STAND_DOWN) from exc
            if time.monotonic() - self._last_auto_reconnect < self._auto_reconnect_min_interval:
                logger.debug("Connection lost (%s); the last automatic reconnect ended too recently to try again", exc)
                return False
            logger.info("Connection lost (%s); reconnecting", exc)
            try:
                self._rebuild_session()
            finally:
                self._last_auto_reconnect = time.monotonic()
            return True

    def _require_connected(self) -> S7CommPlusConnection:
        """The connection, or ``S7NotConnectedError`` before ``connect()`` and after ``disconnect()``.

        Operations call this before doing any work, as the async client does.
        """
        if self._connection is None:
            raise S7NotConnectedError("Not connected")
        return self._connection

    def disconnect(self) -> None:
        """Disconnect from PLC."""
        self._subscriptions.clear()
        self._alarm_subscription_ids.clear()
        self._block_watches.clear()
        self._retired_alarm_subscription_ids.clear()
        self._alarm_notification_frames.clear()
        if self._connection:
            self._connection.disconnect()
            self._connection = None
        self._connect_params = None
        self._forget_tag_catalog()

    def peer_certificate_fingerprint(self) -> Optional[bytes]:
        """SHA-256 of the PLC's TLS certificate, or None without TLS.

        The raw 32-byte digest; ``.hex()`` gives the hex string that
        ``tls_cert_fingerprint`` takes.
        """
        if self._connection is None:
            return None
        return self._connection.peer_certificate_fingerprint()

    @_retry_on_dropped_connection
    def db_read(self, db_number: int, start: int, size: int) -> bytes:
        """Read raw bytes from a data block.

        Args:
            db_number: Data block number
            start: Start byte offset
            size: Number of bytes to read

        Returns:
            Raw bytes read from the data block

        Raises:
            ValueError: The data block number is not 1 to 65535; nothing is sent.
        """
        connection = self._require_connected()

        payload = _build_read_payload([(db_number, start, size)], connection.object_qualifier_version)
        response = connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        results = _parse_read_response(response)
        if not results:
            raise S7RequestError("Read returned no data")
        if results[0] is None:
            raise S7RequestError("Read failed: PLC returned error for item")
        return _sized_value(results[0], size)

    def db_write(self, db_number: int, start: int, data: bytes, datatype: DataType = DataType.BLOB) -> None:
        """Write raw bytes to a data block.

        Args:
            db_number: Data block number
            start: Start byte offset
            data: Bytes to write
            datatype: S7CommPlus PValue datatype for ``data``. Defaults to BLOB.

        Raises:
            ValueError: The data block number is not 1 to 65535; nothing is sent.
        """
        self.db_write_multi([(db_number, start, data, datatype)])

    def db_write_multi(self, items: list[DBWriteItem]) -> None:
        """Write multiple data block regions.

        A batch over :attr:`max_items_per_request` items or
        :attr:`max_request_bytes` is split over several requests, sent in order,
        so it is not atomic. The PLC writes every item it does not refuse, and a
        refused item does not stop the batch.

        Args:
            items: ``(db_number, start_offset, data, datatype)`` tuples.
                The datatype must match the target PLC variable. BLOB is not
                a generic replacement for scalar datatypes.

        Raises:
            S7WriteError: After the last request, if the PLC refused any item;
                ``item_errors`` is keyed by position in ``items``. Also when a
                connection, timeout or protocol failure interrupts a split batch
                after its first request (the failure is the ``__cause__``):
                ``unknown`` and ``not_sent`` then name the items that may or may
                not have been written and the ones never sent. A failure of the
                first request propagates unchanged, as for a single request.
            ValueError: An item is too large for one request on its own, or a data
                block number is not 1 to 65535; nothing is sent.
        """
        connection = self._require_connected()

        def build_write(chunk: list[DBWriteItem]) -> bytes:
            return _build_write_payload(chunk, connection.object_qualifier_version)

        item_errors: dict[int, int] = {}
        answered = 0
        for chunk, payload in self._plan_requests(items, build_write):
            try:
                response = connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
                errors = _write_item_errors(response, len(chunk))
            except Exception as error:
                if answered == 0:
                    raise
                raise _write_interrupted(item_errors, answered, len(chunk), len(items), error) from error
            item_errors.update((answered + number, code) for number, code in errors.items())
            answered += len(chunk)
        if item_errors:
            raise _write_refused(item_errors)

    def write_multi(self, items: list[DBWriteItem]) -> None:
        """Alias for :meth:`db_write_multi`."""
        self.db_write_multi(items)

    @_retry_on_dropped_connection
    def db_read_multi(self, items: list[tuple[int, int, int]]) -> list[bytes]:
        """Read multiple data block regions.

        A batch over :attr:`max_items_per_request` items or
        :attr:`max_request_bytes` is split over several requests, sent in order,
        and the values are merged.

        Args:
            items: List of (db_number, start_offset, size) tuples

        Returns:
            One value per item, in item order. An item the PLC could not read,
            including every item of a request it refused as a whole, is ``b""``.

        Raises:
            S7RequestError: If an answer does not account for each of its items
                exactly once, or a value is not the size its item asked for.
        """
        connection = self._require_connected()

        def build_read(chunk: list[tuple[int, int, int]]) -> bytes:
            return _build_read_payload(chunk, connection.object_qualifier_version)

        results: list[bytes] = []
        requests = self._plan_requests(items, build_read)
        payloads = [payload for _, payload in requests]
        responses = connection.send_requests(FunctionCode.GET_MULTI_VARIABLES, payloads, parallel=self.max_parallel)
        for (chunk, _), response in zip(requests, responses, strict=True):
            results.extend(_db_read_values(response, [size for _, _, size in chunk]))
        return results

    @_retry_on_dropped_connection
    def read_area(self, area_rid: int, start: int, size: int) -> bytes:
        """Read raw bytes from a controller memory area (M, I, Q, counters, timers).

        Args:
            area_rid: Native object RID for the area, e.g.
                ``Ids.NATIVE_THE_M_AREA_RID`` (82) for Merker.
            start: Start byte offset.
            size: Number of bytes to read.

        Returns:
            Raw bytes read from the area.
        """
        connection = self._require_connected()

        payload = _build_area_read_payload(area_rid, start, size, connection.object_qualifier_version)
        response = connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        results = _parse_read_response(response)
        if not results or results[0] is None:
            raise S7RequestError("Area read failed")
        return _sized_value(results[0], size)

    def write_area(self, area_rid: int, start: int, data: bytes, *, datatype: DataType = DataType.BLOB) -> None:
        """Write raw bytes to a controller memory area (M, I, Q, counters, timers).

        Args:
            area_rid: Native object RID for the area.
            start: Start byte offset.
            data: Bytes to write.
            datatype: Target PLC datatype. BLOB preserves legacy raw-byte calls;
                use an explicit scalar datatype when writing a scalar target.
        """
        connection = self._require_connected()

        payload = _build_area_write_payload(area_rid, start, data, connection.object_qualifier_version, datatype=datatype)
        response = connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
        _parse_write_response(response)

    @_retry_on_dropped_connection
    def read_symbolic(self, access_area: int, lids: list[int], symbol_crc: int = 0) -> bytes:
        """Read a variable using S7CommPlus symbolic (LID-based) access.

        .. warning:: This method is **experimental** and may change.

        For S7-1200/1500 DBs with "Optimized block access" enabled, byte
        offsets are unreliable — the PLC internally relocates variables
        between downloads. Symbolic access navigates the PLC's symbol tree
        using LIDs (Local IDs) discovered via :meth:`browse`.

        .. note:: **I/Q/M area caveats** (observed on S7-1200 FW V4.5):

           - **Physical PAQ LIDs return error when value is 0x00.**
             Reading a physical Q-byte LID (e.g. QB0) when all outputs are
             OFF raises ``S7RequestError`` instead of returning ``b"\\x00"``.
             Callers should catch the exception and treat it as zero.
           - **TCP RST after first I/Q/M read.** The PLC sends a TCP RST
             after the first successful I/Q/M ``GetMultiVariables`` per
             connection. DB reads are unaffected. Workaround: reconnect
             before each I/Q/M read.
           - **Symbolic BOOL LIDs can be stale vs. physical PAQ.** A
             symbolic BOOL tag written via ``SetMultiVariables`` may not
             reflect later forced writes to the physical address. For
             reliable output state, read the physical byte LID instead.

        Args:
            access_area: Access area ID. For DBs this is
                ``0x8A0E0000 + db_number``.
            lids: LID path through the symbol tree.
            symbol_crc: Symbol CRC for layout validation (0 = skip check).

        Returns:
            Raw bytes of the variable value.
        """
        connection = self._require_connected()

        payload = _build_symbolic_read_payload(access_area, lids, symbol_crc, connection.object_qualifier_version)
        response = connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        results = _parse_read_response(response)
        if not results or results[0] is None:
            raise S7RequestError("Symbolic read failed")
        return results[0]

    @_retry_on_dropped_connection
    def read_symbolic_multi(self, items: Sequence[SymbolicReadItem]) -> list[Optional[bytes]]:
        """Read multiple variables using S7CommPlus symbolic (LID-based) access.

        .. warning:: This method is **experimental** and may change.

        A batch over :attr:`max_items_per_request` items or
        :attr:`max_request_bytes` is split over several requests, sent in order,
        and the values are merged.

        Args:
            items: ``(access_area, lids)`` tuples, or three-tuples adding a
                symbol CRC.

        Returns:
            One entry per requested item, in request order.

        Raises:
            S7RequestError: If the PLC does not answer every requested item.
        """
        connection = self._require_connected()
        if not items:
            return []

        def build_read(chunk: list[SymbolicReadItem]) -> bytes:
            return _build_multi_symbolic_read_payload(chunk, connection.object_qualifier_version)

        results: list[Optional[bytes]] = []
        requests = self._plan_requests(items, build_read)
        payloads = [payload for _, payload in requests]
        responses = connection.send_requests(FunctionCode.GET_MULTI_VARIABLES, payloads, parallel=self.max_parallel)
        for (chunk, _), response in zip(requests, responses, strict=True):
            parsed = _parse_read_response(response, expected_count=len(chunk))
            if len(parsed) != len(chunk):
                raise S7RequestError(f"Symbolic multi-read failed: PLC returned {len(parsed)} of {len(chunk)} items")
            results.extend(parsed)
        return results

    def write_symbolic(
        self, access_area: int, lids: list[int], data: bytes, symbol_crc: int = 0, *, datatype: DataType = DataType.BLOB
    ) -> None:
        """Write a variable using S7CommPlus symbolic (LID-based) access.

        .. warning:: This method is **experimental** and may change.

        See :meth:`read_symbolic` for context on when to use symbolic access
        and I/Q/M area caveats.

        .. note:: Writing a symbolic BOOL tag does **not** update the
           physical PAQ byte on some S7-1200 firmware versions. A
           subsequent read of the physical byte LID may show a different
           value than the symbolic BOOL LID.

        Args:
            access_area: Access area ID.
            lids: LID path through the symbol tree.
            data: Raw bytes to write.
            symbol_crc: Symbol CRC for layout validation (0 = skip check).
            datatype: Target PLC datatype, as reported by browse(). BLOB preserves
                legacy calls but is not a generic replacement for scalar types.
        """
        connection = self._require_connected()

        payload = _build_symbolic_write_payload(
            access_area,
            lids,
            data,
            symbol_crc,
            protocol_version=connection.write_delete_qualifier_version,
            datatype=datatype,
        )
        response = connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
        _parse_write_response(response)

    def refresh_tag_catalog(self) -> SymbolCatalog:
        """Browse the PLC and replace the cached symbolic tag catalog."""
        tree, signature, times = self._browse_layout()
        self._symbol_catalog = SymbolCatalog._from_tree(tree)
        # A type-info object that did not answer the filtered EXPLORE stays checked by
        # block list only; recording it again would rebrowse the catalog on every check.
        times = {ti_rid: time for ti_rid, time in times.items() if ti_rid not in self._silent_type_infos}
        self._block_layout_signature, self._type_info_times = signature, times
        return self._symbol_catalog

    def refresh_caches_if_program_changed(self) -> bool:
        """Refresh the tag catalog when the PLC program changed.

        Named reads and writes send SymbolCRC 0, so the PLC does not verify that a
        cached address still names the same variable. After a download that changes
        a block, the cached addresses can point at the wrong variable. This compares
        the data-block list with the one the catalog was built from and, when that is
        unchanged, the type-info modification time of every cached data block (one
        small EXPLORE each), and rebuilds the catalog when either changed. A recorded
        time that no longer answers counts as a change, since a download may have
        replaced the type-info object. Without a cached catalog it browses one. It is
        opt-in: nothing is refreshed implicitly.

        This narrows the window in which a stale address is used; it does not close
        it. A change confined to a nested UDT or the PLC tag table may not show in the
        block's own modification time; an instance DB moved to another FB keeps its
        name, number and RID, and only its old type-info object is checked; a block
        whose time the PLC does not report is checked by block list only. Call
        ``refresh_tag_catalog()`` after a known download, and this method before
        writing after a possible one.

        Returns:
            ``True`` when the catalog was refreshed.

        Raises:
            S7NotConnectedError: If not connected.
        """
        self._require_connected()
        if _block_signature(self.list_datablocks()) != self._block_layout_signature:
            logger.info("The PLC data-block list changed; refreshing the tag catalog")
            self.refresh_tag_catalog()
            return True
        for ti_rid, seen in list(self._type_info_times.items()):
            current = self._read_type_info_time(ti_rid)
            if current != seen:
                logger.info("Type info %#x changed or no longer answers; refreshing the tag catalog", ti_rid)
                self.refresh_tag_catalog()
                if current is None and self._type_info_times.get(ti_rid) == seen:
                    # Still there, unchanged: the PLC does not answer the filtered EXPLORE
                    # for it. Check that block by its list entry only, not rebrowse every
                    # time; later catalog refreshes leave it out as well.
                    self._silent_type_infos.add(ti_rid)
                    del self._type_info_times[ti_rid]
                return True
        return False

    def _read_type_info_time(self, ti_rid: int) -> Optional[bytes]:
        """EXPLORE one type-info object for its modification time (``None`` if not reported)."""
        connection = self._require_connected()
        payload = _build_explore_request(ti_rid, [Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME])
        response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        return typeinfo.find_object_attribute(response, ti_rid, Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME)

    def resolve_tag(self, name: str) -> SymbolicTag:
        """Resolve a browsed tag name to its typed symbolic descriptor."""
        catalog = self._symbol_catalog or self.refresh_tag_catalog()
        return catalog.resolve(name)

    @_retry_on_dropped_connection
    def read_tag(self, name: str) -> bytes:
        """Read one symbolic tag by name."""
        result = self.read_tags([name])[0]
        if result.error is not None:
            raise result.error
        assert result.value is not None
        return result.value

    @_retry_on_dropped_connection
    def read_tags(self, names: Sequence[str]) -> list[TagResult]:
        """Read names and return a success/error for every item.

        A batch over :attr:`max_items_per_request` names or
        :attr:`max_request_bytes` is split over several requests, as in
        :meth:`read_symbolic_multi`.

        Requests carry SymbolCRC 0 (no layout check): the browsed per-entry CRC
        is not the value the PLC validates, and real CPUs reject it. Failed
        items are reported, not retried; call :meth:`refresh_tag_catalog` after
        a PLC layout change.

        With ``auto_refresh_tags`` set, an unknown name or a failed item runs
        :meth:`refresh_caches_if_program_changed` and, when the program did
        change, resolves and reads the names again, once. The check runs at
        most once per call, not when this call browsed the catalog itself, and
        not within 10 seconds of the previous automatic check. A failed item
        carries no PLC error code, so any failure triggers it; a name still
        unknown afterwards raises ``KeyError``.
        """
        if not names:
            return []
        tags, may_check = self._resolve_tags(names)
        results = self._read_resolved_tags(tags)
        if may_check and any(result.error is not None for result in results) and self._auto_refresh_check():
            results = self._read_resolved_tags([self.resolve_tag(name) for name in names])
        return results

    def _resolve_tags(self, names: Sequence[str]) -> tuple[list[SymbolicTag], bool]:
        """Resolve names; with ``auto_refresh_tags``, an unknown name checks for a program change.

        Also returns whether the caller may still run an automatic check: not
        after one ran here, and not when resolving browsed the catalog, which is
        then current.
        """
        may_check = bool(self._symbol_catalog)  # resolve_tag() browses a missing or empty catalog
        try:
            return [self.resolve_tag(name) for name in names], may_check
        except KeyError:
            if not (may_check and self._auto_refresh_check()):
                raise
        return [self.resolve_tag(name) for name in names], False

    def _auto_refresh_check(self) -> bool:
        """Run the automatic program-change check, unless one ran recently; ``True`` if it refreshed."""
        if not self.auto_refresh_tags:
            return False
        now = time.monotonic()
        last = self._last_auto_refresh_check
        if last is not None and now - last < _AUTO_REFRESH_MIN_INTERVAL:
            logger.debug("Skipping the automatic program-change check; the last one ran %.1f s ago", now - last)
            return False
        self._last_auto_refresh_check = now
        return self.refresh_caches_if_program_changed()

    def _read_resolved_tags(self, tags: Sequence[SymbolicTag]) -> list[TagResult]:
        values = self.read_symbolic_multi([(tag.access_area, list(tag.lids), 0) for tag in tags])
        return [
            TagResult(tag=tag, value=value)
            if value is not None
            else TagResult(tag=tag, error=S7RequestError(f"Symbolic read failed for {tag.name!r}"))
            for tag, value in zip(tags, values)
        ]

    def write_tag(self, name: str, data: bytes) -> None:
        """Write one symbolic tag by name using its resolved PValue datatype."""
        result = self.write_tags({name: data})[0]
        if result.error is not None:
            raise result.error

    def write_tags(self, values: Mapping[str, bytes]) -> list[TagResult]:
        """Write names and return a success/error per item.

        A batch over :attr:`max_items_per_request` names or
        :attr:`max_request_bytes` is split over several requests, sent in order,
        so it is not atomic; a tag the PLC refuses does not stop the batch. If a
        connection, timeout or protocol failure interrupts the batch after its
        first request, the tags written so far keep their results and every
        later tag gets one :class:`~s7commplus.error.S7WriteError`, raised from
        that failure, whose ``unknown`` positions may or may not have been
        written and whose ``not_sent`` positions were never sent. A failure of
        the first request propagates unchanged, as for a single request.

        Each value is the tag's raw big-endian bytes in the layout
        :meth:`read_tags` returns. A STRING is the bytes ``[max length, length,
        characters...]`` and a WSTRING the same as big-endian UINTs, both padded
        with zeros to the declared length (``SymbolicTag.string_length``); a
        DATE_AND_TIME is its eight BCD bytes. :meth:`SymbolicTag.encode_value`
        builds these from Python values. A CHAR goes out as a USINT, and a
        STRING, WSTRING or DATE_AND_TIME as an array of that layout.

        Writes are deliberately never retried: a transport failure can leave
        the caller unable to know whether the PLC applied the request, and a
        stale address may already have written another variable. With
        ``auto_refresh_tags`` set, an unknown name, before anything is sent,
        runs the program-change check as in :meth:`read_tags`; a write to a
        stale address does not, so call :meth:`refresh_caches_if_program_changed`
        before writing after a possible download.

        Raises:
            ValueError: A value is too large for one request on its own;
                nothing is sent.
        """
        self._require_connected()
        if not values:
            return []
        tags, _ = self._resolve_tags(list(values))
        # Resolving may browse and reconnect, which gives the sync client a new connection.
        connection = self._require_connected()
        items = _plan_tag_writes(tags, values.values())

        def build_write(chunk: list[SymbolicWriteItem]) -> bytes:
            return _build_multi_symbolic_write_payload(chunk, connection.object_qualifier_version)

        results: list[TagResult] = [TagResult(tag=tag) for tag in tags]
        answered = 0
        for chunk, payload in self._plan_requests(items, build_write):
            try:
                response = connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
            except Exception as error:
                if answered == 0:
                    raise
                _interrupt_tag_writes(results, answered, len(chunk), error)
                break
            _record_tag_writes(results, answered, len(chunk), response)
            answered += len(chunk)
        return results

    @_retry_on_dropped_connection
    def read_value(self, name: str) -> Any:
        """Read a tag, struct or array by name as a Python value.

        A leaf tag gives its decoded value (see :func:`s7commplus.values.decode`).
        The name of a struct, UDT instance or array gives a ``dict`` or ``list``
        built from all its leaves, read as one batch (split over several requests
        like :meth:`read_tags` when it is large); a DTL gives a
        :class:`datetime.datetime`.

        With ``auto_refresh_tags`` set, a name not in the catalog runs the
        program-change check of :meth:`read_tags` once (rate-limited, and not
        when this call browsed the catalog itself) and is looked up again; a
        failed item does too, inside :meth:`read_tags`. A struct or array is read
        with the members known when the call started, or after that lookup: if a
        refresh during the read changes them, the call raises ``KeyError`` for a
        member that is gone and leaves out one that is new.

        Raises:
            KeyError: ``name`` is neither a tag nor a struct or array in the catalog.
            S7RequestError: The PLC reported an error for one of the items.
        """
        return self.read_values([name])[0]

    @_retry_on_dropped_connection
    def read_values(self, names: Sequence[str]) -> list[Any]:
        """Read several tags, structs or arrays as one batch of leaves; see :meth:`read_value`."""
        plans = self._plan_values(names)
        results = self.read_tags([tag.name for _, _, tags in plans for tag in tags])
        return _assemble_values(plans, results)

    def write_value(self, name: str, value: Any) -> None:
        """Write a Python value to a tag, struct or array by name.

        Accepts what :meth:`read_value` returns. A ``dict`` for a struct may give
        only some members; a ``list`` for an array must give every element. Every
        leaf is encoded before anything is sent, then the leaves are written as
        one batch through :meth:`write_tags`, which splits a large batch over
        several requests; such a batch is not atomic. Like every write, it is
        never retried. With ``auto_refresh_tags`` set, a name not in the catalog
        runs the program-change check once, as for :meth:`read_value`, before
        anything is encoded or sent.

        Raises:
            KeyError: ``name`` is neither a tag nor a struct or array in the catalog.
            TypeError, ValueError: ``value`` does not fit the PLC type, or a
                leaf is too large for one request; nothing is sent.
            S7RequestError: The PLC rejected one of the items, or a failure
                interrupted a split batch; it is raised from the first failed
                item's error, and the other items may have been written.
        """
        self.write_values({name: value})

    def write_values(self, values: Mapping[str, Any]) -> None:
        """Write several tags, structs or arrays as one batch of leaves; see :meth:`write_value`."""
        encoded = _encode_values(self._plan_values(list(values)), values)
        _raise_failures(self.write_tags(encoded), "writes")

    def _plan_values(self, names: Sequence[str]) -> list[_ValuePlan]:
        """Look up each name's leaf tags; with ``auto_refresh_tags``, an unknown name checks once for a program change.

        Only the lookup is retried after the check, never an encoding or a
        request. As in :meth:`_resolve_tags`, no check runs when this call
        browsed the catalog, which is then current.
        """
        may_check = bool(self._symbol_catalog)  # refresh_tag_catalog() browses a missing or empty catalog
        catalog = self._symbol_catalog or self.refresh_tag_catalog()
        try:
            return _value_plans(catalog, names)
        except KeyError:
            if not (may_check and self._auto_refresh_check()):
                raise
        return _value_plans(self._symbol_catalog or self.refresh_tag_catalog(), names)

    def explore(self, explore_id: int = 0, attributes: Sequence[int] | None = None) -> bytes:
        """Browse the PLC object tree.

        Args:
            explore_id: RID of the object to explore. 0 explores the PLC program (`Ids.NATIVE_THE_PLC_PROGRAM_RID`).
            attributes: Attribute IDs to request. None or empty returns every attribute. Ignored on V1 SessionKey
                sessions without `legacy_s7_1500`, whose EXPLORE format carries no attribute list.

        Returns:
            Raw response payload. Read the compressed XML documents in it with `s7commplus.iter_preset_streams`.

        Raises:
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue, e.g. for an object that does not exist.
        """
        connection = self._require_connected()

        # A legacy_s7_1500 session explores in the VLQ format with an attribute list, as list_datablocks() does
        if connection._session_key is not None and not connection.legacy_s7_1500:
            explore_id = explore_id or 0x38
            payload = _build_explore_payload_v3(explore_id)
        else:
            explore_id = explore_id or Ids.NATIVE_THE_PLC_PROGRAM_RID
            payload = _build_explore_request(explore_id, list(attributes or []))
        response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, f"EXPLORE of 0x{explore_id:08X}")
        return response

    def explore_xml(self, explore_id: int = 0, attributes: Sequence[int] | None = None) -> str | None:
        """EXPLORE a PLC object and decompress the XML metadata from the response.

        S7-1200/1500 PLCs (FW V4.5+) compress XML metadata — tag definitions,
        interface descriptions, line comments, etc. — using zlib with Siemens
        preset dictionaries. This method sends an EXPLORE request and
        decompresses the first zlib stream found in the response.

        .. warning:: This method is **experimental** and may change.

        Args:
            explore_id: RID of the object to explore. 0 explores the PLC program.
            attributes: Attribute IDs to request. None or empty returns every attribute.

        Returns:
            Decompressed XML as a UTF-8 string, or ``None`` if the response
            contains no recognisable zlib stream.

        Raises:
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue (see `explore`).
        """
        raw = self.explore(explore_id, attributes)
        return find_and_decompress(raw)

    def set_plc_operating_state(self, state: int, timeout: Optional[float] = 20.0) -> None:
        """Change the PLC operating state to STOP or RUN, and wait until the CPU is there.

        Sends the request of :meth:`request_operating_state`, raises if the PLC
        refuses it, then reads the state back with :meth:`get_cpu_state` until it
        matches. A CPU takes a moment after acknowledging the request, more for
        RUN, which runs the startup and may report ``"UNKNOWN"`` meanwhile. A PLC
        that reports ``"UNKNOWN"`` before the request too does not report its
        state, and is not waited for.

        .. warning::

            This stops or starts the PLC program. Use it only on a controller
            where that is safe. ``STOP`` and ``RUN`` are confirmed on five CPUs (issue #8): a CPU 1211C FW
            V4.7, a CPU 1511-1 PN FW V2.9, a CPU 1512C-1 PN FW V2.9, and two CPU 1512SP
            F-1 PN at FW V2.6 (without TLS) and V4.1. ``RESET_RETENTIVE`` and
            ``RUN_REDUNDANT`` are untested and refused.

        Args:
            state: ``OperatingStateRequest.STOP`` or ``OperatingStateRequest.RUN``.
            timeout: Seconds to wait for the CPU to report the state, or ``None``
                not to wait.

        Raises:
            ValueError: ``state`` is not an ``OperatingStateRequest`` value.
            NotImplementedError: ``state`` is ``RESET_RETENTIVE`` or ``RUN_REDUNDANT``;
                nothing is sent.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the request.
            S7TimeoutError: If the CPU does not report ``state`` within ``timeout``.
        """
        requested, target = _operating_state_target(state)
        _check_timeout("timeout", timeout)
        # A CPU in startup reports "UNKNOWN" for a moment (a CPU 1512SP F-1 PN FW V3.0
        # for about a second after RUN), so "UNKNOWN" only ends the wait for a PLC
        # that did not report its state before the request either.
        reports_state = timeout is not None and (self.get_cpu_state()) != "UNKNOWN"
        change = self.request_operating_state(requested)
        parse_or_raise_for_return_value(change.response, f"operating-state request {requested.name}")
        if timeout is None:
            return
        deadline = time.monotonic() + timeout
        while True:
            reached = self.get_cpu_state()
            if reached == target or (reached == "UNKNOWN" and not reports_state):
                return
            if time.monotonic() >= deadline:
                raise S7TimeoutError(f"The CPU reports {reached}, not {target}, {timeout:g} s after the request was accepted")
            _sleep(_OPERATING_STATE_POLL_INTERVAL)

    @_retry_on_dropped_connection
    def get_cpu_state(self) -> str:
        """Get PLC CPU operating state via S7CommPlus.

        .. warning:: This method is **experimental** and may change.

        Returns:
            One of ``"RUN"``, ``"STOP"``, or ``"UNKNOWN"``.
        """
        connection = self._require_connected()

        # Read the CPU exec unit object to get the running state
        payload = _build_explore_request(Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, [])
        response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, "CPU state read")
        return _parse_cpu_state(response)

    @_retry_on_dropped_connection
    def get_station_name(self) -> Optional[str]:
        """Read the station name: the CPU's name in the TIA project, e.g. ``"PLC_1"``.

        .. warning:: This method is **experimental** and may change. Read from a CPU 1211C FW V4.7, a CPU
           1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6.

        Sends one EXPLORE of the CPU object (RID ``0x30``) and reads its ObjectVariableTypeName (233).

        Returns:
            The station name, or None when the PLC's reply does not carry it.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        return parse_station_name(self.explore(STATION_RID, [STATION_NAME_ATTRIBUTE]))

    @_retry_on_dropped_connection
    def get_network_parameters(self) -> NetworkParameters:
        """Read the IP address, subnet mask, router and PROFINET device name of the PLC's interface X1.

        .. warning:: This method is **experimental** and may change. Read from a CPU 1211C FW V4.7, a CPU
           1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6.

        Sends one EXPLORE of the interface's network parameters (RID ``0x4D``); see `s7commplus.network`
        for the layout. The MAC address is not in the reply.

        Returns:
            A :class:`~s7commplus.NetworkParameters`.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed, or does not carry the parameters.
        """
        return parse_network_parameters(self.explore(NETWORK_PARAMETERS_RID, [NETWORK_PARAMETERS_ATTRIBUTE]))

    @_retry_on_dropped_connection
    def get_languages(self) -> tuple[int, ...]:
        """Read the languages of the texts in the PLC, as Windows LCIDs (see `LanguageId`), e.g. ``(1031, 1033)``.

        .. warning:: This method is **experimental** and may change. See `s7commplus.text_library` for the PLCs seen.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        return parse_languages(self.explore(Ids.NATIVE_THE_TEXT_CONTAINER_RID, [Ids.TEXT_CONTAINER_LANGUAGES]))

    @_retry_on_dropped_connection
    def get_text_lists(self, language_ids: Optional[Sequence[int]] = None) -> TextLists:
        """Read the text lists of the TIA project and of the PLC's system diagnostics.

        .. warning:: This method is **experimental** and may change. See `s7commplus.text_library` for the PLCs seen.

        Pass the result to `read_alarms` or `receive_alarm_notification` to have the lists filled in the alarm texts.
        Sends one EXPLORE per language and two or three more. The lists change only with a download, so read them once.

        Example::

            lists = client.get_text_lists()
            print(lists.find(2, 4, 1033))  # "STOP": the text of value 4 in the list of CPU states
            alarms = client.read_alarms(text_lists=lists)

        Args:
            language_ids: The languages to read; None reads every language of the project. The texts of no language are
                always read.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue, e.g. for a language it does not have.
            ValueError: If a reply is truncated or malformed.
        """
        languages = self.get_languages() if language_ids is None else tuple(language_ids)
        lists: list[TextList] = []
        for language_id in dict.fromkeys((0, *languages)):
            reply = self._explore_if_found(Ids.TEXT_LISTS_BASE_RID + language_id, [], language_ids is None or not language_id)
            if reply is not None:
                lists.extend(parse_text_lists(reply, language_id))
        reply = self._explore_if_found(Ids.SYSTEM_DIAGNOSTICS_RID, [Ids.SYSTEM_DIAGNOSTICS_TEXT_LIST_NAMES])
        names = {} if reply is None else parse_text_list_names(reply)
        return TextLists(languages, tuple(lists), PRODIAG_TEXT_LISTS | names)

    @_retry_on_dropped_connection
    def get_alarm_texts(self, language_ids: Optional[Sequence[int]] = None) -> dict[int, dict[int, AlarmText]]:
        """Read the texts of every alarm the PLC can raise, whether it is active or not.

        .. warning:: This method is **experimental** and may change. See `s7commplus.text_library` for the PLCs seen.

        The texts are templates, with tokens such as ``@1%d@`` where an active alarm has its values.

        Args:
            language_ids: The languages to read; None reads every language of the project.

        Returns:
            The texts of each alarm by language, by the alarm's `Alarm.cpu_alarm_id`.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue, e.g. for a language it does not have.
            ValueError: If a reply is truncated or malformed.
        """
        alarms: dict[int, dict[int, AlarmText]] = {}
        for language_id in self.get_languages() if language_ids is None else language_ids:
            reply = self._explore_if_found(Ids.ALARM_TEXTS_BASE_RID + language_id, [], language_ids is None)
            for cpu_alarm_id, text in () if reply is None else parse_alarm_texts(reply, language_id).items():
                alarms.setdefault(cpu_alarm_id, {})[language_id] = text
        return alarms

    def _explore_if_found(self, relation_id: int, attributes: Sequence[int], optional: bool = True) -> Optional[bytes]:
        """An EXPLORE of an object; None when it is ``optional`` and the PLC does not have it."""
        try:
            return self.explore(relation_id, attributes)
        except S7ReturnValueError as error:
            if optional and error.error_code == ServiceResult.OBJECT_NOT_FOUND:
                return None
            raise

    @_retry_on_dropped_connection
    def get_alarm_classes(self) -> tuple[AlarmClass, ...]:
        """Read the alarm classes the blocks of the program use, by id.

        .. warning:: This method is **experimental** and may change. See `s7commplus.alarm.parse_alarm_classes` for the
           PLCs seen.

        `AlarmHmiInfo.alarm_class` of an active alarm is the id of its class. The classes every TIA project has, 33
        "Acknowledgement" and 34 "No Acknowledgement", are always in the result.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        return parse_alarm_classes(self.explore(Ids.NATIVE_THE_PLC_PROGRAM_RID, [Ids.BLOCK_ALARM_DESCRIPTION]))

    @_retry_on_dropped_connection
    def get_communication_limits(self) -> CommunicationLimits:
        """Read how many tags a request may hold, and how many subscriptions the CPU takes and has left.

        .. warning:: This method is **experimental** and may change. See `s7commplus.cpu_limits` for the PLCs seen.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the read.
            S7ProtocolError: If the reply is malformed.
        """
        connection = self._require_connected()
        payload = limits_read_payload(connection.object_qualifier_version)
        reply = connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        return limits_from_values(variables_from_reply(reply, range(len(LIMIT_VARIABLES)), "Read of the communication limits"))

    @_retry_on_dropped_connection
    def get_program_structure(self) -> ProgramStructure:
        """Read the program's blocks, data types and tag tables with the folders they are in in TIA Portal.

        .. warning:: This method is **experimental** and may change. See `s7commplus.program_structure` for the PLCs seen.

        Example::

            for block in client.get_program_structure().blocks:
                print("/".join(block.folder), block.name, block.language, block.modified)

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed, or does not carry the structure.
        """
        return parse_program_structure(self.explore(Ids.ES_INFO_RID, [Ids.CONSTANTS_GLOBAL_SYMBOLICS]))

    @_retry_on_dropped_connection
    def read_identification(self) -> PlcIdentification:
        """Read what the CPU reports about itself: serial number, full firmware version, plant designation and more.

        Reads the CPU's four PROFINET I&M records and its module name, as TIA
        Portal's "Online & diagnostics" page does, with one request each. A
        read the PLC refuses leaves its fields ``None``: a CPU 1211C FW V4.5
        with a password answers the I&M0 record (order number, serial number,
        hardware revision, firmware) before a login, while TIA read the other
        records and the module name only after logging in.

        Follows TIA Portal V21 captures of a CPU 1211C FW V4.5.2 and a CPU 1512SP
        F-1 PN FW V1.8.4. Read in full from a CPU 1512SP F-1 PN FW V1.8.4 (V1), a
        CPU 1511-1 PN FW V2.9.9 (V1, and V2 with TLS) and a CPU 1512SP F-1 PN FW
        V3.0.3 (TLS), the last also at protection level 3 before a login.

        Returns:
            A :class:`~s7commplus.identification.PlcIdentification`.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ProtocolError: If a reply is malformed.
        """
        connection = self._require_connected()
        replies = {
            key: connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, payload, integrity_tail=4)
            for key, payload in identification_reads()
        }
        return identification_from_replies(replies)

    @_retry_on_dropped_connection
    def get_plc_time(self) -> datetime.datetime:
        """Read the PLC's clock.

        TIA follows the clock with a subscription instead; this reads the same
        variable directly. Read from a CPU 1512SP F-1 PN FW V1.8.4 and V3.0.3 and a
        CPU 1511-1 PN FW V2.9.9.

        Returns:
            The PLC time as a timezone-aware UTC :class:`datetime.datetime`.
            The PLC counts nanoseconds; microseconds are kept.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the read.
            S7ProtocolError: If the reply is malformed.
        """
        connection = self._require_connected()
        reply = connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, clock_read_payload(), integrity_tail=4)
        return clock_from_reply(reply)

    @_retry_on_dropped_connection
    def get_cycle_time(self) -> CycleTime:
        """Read the CPU's cycle time: current, shortest and longest, and the configured limits.

        .. warning:: This method is **experimental** and may change. See `s7commplus.cpu_usage` for the PLCs seen.

        These are the values of TIA Portal's "Online & diagnostics" page "Cycle time". Sends one request.

        Returns:
            A :class:`~s7commplus.CycleTime`, in milliseconds.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the read, e.g. for lack of access.
            S7ProtocolError: If the reply is malformed.
        """
        values = self._read_cpu_variables(Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, CYCLE_TIME_VARIABLES, "Read of the cycle time")
        return cycle_time_from_values(values)

    @_retry_on_dropped_connection
    def get_memory_usage(self) -> MemoryUsage:
        """Read how much of the CPU's load, work and retain memory is in use.

        .. warning:: This method is **experimental** and may change. See `s7commplus.cpu_usage` for the PLCs seen.

        These are the values of TIA Portal's "Online & diagnostics" page "Memory". Sends two requests.

        Example::

            usage = client.get_memory_usage()
            if usage.work is not None:
                print(f"{usage.work.used} of {usage.work.total} bytes of work memory in use")

        Returns:
            A :class:`~s7commplus.MemoryUsage`. An S7-1200 reports no separate `code` and `data`.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the read, e.g. for lack of access.
            S7ProtocolError: If a reply is malformed.
        """
        values = self._read_cpu_variables(Ids.NATIVE_THE_CPU_COMMON_RID, MEMORY_VARIABLES, "Read of the memory usage")
        # only an S7-1500's load memory needs the card, so a refusal is no error
        card = self._read_cpu_variables(Ids.NATIVE_THE_CARD_READER_WRITER_RID, MEMORY_CARD_VARIABLES)
        return memory_usage_from_values(values | card)

    def _read_cpu_variables(self, object_id: int, variables: Sequence[int], operation: Optional[str] = None) -> dict[int, int]:
        """The values of several variables of one CPU object; without ``operation`` a refusal gives none."""
        connection = self._require_connected()
        payload = variables_read_payload(object_id, variables, connection.object_qualifier_version)
        reply = connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        return variables_from_reply(reply, variables, operation)

    def set_plc_time(self, value: datetime.datetime) -> None:
        """Set the PLC's clock, as TIA Portal's "Set time" does.

        The PLC keeps its clock in UTC; TIA shows it in the time zone set in the
        CPU's properties. Pass an aware datetime, e.g.
        ``datetime.datetime.now(datetime.timezone.utc)``.

        Seen on a CPU 1211C FW V4.5.2 and a CPU 1512SP F-1 PN FW V1.8.4 in
        TIA Portal V21 captures. The sync client set both clocks, and those of a
        CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V3.0.3 (TLS).

        Args:
            value: The new time; must be timezone-aware and not before 1970.

        Raises:
            ValueError: If ``value`` is naive or before 1970; nothing is sent.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the write, e.g. for lack of access.
        """
        payload = clock_write_payload(value)
        connection = self._require_connected()
        response = connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4)
        parse_or_raise_for_return_value(response, "Write of the PLC time")

    @_retry_on_dropped_connection
    def take_snapshot(self, block: str | int) -> DataBlockSnapshot:
        """Read all values of a data block at once, to put them back later with `load_snapshot`.

        .. warning:: This method is **experimental** and may change. See `s7commplus.snapshot` for the PLCs seen.

        These are the values TIA Portal's "Snapshot of the actual values" reads. Only reads: the PLC keeps no
        copy, and TIA's snapshot column does not show it. Sends five requests, so the values of a program
        that is running can come from different cycles.

        Example::

            snapshot = client.take_snapshot("Recipe")
            ...
            client.load_snapshot(snapshot)

        Args:
            block: The data block's name or number. A name is looked up with `list_datablocks` first.

        Raises:
            KeyError: If no data block has that name.
            TypeError: If `block` is neither a name nor a number.
            ValueError: If the number is not 1 to 65535.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses a read, e.g. for lack of access or a block that does not exist.
            S7ProtocolError: If a reply is malformed.
        """
        return self._read_block_values(self._datablock_number(block), Ids.DB_VALUE_ACTUAL)

    def load_snapshot(self, snapshot: DataBlockSnapshot) -> None:
        """Write all values of a snapshot back to its data block, as TIA Portal's "Load snapshots as actual values" does.

        .. warning:: This method is **experimental**. It overwrites every value of the block, also while the
           program runs, and also those tags TIA shows as not writable. Use it only on a controller where that is safe.

        Connect with ``session_role=1`` (engineering station) for this. It was tested so on a CPU 1511-1 PN FW V2.9.9,
        which refuses it without the role, and on a CPU 1512SP F-1 PN FW V4.1.6. A CPU 1211C FW V4.7 refuses it
        with the role too, before anything is written.

        The block must still have the layout it had when the snapshot was taken; that is checked first.
        Its values go out in up to three requests, so the program can see new and old values together for
        a moment, and an error can leave a part of the values written: a note on the error then says which.
        A write is never retried.

        Args:
            snapshot: What `take_snapshot` returned.

        Raises:
            ValueError: If the block's layout changed, or a part of the snapshot is too large for one request
                (see :attr:`max_request_bytes`). Nothing is written.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses a request, e.g. for lack of access.
            S7ProtocolError: If a reply is malformed.
        """
        connection = self._require_connected()
        payloads = part_write_payloads(snapshot, self.max_request_bytes, self._frame_overhead())
        response = connection.send_request(FunctionCode.SET_VARIABLE, begin_load_payload(connection.session_id), integrity_tail=4)
        check_load_started(response)
        attempted: list[str] = []
        try:
            layout = self._read_block_layout(snapshot.number)
            sizes = {}
            for part in PARTS:
                payload = part_size_payload(snapshot.number, part)
                reply = connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, payload, integrity_tail=4)
                sizes[part] = part_size_from_reply(reply, snapshot.number, part)
            check_layout(snapshot, layout, sizes)
            for part, name in PARTS.items():
                attempted.append(name)
                response = connection.send_request(FunctionCode.SET_VAR_SUBSTREAMED, payloads[part], integrity_tail=4)
                parse_or_raise_for_return_value(response, f"Write of the {name} values of DB{snapshot.number}")
        except Exception as error:
            if attempted:
                error.add_note(f"The {' and '.join(attempted)} values of DB{snapshot.number} may have been written")
            try:
                payload = end_load_payload(connection.session_id)
                connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4)
            except S7Error as ending:
                logger.debug("Could not end loading data block values: %s", ending)
            raise
        response = connection.send_request(FunctionCode.SET_VARIABLE, end_load_payload(connection.session_id), integrity_tail=4)
        parse_or_raise_for_return_value(response, "End of loading data block values; the values were written")

    def reset_to_start_values(self, block: str | int) -> None:
        """Set all values of a data block to their start values, as TIA Portal's "Load start values as actual values" does.

        .. warning:: This method is **experimental**. It overwrites every value of the block, the retentive ones
           too, also while the program runs. Use it only on a controller where that is safe.

        The start values are those in the PLC, which are the project's as of the last download of the block.
        They are written as `load_snapshot` writes a snapshot: with the same session role, PLCs, checks and errors.

        Args:
            block: The data block's name or number. A name is looked up with `list_datablocks` first.

        Raises:
            KeyError: If no data block has that name.
            TypeError: If `block` is neither a name nor a number.
            ValueError: If the number is not 1 to 65535, or as `load_snapshot`.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses a request, e.g. for lack of access or a block that does not exist.
            S7ProtocolError: If a reply is malformed.
        """
        self.load_snapshot(self._read_block_values(self._datablock_number(block), Ids.DB_VALUE_INITIAL))

    def _datablock_number(self, block: str | int) -> int:
        """The number of a data block given by name or number."""
        self._require_connected()
        _check_block(block, "DB")
        return _block_rid(block, "DB", self.list_datablocks() if isinstance(block, str) else ()) & 0xFFFF

    def _read_block_layout(self, number: int) -> tuple[int, int]:
        """What tells that a data block still has the same layout: its type info RID and layout stamp."""
        connection = self._require_connected()
        type_info, stamp = layout_payloads(number)
        type_info_reply = connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, type_info, integrity_tail=4)
        stamp_reply = connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, stamp, integrity_tail=4)
        return layout_from_replies(type_info_reply, stamp_reply, number)

    def _read_block_values(self, number: int, values: int) -> DataBlockSnapshot:
        """All actual or start values of a data block."""
        connection = self._require_connected()
        type_info_rid, layout_stamp = self._read_block_layout(number)
        parts = {}
        for part, name in PARTS.items():
            reply = connection.send_request(
                FunctionCode.GET_VAR_SUBSTREAMED, part_payload(number, values, part), integrity_tail=4
            )
            parts[name] = part_from_reply(reply, number, part)
        return DataBlockSnapshot(number, type_info_rid, layout_stamp, **parts)

    def request_operating_state(self, state: int) -> OperatingStateChange:
        """Send an operating-state (RUN/STOP) request and return the raw exchange.

        .. warning::

            ``STOP`` and ``RUN`` are confirmed on five CPUs (issue #8): a CPU 1211C FW
            V4.7, a CPU 1511-1 PN FW V2.9, a CPU 1512C-1 PN FW V2.9, and two CPU 1512SP
            F-1 PN at FW V2.6 (without TLS) and V4.1. The other
            :class:`~s7commplus.protocol.OperatingStateRequest` values are
            untested. Use only against a dedicated, non-production,
            non-safety-critical controller. :meth:`set_plc_operating_state`
            sends the same request, checks the answer and waits for the state.

        Unlike most methods, this one does **not** raise on a non-zero
        ReturnValue: it returns the request bytes, response bytes and ReturnValue
        verbatim so a caller can record exactly what the PLC did. It also makes
        no claim that the state actually changed — read it back with
        :meth:`get_cpu_state` to confirm.

        Args:
            state: Target operating state, an ``OperatingStateRequest`` value
                (``STOP=1``, ``RESET_RETENTIVE=2``, ``RUN=3``, ``RUN_REDUNDANT=4``).

        Returns:
            An :class:`OperatingStateChange` with the sent and received bytes.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
        """
        connection = self._require_connected()
        payload = _build_set_operating_state_payload(Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, int(state))
        response = connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4)
        return_value, _ = decode_uint64_vlq(response, 0)
        return OperatingStateChange(state=int(state), request=payload, response=response, return_value=return_value)

    def upload_block(self, block_type: int, block_number: int) -> bytes:
        """Upload (read) a program block from the PLC. Not implemented yet.

        Earlier versions sent a guessed GET_VAR_SUBSTREAMED request that follows
        no captured exchange, and returned whatever came back without checking
        the PLC's return value. Until the request is derived from a real block
        upload and validated on hardware, this refuses without sending anything.

        Args:
            block_type: Block type.
            block_number: Block number.

        Raises:
            NotImplementedError: Always.
        """
        raise NotImplementedError(
            "Uploading a block is not implemented yet: the request has not been derived from a capture or validated on a real PLC"
        )

    def download_block(self, block_type: int, block_number: int, data: bytes) -> None:
        """Download (write) a program block to the PLC. Not implemented yet.

        Earlier versions sent a guessed SET_VAR_SUBSTREAMED request that follows
        no captured exchange, and ignored the PLC's answer, so they could report
        success when nothing was written. Until the request is derived from a
        real block download and validated on hardware, this refuses without
        sending anything.

        Args:
            block_type: Block type.
            block_number: Block number.
            data: Raw block data to write.

        Raises:
            NotImplementedError: Always.
        """
        raise NotImplementedError(
            "Downloading a block is not implemented yet: the request has not been derived from a capture or validated on a real PLC"
        )

    def list_datablocks(self) -> list[ProgramObject]:
        """List all datablocks on the PLC via EXPLORE.

        .. warning:: This method is **experimental** and may change.

        Returns:
            One `ProgramObject` per data block; `ProgramObject.number` is the DB number, and
            `ProgramObject.db_kind` tells global, instance and UDT-typed DBs apart from the
            type-info RID the request asks for (not on a V1 SessionKey session without
            `legacy_s7_1500`, whose reply carries no attributes; there it is `DataBlockKind.UNKNOWN`).
            The list ends at the first attribute value the codec cannot decode.

        Note:
            ``knowhow_protected`` is read from the ``Block.KnowhowProtected``
            attribute. S7-1200 and S7-1500 CPUs send it for every block as a
            WORD that is 0 when the block is not protected; a non-zero WORD,
            or the struct form, reads as ``True``. No know-how protected block
            has been seen on a PLC yet.
        """
        connection = self._require_connected()

        if connection._session_key is not None and not connection.legacy_s7_1500:
            # V1-initial PLCs: explore the DB wildcard address (0x8A11FFFF)
            # matching TIA Portal's browse pattern
            payload = _build_explore_payload_v3(0x8A11FFFF)
            response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
            parse_or_raise_for_return_value(response, "Data block list")
            return _parse_explore_datablocks(response)
        return [obj for obj in self.program_objects() if obj.is_datablock]

    def program_objects(self) -> list[ProgramObject]:
        """List every object of the PLC program: blocks, UDTs and the objects that contain them.

        .. warning:: This method is **experimental** and may change.

        Sends the same single EXPLORE request as `list_datablocks`, asking only for
        each object's name and block number. Filter on `ProgramObject.class_id`, e.g.
        `Ids.FB_CLASS_RID`, to pick one kind of object.

        Returns:
            One entry per object, children before their parent. The list ends at the first
            attribute value the codec cannot decode, as does `list_datablocks`.

        Raises:
            NotImplementedError: On a V1 SessionKey session without `legacy_s7_1500`, which does not explore the program.
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
        """
        connection = self._require_connected()
        if connection._session_key is not None and not connection.legacy_s7_1500:
            raise NotImplementedError("program_objects() is not supported on V1 SessionKey sessions")

        response = connection.send_request(FunctionCode.EXPLORE, _PROGRAM_TREE_EXPLORE, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, "Program object list")
        return _parse_program_objects(response)

    def get_comments(self, max_comments: int = 1_000_000, max_depth: int = 64) -> Comments:
        """Read the comments typed in TIA Portal for every data block and process area.

        .. warning:: This method is **experimental** and may change. Verified on S7-1200 and S7-1500 V2 TLS sessions only.

        Explores the program once for the name, interface and comments of every block
        and process area. An object whose interface or comment document is corrupt is skipped.

        Every member typed with a UDT or an FB gets a copy of that block's comments, so a few
        nested UDTs can multiply into very many names; the limits stop a program, or a PLC,
        that expands them without bound.

        Example::

            comments = client.get_comments()
            for variable in client.browse():
                print(variable["name"], comments.find(variable["name"]))

        Args:
            max_comments: The most comments to resolve, counted over every block and copy.
            max_depth: The most levels of blocks typed with a block, such as UDTs nested in UDTs.

        Returns:
            The comments, keyed by the names `browse` returns.

        Raises:
            NotImplementedError: On a V1 SessionKey session without `legacy_s7_1500`, which does not explore the program.
            S7ReturnValueError: If the PLC answers an EXPLORE of the program with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed, or the comments exceed the limits
                `max_comments` and `max_depth`.
        """
        connection = self._require_connected()
        # explore() drops the attribute list on a SessionKey session without legacy_s7_1500
        if connection._session_key is not None and not connection.legacy_s7_1500:
            raise NotImplementedError("get_comments() is not supported on V1 SessionKey sessions")
        # names and documents from one snapshot of the program
        payload = self.explore(Ids.NATIVE_THE_PLC_PROGRAM_RID, CommentCollector.ATTRIBUTES)
        return collect_comments(payload, max_comments=max_comments, max_depth=max_depth)

    def block_properties(self, block: str | int, block_type: str = "DB") -> BlockProperties:
        """Read the properties TIA Portal shows for a block: sizes, times, title, comment and header.

        .. warning:: This method is **experimental** and may change. Verified on S7-1500 only:
           data blocks on FW V1.8 without TLS, FW V2.9 and FW V3.0 over TLS; FBs, FCs and a
           program-cycle OB on FW V1.8 without TLS and FW V2.9 over TLS.

        Sends one EXPLORE of the block. A data block given by name is first looked up with
        `list_datablocks`, and any other block, by name or number, with `program_objects`;
        each sends one more.

        For a data block, `BlockProperties.db_kind` says whether it is a global DB, the instance
        DB of an FB or a DB typed with a UDT, and `BlockProperties.db_type_name` names that FB or UDT.

        ``"FB"`` and ``"FC"`` also find a system block (``"SFB"``, ``"SFC"``) when no other block has the
        name or number, and `BlockProperties.block_type` tells which it is.

        An OB is found only if it is a program-cycle, cyclic-interrupt, MC_Servo or MC_Interpolator OB;
        other OBs, not seen on a PLC, raise `KeyError`.

        Example::

            props = client.block_properties("Data_block_1")
            print(props.number, props.load_memory, props.last_loaded, props.title.get("en-US"))
            print(props.db_kind, props.db_type_name)  # e.g. "instance" and "Motor"
            fb = client.block_properties(60, block_type="FB")

        Args:
            block: The block's name, or its number.
            block_type: ``"DB"`` (the default), ``"FB"``, ``"FC"``, ``"OB"``, ``"SFB"`` or ``"SFC"``.

        Returns:
            The block's properties; see `BlockProperties` for what each field holds.

        Raises:
            NotImplementedError: On a V1 SessionKey session other than the S7-1500 profile
                (``legacy_s7_1500``), whose EXPLORE carries no attribute list.
            TypeError: If `block` is neither a name nor a number.
            ValueError: If `block_type` is not one of those, the number is not 1 to 65535, or the
                reply is truncated or malformed.
            KeyError: If no block of that type has that name, or none other than a DB has that number.
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue, e.g. for a DB that does not exist.
        """
        connection = self._require_connected()
        if connection._session_key is not None and not connection.legacy_s7_1500:
            raise NotImplementedError("block_properties() is not supported on V1 SessionKey sessions")
        _check_block(block, block_type)
        if block_type == "DB":
            rid = _block_rid(block, block_type, self.list_datablocks() if isinstance(block, str) else ())
        else:
            rid = _block_rid(block, block_type, self.program_objects())
        payload = _build_explore_request(rid, list(BLOCK_PROPERTY_ATTRIBUTES))
        response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, f"Block properties of 0x{rid:08X}")
        return parse_block_properties(response, rid)

    @_retry_on_dropped_connection
    def browse(self, datablocks: Collection[str | int] | None = None) -> list[dict[str, Any]]:
        """Browse the per-tag symbol tree via EXPLORE + the type info, of the whole program or of some data blocks.

        .. warning:: This method is **experimental** and may change.

        Returns a flat list of variable dicts with keys ``name``, ``access_sequence``
        (the dot-separated hex path whose first component is the access area and
        remaining components are LIDs for :meth:`read_symbolic`), ``data_type``,
        the optimized/non-optimized byte+bit offsets, and ``retain``, ``accessible``,
        ``writable`` and ``visible``: the settings TIA Portal's block editor shows for the
        tag, or for the struct, UDT or array of the block that holds it, with the raw flags
        they come from in ``attribute_flags`` and ``bitoffsetinfo_flags``. Steps: enumerate DBs, resolve
        each DB's type-info RID via a LID=1 read, explore the type info,
        then recombine into the symbol tree.

        Args:
            datablocks: The data blocks to browse, each by name or number. ``None`` browses
                every data block and the I, Q, M, timer and counter areas. For named blocks
                the client reads the types of those blocks only, with one EXPLORE per type,
                so the reply sizes do not grow with the program. If the PLC does not answer
                for one of the types, the client reads the type info of the whole program.

        Returns:
            List of variable info dicts.

        Raises:
            KeyError: The PLC has no data block with one of the names or numbers in ``datablocks``.
            S7RequestError: A block in ``datablocks`` has no type info, such as one that is in load memory only.
        """
        tree, _, _ = self._browse_layout(_checked_datablocks(datablocks))
        return [_browse_entry(info) for info in tree.iter_leaves()]

    def _browse_layout(
        self, datablocks: Sequence[str | int] | None = None
    ) -> tuple[typeinfo.SymbolTree, list[tuple[str, int, int]], dict[int, bytes]]:
        """The symbol tree of the program or of ``datablocks``, with the block-list signature and type-info modification times."""
        if self._connection is None:
            raise S7NotConnectedError("Not connected")

        # Phase A: enumerate data blocks. Phase B/C: resolve each DB's type-info RID
        # (a LID=1 read — needed for instance DBs whose TI is not their own RID) and seed
        # a root node per DB.
        root_nodes: list[typeinfo.Node] = []
        blocks = self.list_datablocks()
        wanted = _wanted_datablocks(blocks, datablocks)
        ti_rids: list[int] = []
        for chunk in _chunks([db_info.rid for db_info in wanted], self.max_items_per_request):
            # A symbolic read may prompt a TCP RST on RST-happy firmware; retry once
            # on a fresh session so the read still resolves.
            ti_rids += self._with_reconnect(lambda: self._read_typeinfo_rids(chunk))
        for db_info, ti_rid in zip(wanted, ti_rids, strict=True):
            if ti_rid == 0:
                if datablocks is not None:
                    raise S7RequestError(f"Data block {db_info.name!r} has no type info: it may be in load memory only")
                continue  # load-memory-only DB, skip
            root_nodes.append(
                typeinfo.Node(node_type=typeinfo.NodeType.ROOT, name=db_info.name, access_id=db_info.rid, relation_id=ti_rid)
            )

        if datablocks is not None:
            type_objects = self._with_reconnect(lambda: self._explore_types([node.relation_id for node in root_nodes]))
            return (
                typeinfo.SymbolTree(root_nodes, type_objects),
                _block_signature(blocks),
                _type_info_times(root_nodes, type_objects),
            )

        # Add the native process areas with their known synthetic type-info ids.
        for name, access_rid, ti_rid in typeinfo.PROCESS_AREAS:
            root_nodes.append(
                typeinfo.Node(node_type=typeinfo.NodeType.ROOT, name=name, access_id=access_rid, relation_id=ti_rid)
            )

        # Phase D: explore the OMS type-info container (a large, multi-fragment PDU).
        # The symbolic reads above may have left the socket RST on some firmware;
        # reconnect and retry if so.
        type_objects = self._with_reconnect(self._explore_type_info_container)

        # Phase E: recombine type-info with the DB/area nodes.
        tree = typeinfo.SymbolTree(root_nodes, type_objects)
        return tree, _block_signature(blocks), _type_info_times(root_nodes, type_objects)

    def _read_typeinfo_rids(self, db_rids: Sequence[int]) -> list[int]:
        """Read LID=1 of each DB, in one request, to get its type-info RID (0 for a DB with no readable value)."""
        try:
            values = self.read_symbolic_multi([(db_rid, [1]) for db_rid in db_rids])
        except (S7ConnectionError, S7ProtocolError):
            raise
        except Exception:
            # The PLC refused the request as a whole: ask for each DB alone.
            return [self._read_typeinfo_rid(db_rid) for db_rid in db_rids]
        return [_typeinfo_rid_of(raw) for raw in values]

    def _read_typeinfo_rid(self, db_rid: int) -> int:
        """Read LID=1 of a DB to get its type-info RID (0 if the DB has no readable value)."""
        try:
            raw = self.read_symbolic(db_rid, [1], 0)
        except (S7ConnectionError, S7ProtocolError):
            # Connection failures are eligible for reconnect; protocol failures
            # must reach the caller instead of looking like an unreadable DB.
            raise
        except Exception:
            return 0
        return _typeinfo_rid_of(raw)

    def _explore_types(self, ti_rids: Iterable[int]) -> list["typeinfo.PObject"]:
        """EXPLORE these type objects and those of their members, one by one; the whole container if the PLC leaves one out."""
        connection = self._require_connected()
        found: dict[int, typeinfo.PObject] = {}
        pending = list(ti_rids)
        while pending:
            ti_rid = pending.pop()
            if ti_rid in found:
                continue
            if len(found) >= MAX_BROWSED_TYPES:
                raise S7ProtocolError(f"The data blocks have more than {MAX_BROWSED_TYPES} types")
            payload = _build_explore_request(ti_rid, [])
            response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
            type_object = typeinfo.find_type_object(response, ti_rid)
            if type_object is None:
                logger.info("The PLC does not answer for type %#x alone; reading the type info of the whole program", ti_rid)
                return self._explore_type_info_container()
            found[ti_rid] = type_object
            pending.extend(typeinfo.member_type_ids(type_object))
        return list(found.values())

    def _explore_type_info_container(self) -> list["typeinfo.PObject"]:
        """EXPLORE the OMS type-info container and return its per-type objects."""
        connection = self._require_connected()
        payload = _build_explore_request(Ids.OBJECT_OMS_TYPE_INFO_CONTAINER, [])
        response = connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, "Type-info browse")
        return typeinfo.extract_type_info_objects(response)

    def create_subscription(
        self,
        items: Sequence[SubscriptionItem | SymbolicTag | str],
        cycle_ms: int = 100,
        credit_limit: int = 10,
        credit_step: int = 5,
        queue_size: int = 100,
    ) -> int:
        """Create a data change subscription.

        .. warning:: This method is **experimental** and may change.

        The PLC pushes an initial value and subsequent changes. Access-sequence
        strings are returned by :meth:`browse`; explicit
        :class:`SubscriptionItem` objects can supply a symbol CRC, sub-area, or
        stable reference ID.

        Args:
            items: Symbolic access-sequence strings or subscription items.
            cycle_ms: Sampling cycle in milliseconds.
            credit_limit: Number of notification credits. The default of 10
                matches the value accepted by real S7-1500 PLCs.
            credit_step: Credits added before a finite limit expires.
            queue_size: Maximum buffered notifications for this subscription.

        Returns:
            Subscription object ID assigned by the PLC.

        Raises:
            ValueError: The request would exceed :attr:`max_request_bytes`; use
                :meth:`create_subscriptions` for that many items.
        """
        connection = self._require_connected()
        if connection.subscription_container_id == 0:
            raise S7RequestError("PLC did not provide a subscription container object")

        if not 0 <= credit_step <= 255:
            raise ValueError("credit_step must be between 0 and 255")
        normalized = _normalize_subscription_items(items)
        change_counter = self._subscription_change_counter
        payload, integrity_tail = build_subscription_request(
            connection.subscription_container_id,
            normalized,
            cycle_ms=cycle_ms,
            credit_limit=credit_limit,
            change_counter=change_counter,
            relation_id=self._subscription_relation_id,
        )
        _check_subscription_size(payload, self.max_request_bytes, self._frame_overhead())
        response = connection.send_request(
            FunctionCode.CREATE_OBJECT,
            payload,
            integrity_tail=integrity_tail,
        )
        object_ids, _, return_value = parse_create_object_session_id(response)
        if return_value != 0 or not object_ids:
            raise S7RequestError(f"Subscription creation failed: PLC returned 0x{return_value:X}")

        self._subscription_change_counter = self._subscription_change_counter % 0xFF + 1
        self._subscription_relation_id = (self._subscription_relation_id + 1) & 0xFFFFFFFF
        subscription_id = object_ids[0]
        self._subscriptions.register(
            subscription_id,
            normalized,
            change_counter=change_counter,
            credit_limit=credit_limit,
            credit_step=credit_step,
            queue_size=queue_size,
            cycle_ms=cycle_ms,
        )
        logger.info(f"Subscription created, id={subscription_id:#x}")
        return subscription_id

    def create_subscriptions(
        self,
        items: Sequence[SubscriptionItem | SymbolicTag | str],
        cycle_ms: int = 100,
        credit_limit: int = 10,
        credit_step: int = 5,
        queue_size: int = 100,
    ) -> list[int]:
        """Create as many data change subscriptions as ``items`` needs.

        .. warning:: This method is **experimental** and may change.

        One subscription request must fit :attr:`max_request_bytes`, which at
        the default holds about 40 to 46 items with a one-level LID path, fewer
        with longer paths. This splits ``items``, in order, into groups that fit
        and creates one subscription per group with the same settings.
        Reference ids stay unique across the groups: an item without an
        explicit ``reference_id`` gets its 1-based position in ``items``.

        :meth:`delete_subscription` deletes the session's whole subscription
        container, so it removes these subscriptions together with every other
        data and alarm subscription of the session.

        Returns:
            The subscription object IDs, one per group, in item order.

        Raises:
            ValueError: Two items share a reference id, or one item alone is
                too large for a request; nothing is sent.
            S7SubscriptionError: Creating a subscription after the first one
                failed. Its ``created`` lists the subscriptions already created,
                which stay active, and its ``__cause__`` is the failure. If the
                first one fails, that error propagates unchanged.
        """
        connection = self._require_connected()
        groups = _plan_subscription_groups(
            items,
            connection.subscription_container_id,
            cycle_ms,
            credit_limit,
            self.max_request_bytes,
            self._frame_overhead(),
        )
        created: list[int] = []
        for group in groups:
            try:
                created.append(
                    self.create_subscription(
                        group, cycle_ms=cycle_ms, credit_limit=credit_limit, credit_step=credit_step, queue_size=queue_size
                    )
                )
            except Exception as error:
                if not created:
                    raise
                raise _subscriptions_interrupted(created, len(groups), error) from error
        return created

    def resubscribe(self) -> SubscriptionRestoreResult:
        """Recreate the data subscriptions lost with the previous session.

        Call it after reconnecting. Every subscription that was live when the
        session ended is created again with its items, cycle, credits, queue size
        and callbacks; the PLC assigns new IDs, which ``restored`` maps from the old
        ones. A subscription the PLC rejects (for example a renamed tag) lands in
        ``failed`` without stopping the others and stays pending for a retry.
        Notifications from the gap are not replayed. Alarm subscriptions are not
        restored.

        .. warning:: This method is **experimental** and may change.
        """
        restored: dict[int, int] = {}
        failed: dict[int, Exception] = {}
        for spec in self._subscriptions.pending_restore:
            try:
                new_id = self.create_subscription(
                    spec.items,
                    cycle_ms=spec.cycle_ms,
                    credit_limit=spec.credit_limit,
                    credit_step=spec.credit_step,
                    queue_size=spec.queue_size,
                )
            except Exception as exc:
                logger.warning(f"Could not restore subscription {spec.subscription_id:#x}: {exc}")
                failed[spec.subscription_id] = exc
                continue
            for callback in spec.callbacks:
                self._subscriptions.add_callback(new_id, callback)
            self._subscriptions.mark_restored(spec)
            restored[spec.subscription_id] = new_id
        return SubscriptionRestoreResult(restored, failed)

    def receive_subscription_notification(
        self, subscription_id: int | None = None, timeout: Optional[float] = None
    ) -> SubscriptionNotification:
        """Block until one routed data notification is available.

        ``timeout`` bounds the whole call in seconds; the default is the
        ``notification_timeout`` passed to ``connect()``, else the request
        timeout. Raises :class:`~s7commplus.error.S7TimeoutError` when it runs
        out; the session stays usable unless a frame was cut off part-way.
        """
        _check_timeout("timeout", timeout)
        if self._connection is None:
            raise S7NotConnectedError("Not connected")
        wait = self._notification_wait(timeout)
        deadline = time.monotonic() + wait
        if subscription_id is not None:
            queued = self._subscriptions.pop(subscription_id)
            if queued is not None:
                return queued
        while True:
            frame = self._next_notification_frame(deadline, wait)
            frame_subscription_id = notification_subscription_id(frame)
            if frame_subscription_id in self._alarm_subscription_ids:
                self._alarm_notification_frames.append(frame)
                continue
            if frame_subscription_id in self._retired_alarm_subscription_ids and not self._subscriptions.contains(
                frame_subscription_id
            ):
                continue  # a late frame of a deleted alarm subscription (the PLC reuses freed IDs)
            notification = parse_subscription_notification(frame)
            matched, credit_update = self._subscriptions.route(notification)
            if not matched:
                continue
            if credit_update is not None:
                self._connection.send_subscription_credit(notification.subscription_id, credit_update)
            target_id = notification.subscription_id if subscription_id is None else subscription_id
            queued = self._subscriptions.pop(target_id)
            if queued is not None:
                return queued

    def iter_subscription_notifications(
        self, subscription_id: int, limit: int | None = None
    ) -> Iterator[SubscriptionNotification]:
        """Yield routed notifications, optionally stopping after ``limit``."""
        delivered = 0
        while limit is None or delivered < limit:
            yield self.receive_subscription_notification(subscription_id)
            delivered += 1

    def add_subscription_callback(self, subscription_id: int, callback: Callable[[SubscriptionNotification], None]) -> None:
        """Invoke ``callback`` whenever this client dispatches an update."""
        self._subscriptions.add_callback(subscription_id, callback)

    def remove_subscription_callback(self, subscription_id: int, callback: Callable[[SubscriptionNotification], None]) -> None:
        self._subscriptions.remove_callback(subscription_id, callback)

    def subscription_diagnostics(self, subscription_id: int) -> SubscriptionDiagnostics:
        """Return queue overflow and sequence-gap counters."""
        diagnostics = self._subscriptions.diagnostics(subscription_id)
        return SubscriptionDiagnostics(
            diagnostics.subscription_id,
            diagnostics.queued_notifications,
            diagnostics.dropped_notifications,
            diagnostics.missed_sequence_updates,
            getattr(self._connection, "_notification_frame_overflows", 0),
        )

    def delete_subscription(self, subscription_id: int) -> None:
        """Delete one data change subscription.

        .. warning:: This method is **experimental** and may change.

        Only ``subscription_id`` goes; the session's other data and alarm
        subscriptions keep delivering, and new ones can be created.

        Args:
            subscription_id: ID returned by :meth:`create_subscription`.

        Raises:
            KeyError: ``subscription_id`` is not a live data subscription of
                this session; nothing is sent.
        """
        connection = self._require_connected()
        if not self._subscriptions.contains(subscription_id):
            raise KeyError(f"Unknown subscription {subscription_id:#x}")
        # Delete the subscription object itself, not the session's subscription
        # container: new subscriptions are created in that container, so after
        # deleting it every create fails with OBJECT_NOT_FOUND until the client
        # reconnects (S7-1200 FW V4.7, S7-1500 FW V2.9 and V4.1).
        payload = build_delete_subscription_request(subscription_id, connection.write_delete_qualifier_version)
        connection.send_request(FunctionCode.DELETE_OBJECT, payload)
        self._subscriptions.unregister(subscription_id)
        logger.info(f"Subscription {subscription_id:#x} deleted")

    @_retry_on_dropped_connection
    def get_traces(self, with_results: bool = False) -> tuple[Trace, ...]:
        """Read the trace jobs in the PLC, those of TIA Portal too.

        .. warning:: This method is **experimental** and may change. See `s7commplus.trace`.

        Args:
            with_results: Also read `Trace.result` and `Trace.samples` of each, which can be large.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        attributes = TRACE_ATTRIBUTES + (TRACE_RESULT_ATTRIBUTES if with_results else ())
        return parse_traces(self.explore(Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID, attributes))

    @_retry_on_dropped_connection
    def get_stored_traces(self, with_results: bool = False) -> tuple[StoredTrace, ...]:
        """Read the trace measurements saved on the PLC's memory card; none on a PLC that saves no measurements.

        .. warning:: This method is **experimental** and may change. See `s7commplus.trace`.

        Args:
            with_results: Also read `StoredTrace.result` and `StoredTrace.samples` of each, which can be large.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        attributes = STORED_TRACE_ATTRIBUTES + (STORED_TRACE_RESULT_ATTRIBUTES if with_results else ())
        reply = self._explore_if_found(Ids.NATIVE_THE_MEASUREMENT_CONTAINER_RID, attributes)
        return () if reply is None else parse_stored_traces(reply)

    def create_trace(
        self,
        name: str,
        request: bytes,
        trigger: bytes,
        interpretation: bytes,
        buffer_size: int,
        *,
        client_data: Optional[bytes] = None,
        permanent: bool = True,
        enabled: bool = True,
    ) -> int:
        """Install a trace job in the PLC and return its object id.

        .. warning:: This method is **experimental** and was never run on a PLC. It changes the PLC: the job uses its
           memory and cycle time until `delete_trace`.

        The byte strings are those of a trace that TIA Portal made, e.g. of `get_traces`. When the trigger came,
        ``get_traces(with_results=True)`` has the recording; see `Trace.completed`. It is never retried.

        Args:
            name: The name of the trace.
            request: What to record (see `s7commplus.trace`).
            trigger: When to record.
            interpretation: How to read the samples.
            buffer_size: The bytes to reserve for the samples.
            client_data: Anything to store with the job.
            permanent: Keep the job when this connection ends.
            enabled: Have it wait for its trigger at once; else `set_trace_enabled` starts it.

        Raises:
            ValueError: If a byte string is empty or the size is out of range. Nothing is sent.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it. A note on the error tells if the job was left in the PLC.
        """
        payload = create_trace_payload(name, request, trigger, interpretation, buffer_size, client_data, permanent)
        trace_id = self._create_job_objects(payload, 1, "Creation of the trace")[0]
        if enabled:
            try:
                self.set_trace_enabled(trace_id, True)
            except S7Error as error:
                error.add_note(f"The trace job {trace_id:#x} is in the PLC, and was not enabled")
                raise
        return trace_id

    def set_trace_enabled(self, trace_id: int, enabled: bool) -> None:
        """Have a trace job wait for its trigger, again if it already recorded, or stop it.

        .. warning:: This method is **experimental** and was never run on a PLC. It is never retried.

        Args:
            trace_id: The `Trace.object_id`.
            enabled: Whether it should run.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it.
        """
        value = bytes([0x00, DataType.BOOL, enabled])
        self._set_job_variable(trace_id, Ids.TIS_JOB_ENABLED_CONFIGURED, value, "Enabling or disabling the trace")

    def delete_trace(self, trace_id: int) -> None:
        """Remove a trace job and its recording from the PLC.

        .. warning:: This method is **experimental** and was never run on a PLC. It is never retried.

        Args:
            trace_id: The `Trace.object_id`.

        Raises:
            KeyError: If the PLC has no trace with that id. Nothing is deleted.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it.
        """
        if trace_id not in {trace.object_id for trace in self.get_traces()}:
            raise KeyError(f"Unknown trace {trace_id:#x}")
        self._delete_job_object(trace_id, "Deletion of the trace")

    def delete_stored_trace(self, trace_id: int) -> None:
        """Delete a trace measurement from the PLC's memory card.

        .. warning:: This method is **experimental** and was never run on a PLC. It is never retried.

        Args:
            trace_id: The `StoredTrace.object_id`.

        Raises:
            KeyError: If the PLC has no measurement with that id. Nothing is deleted.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it.
        """
        if trace_id not in {trace.object_id for trace in self.get_stored_traces()}:
            raise KeyError(f"Unknown trace measurement {trace_id:#x}")
        self._delete_job_object(trace_id, "Deletion of the trace measurement")

    def create_block_watch(self, name: str, request: bytes, trigger: bytes) -> int:
        """Have the PLC report the values inside a running block, as TIA Portal's block editor shows them online.

        .. warning:: This method is **experimental** and was never run on a PLC. It changes the PLC: watching takes
           cycle time until `delete_block_watch` or the end of the connection.

        Read the reports with `receive_block_watch_result`. It is never retried.

        Args:
            name: A name for the job.
            request: What to watch (see `s7commplus.trace`).
            trigger: When to watch.

        Returns:
            The id of the watch, for `receive_block_watch_result` and `delete_block_watch`.

        Raises:
            ValueError: If a byte string is empty. Nothing is sent.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7RequestError: If the PLC gave the session no subscription container.
            S7ReturnValueError: If the PLC refuses it. What was made before is removed again.
        """
        connection = self._require_connected()
        container = connection.subscription_container_id
        if container == 0:
            raise S7RequestError("PLC did not provide a subscription container object")
        session = connection.session_id
        job = self._create_job_objects(create_watch_payload(session, name, request, trigger), 1, "Creation of the block watch")[0]
        created = [job]
        try:
            payload = create_watch_subscription_payload(container, session, job, name)
            watch_id, reference = self._create_job_objects(payload, 2, "Subscription to the block watch")[:2]
            created.insert(0, watch_id)
            self._subscriptions.register(
                watch_id,
                (),
                change_counter=1,
                credit_limit=-1,
                credit_step=0,
                queue_size=_BLOCK_WATCH_QUEUE_SIZE,
                restorable=False,
            )
            self._set_job_variable(
                job, Ids.TIS_JOB_ENABLED_CONFIGURED, bytes([0x00, DataType.BOOL, 1]), "Start of the block watch"
            )
            self._add_block_watch_credit(reference)
        except S7Error:
            for object_id in created:
                try:
                    self._delete_job_object(object_id, "Removal of the block watch")
                except S7Error as ending:
                    logger.debug("Could not remove the block watch: %s", ending)
            self._subscriptions.unregister(created[0])
            raise
        self._block_watches[watch_id] = (job, reference)
        return watch_id

    def receive_block_watch_result(self, watch_id: int, timeout: Optional[float] = None) -> BlockWatchResult:
        """Block until the PLC reports on a block watch, and ask it for the next report.

        .. warning:: This method is **experimental** and was never run on a PLC.

        Args:
            watch_id: What `create_block_watch` returned.
            timeout: As of `receive_subscription_notification`.

        Raises:
            KeyError: If there is no such watch in this session.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7TimeoutError: If no report came in time.
        """
        if watch_id not in self._block_watches:
            raise KeyError(f"Unknown block watch {watch_id:#x}")
        notification = self.receive_subscription_notification(watch_id, timeout)
        self._add_block_watch_credit(self._block_watches[watch_id][1])
        return watch_result(notification)

    def delete_block_watch(self, watch_id: int) -> None:
        """Stop a block watch and remove it from the PLC.

        .. warning:: This method is **experimental** and was never run on a PLC.

        Args:
            watch_id: What `create_block_watch` returned.

        Raises:
            KeyError: If there is no such watch in this session. Nothing is sent.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it.
        """
        self._require_connected()
        job, _ = self._block_watches.pop(watch_id)
        self._subscriptions.unregister(watch_id)
        try:
            self._delete_job_object(watch_id, "Deletion of the subscription to the block watch")
        finally:
            self._delete_job_object(job, "Deletion of the block watch")

    def _add_block_watch_credit(self, reference: int) -> None:
        """Let the PLC send one more report of a block watch."""
        value = bytes([0x00, DataType.USINT, 1])
        self._set_job_variable(reference, Ids.TIS_SUBSCRIPTION_REF_ADD_CREDIT, value, "Request of a block watch report")

    def _create_job_objects(self, payload: bytes, count: int, operation: str) -> list[int]:
        """Send a CreateObject and return the ids of the objects, at least ``count``."""
        connection = self._require_connected()
        response = connection.send_request(FunctionCode.CREATE_OBJECT, payload, integrity_tail=len(payload) - 11)
        parse_or_raise_for_return_value(response, operation)
        object_ids, _, _ = parse_create_object_session_id(response)
        if len(object_ids) < count:
            raise S7ProtocolError(f"{operation}: the PLC returned {len(object_ids)} of {count} object ids")
        return object_ids

    def _set_job_variable(self, object_id: int, attribute: int, value: bytes, operation: str) -> None:
        connection = self._require_connected()
        payload = _build_set_variable_payload(object_id, attribute, value)
        parse_or_raise_for_return_value(connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4), operation)

    def _delete_job_object(self, object_id: int, operation: str) -> None:
        connection = self._require_connected()
        payload = build_delete_subscription_request(object_id, connection.write_delete_qualifier_version)
        parse_or_raise_for_return_value(connection.send_request(FunctionCode.DELETE_OBJECT, payload), operation)

    def create_alarm_subscription(
        self,
        language_ids: Optional[list[LanguageId | int]] = None,
        domains: Optional[list[int]] = None,
        credit_limit: int = 10,
    ) -> int:
        """Subscribe to PLC alarm events.

        Args:
            language_ids: Windows LCIDs for texts included with notifications.
                ``None`` requests every configured language.
            domains: Alarm-domain IDs to include. ``None`` subscribes to all.
            credit_limit: Notification credit limit. The default of 10 matches
                the working S7-1500 reference trace.

        On an S7-1200, with or without TLS, the request leaves out the domain
        filter and the text attributes, which a CPU 1214C FW V4.2 (#173) and a
        CPU 1211C FW V4.7 refuse: ``language_ids`` and ``domains`` must be
        ``None`` there, and the PLC is not asked to send alarm texts.

        Returns:
            Subscription object ID assigned by the PLC.

        Raises:
            ValueError: ``language_ids`` or ``domains`` were given on a PLC that
                refuses them.
        """
        connection = self._require_connected()
        if connection.subscription_container_id == 0:
            raise S7RequestError("PLC did not provide a subscription container object")
        payload = build_alarm_subscription_request(
            connection.subscription_container_id,
            language_ids,
            domains,
            credit_limit,
            texts_and_domain_filter=connection.alarm_texts_and_domain_filter,
        )
        response = connection.send_request(
            FunctionCode.CREATE_OBJECT,
            payload,
            integrity_tail=len(payload) - 11,
        )
        object_ids, _, return_value = parse_create_object_session_id(response)
        if return_value != 0 or not object_ids:
            raise S7RequestError(f"Alarm subscription failed: PLC returned {return_value:#x}")
        subscription_id = object_ids[0]
        self._alarm_subscription_ids.add(subscription_id)
        self._retired_alarm_subscription_ids.discard(subscription_id)  # the PLC reuses freed IDs
        return subscription_id

    def delete_alarm_subscription(self, subscription_id: int) -> None:
        """Delete one alarm subscription created by this client.

        Like :meth:`delete_subscription`, only ``subscription_id`` goes; data
        subscriptions keep delivering. Its queued and late notifications are
        dropped.

        Raises:
            KeyError: ``subscription_id`` is not a live alarm subscription of
                this session; nothing is sent.
        """
        connection = self._require_connected()
        if subscription_id not in self._alarm_subscription_ids:
            raise KeyError(f"Unknown alarm subscription {subscription_id:#x}")
        payload = build_delete_alarm_subscription_request(subscription_id, connection.write_delete_qualifier_version)
        connection.send_request(FunctionCode.DELETE_OBJECT, payload)
        self._alarm_subscription_ids.discard(subscription_id)
        self._retired_alarm_subscription_ids.add(subscription_id)
        self._alarm_notification_frames = deque(
            (frame for frame in self._alarm_notification_frames if notification_subscription_id(frame) != subscription_id),
            maxlen=self._alarm_notification_frames.maxlen,
        )
        logger.info(f"Alarm subscription {subscription_id:#x} deleted")

    def receive_alarm_notification(
        self,
        language_ids: Optional[list[LanguageId | int]] = None,
        timeout: Optional[float] = None,
        text_lists: Optional[TextLists] = None,
    ) -> AlarmNotification:
        """Block until the PLC sends one alarm notification.

        ``timeout`` bounds the whole call in seconds; the default is the
        ``notification_timeout`` passed to ``connect()``, else the request
        timeout. Raises :class:`~s7commplus.error.S7TimeoutError` when it runs
        out; the session stays usable unless a frame was cut off part-way.
        Data notifications encountered first are routed to their bounded queues.
        ``text_lists``, from `get_text_lists`, fills in the texts that name a text list.
        """
        _check_timeout("timeout", timeout)
        if self._connection is None:
            raise S7NotConnectedError("Not connected")
        wait = self._notification_wait(timeout)
        deadline = time.monotonic() + wait
        while True:
            frame = (
                self._alarm_notification_frames.popleft()
                if self._alarm_notification_frames
                else self._next_notification_frame(deadline, wait)
            )
            frame_subscription_id = notification_subscription_id(frame)
            if self._subscriptions.contains(frame_subscription_id):
                notification = parse_subscription_notification(frame)
                matched, credit_update = self._subscriptions.route(notification)
                if matched and credit_update is not None:
                    self._connection.send_subscription_credit(frame_subscription_id, credit_update)
                continue
            if frame_subscription_id in self._retired_alarm_subscription_ids:
                continue  # sent before the PLC deleted that alarm subscription
            return parse_alarm_notification(frame, language_ids, text_lists)

    def _notification_wait(self, timeout: Optional[float]) -> float:
        """Seconds a notification wait may take: per call, else notification_timeout, else the request timeout."""
        if timeout is not None:
            return timeout
        p = self._connect_params or {}
        for key in ("notification_timeout", "request_timeout", "timeout"):
            if p.get(key) is not None:
                return float(p[key])
        return 5.0

    def _next_notification_frame(self, deadline: float, wait: float) -> bytes:
        """Receive one notification frame by ``deadline`` (``time.monotonic()``), else raise S7TimeoutError."""
        assert self._connection is not None
        left = deadline - time.monotonic()
        if left <= 0:
            # Nothing of a next frame was read, so the session stays usable.
            raise S7TimeoutError(f"No notification from the PLC within {wait}s")
        return self._connection.receive_notification(left)

    def read_alarms(
        self, language_ids: Optional[list[LanguageId | int]] = None, text_lists: Optional[TextLists] = None
    ) -> list[Alarm]:
        """Return the PLC's current active alarm state.

        This is a snapshot read and does not create or consume a subscription,
        so it can be used before or while an alarm subscription exists.

        Args:
            language_ids: Optional Windows LCIDs used to filter returned texts.
                Omitting the filter retains every language sent by the PLC.
            text_lists: The PLC's text lists, from `get_text_lists`, to fill in the
                texts that name one. Without them such a token stays in the text.

        Raises:
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
        """
        connection = self._require_connected()
        response = connection.send_request(FunctionCode.EXPLORE, build_alarm_explore_request(), integrity_tail=5, reassemble=True)
        return parse_alarm_explore_response(response, language_ids, text_lists)

    def __enter__(self) -> "S7CommPlusClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.disconnect()


#: Reports of a block watch kept until they are received; the PLC sends one for each credit.
_BLOCK_WATCH_QUEUE_SIZE = 10

# -- Request/response builders (module-level for reuse by async client) --

# S7-1200 wraps a single BOOL/USINT in [value 0x00 | 00 04 00 00 00 00].
# The leading byte is misread by VLQ as a non-zero return code.
_SCALAR_RESPONSE_SUFFIX = bytes.fromhex("000400000000")


def _db_access_area(db_number: int) -> int:
    """The access area of a data block.

    Raises:
        ValueError: If the number is not 1 to 65535. The area holds 16 bits of it, so a
            higher number would name another data block: 65537 is DB1.
    """
    if not 0 < db_number <= 0xFFFF:
        raise ValueError(f"Data block number {db_number} is not 1 to 65535")
    return Ids.DB_ACCESS_AREA_BASE + db_number


def _build_read_payload(items: list[tuple[int, int, int]], protocol_version: int = ProtocolVersion.V2) -> bytes:
    """Build a GetMultiVariables request payload.

    Args:
        items: List of (db_number, start_offset, size) tuples

    Returns:
        Encoded payload bytes (after the 14-byte request header)
    """
    addresses: list[bytes] = []
    total_field_count = 0
    for db_number, start, size in items:
        access_area = _db_access_area(db_number)
        addr_bytes, field_count = encode_item_address(
            access_area=access_area,
            access_sub_area=Ids.DB_VALUE_ACTUAL,
            lids=[Ids.LID_OMS_STB_CLASSIC_BLOB, start, size],
        )
        addresses.append(addr_bytes)
        total_field_count += field_count

    payload = bytearray()
    payload += struct.pack(">I", 0)
    payload += encode_uint32_vlq(len(items))
    payload += encode_uint32_vlq(total_field_count)
    for addr in addresses:
        payload += addr
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)

    return bytes(payload)


def _parse_read_response(response: bytes, expected_count: Optional[int] = None) -> list[Optional[bytes]]:
    """Parse a GetMultiVariables response payload.

    Args:
        response: Response payload (after the 14-byte response header)

    Returns:
        List of raw bytes per item (None for errored items)

    A real S7-1500 (CPU 1512SP-1 PN, FW V2.9) answers an item for a missing DB
    twice: with an empty value in the value list and with an entry in the error
    list (#130). Such an item counts once and is reported as an error. An item
    named twice in one list, or with a non-empty value and an error, is still
    refused when ``expected_count`` is given.

    When some items of a request fail, the same PLC sets a non-zero ReturnValue
    (``0x20278000009A0013``) but still sends the values of the other items (#129).
    A reply with a non-zero ReturnValue whose item lists parse, name at least one
    failed item and (with ``expected_count``) account for every item is returned
    per item. Any other reply with a non-zero ReturnValue is a request refused as
    a whole and gives ``[]``.
    """
    # S7-1200 single-byte scalar: [value 0x00 | 00 04 00 00 00 00]
    if response.endswith(_SCALAR_RESPONSE_SUFFIX):
        body = response[: -len(_SCALAR_RESPONSE_SUFFIX)]
        if len(body) == 2 and body[1] == 0x00:
            return [bytes(body[:1])]

    return_value, offset = decode_uint64_vlq(response, 0)
    if return_value == 0:
        return _parse_read_items(response, offset, expected_count)

    try:
        results = _parse_read_items(response, offset, expected_count)
    except (RuntimeError, ValueError):
        results = []
    if None not in results:
        logger.error(f"_parse_read_response: PLC returned error 0x{return_value:X}")
        return []
    logger.warning(f"_parse_read_response: PLC returned 0x{return_value:X}; {results.count(None)} of {len(results)} items failed")
    return results


def _parse_read_items(response: bytes, offset: int, expected_count: Optional[int]) -> list[Optional[bytes]]:
    """Parse the value and error lists of a GetMultiVariables reply, starting at ``offset``."""
    values: dict[int, bytes] = {}
    while offset < len(response):
        item_nr, consumed = decode_uint32_vlq(response, offset)
        offset += consumed
        if item_nr == 0:
            break
        raw_bytes, consumed = decode_pvalue_to_bytes(response, offset)
        offset += consumed
        if expected_count is not None and (item_nr > expected_count or item_nr in values):
            raise S7RequestError(f"Symbolic multi-read failed: unexpected or duplicate item {item_nr}")
        values[item_nr] = raw_bytes

    errors: dict[int, int] = {}
    while offset < len(response):
        err_item_nr, consumed = decode_uint32_vlq(response, offset)
        offset += consumed
        if err_item_nr == 0:
            break
        err_value, consumed = decode_uint64_vlq(response, offset)
        offset += consumed
        # An empty value next to an error is how a PLC answers a missing DB; any
        # other item that already has a value or an error is a duplicate.
        duplicate = err_item_nr in errors or bool(values.get(err_item_nr))
        if expected_count is not None and (err_item_nr > expected_count or duplicate):
            raise S7RequestError(f"Symbolic multi-read failed: unexpected or duplicate item {err_item_nr}")
        errors[err_item_nr] = err_value

    answered = len(values.keys() | errors.keys())
    if expected_count is not None and answered != expected_count:
        raise S7RequestError(f"Symbolic multi-read failed: PLC answered {answered} of {expected_count} items")

    max_item = max(max(values.keys(), default=0), max(errors.keys(), default=0))
    # Every requested item is answered once, with a value or an error, so item
    # numbers run 1..N for N answered items. A higher number would make the list
    # below as long as the number says (up to 2**32 entries from a few bytes).
    if max_item > answered:
        raise ValueError(f"Read response names item {max_item} but answers only {answered} items")
    # An item with an error is reported as one, even when it also has a value.
    return [None if i in errors else values.get(i) for i in range(1, max_item + 1)]


def _build_write_payload(items: list[DBWriteItem], protocol_version: int = ProtocolVersion.V2) -> bytes:
    """Build a SetMultiVariables request payload.

    Args:
        items: List of (db_number, start_offset, data) tuples

    Returns:
        Encoded payload bytes
    """
    addresses: list[bytes] = []
    total_field_count = 0
    normalized = [_normalize_write_item(item) for item in items]
    for db_number, start, data, _ in normalized:
        access_area = _db_access_area(db_number)
        addr_bytes, field_count = encode_item_address(
            access_area=access_area,
            access_sub_area=Ids.DB_VALUE_ACTUAL,
            lids=[Ids.LID_OMS_STB_CLASSIC_BLOB, start, len(data)],
        )
        addresses.append(addr_bytes)
        total_field_count += field_count

    payload = bytearray()
    payload += struct.pack(">I", 0)
    payload += encode_uint32_vlq(len(items))
    payload += encode_uint32_vlq(total_field_count)
    for addr in addresses:
        payload += addr
    for i, (_, _, data, datatype) in enumerate(normalized, 1):
        encode_pvalue_typed(datatype, data)  # validate the caller's declared scalar size
        payload += encode_uint32_vlq(i)
        # Raw byte-offset (classic-blob) writes are wire-untyped. Real PLCs
        # reject scalar PValue tags here even when the declared type is correct.
        payload += encode_pvalue_blob(data)
    payload += bytes([0x00])
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)

    return bytes(payload)


def _parse_write_response(response: bytes) -> None:
    """Parse a SetMultiVariables response payload.

    Raises:
        S7RequestError: If the write failed
    """
    errors = _parse_write_response_errors(response)
    if errors:
        err_str = ", ".join(f"item {nr}: error {val}" for nr, val in errors.items())
        raise S7RequestError(f"Write failed: {err_str}")


def _parse_write_response_errors(response: bytes, expected_count: Optional[int] = None) -> dict[int, int]:
    """Return the per-item PLC errors in a SetMultiVariables response.

    Raises:
        S7RequestError: If the PLC refused the request as a whole (see
            `_write_errors_or_refusal`), or the answer names an item outside
            ``1..expected_count`` or one item twice.
    """
    errors = _write_errors_or_refusal(response, expected_count)
    if errors is None:
        return_value, _ = decode_uint64_vlq(response, 0)
        raise S7RequestError(f"Write failed with return value {return_value}")
    return errors


def _write_errors_or_refusal(response: bytes, expected_count: Optional[int]) -> Optional[dict[int, int]]:
    """Return the per-item errors of a SetMultiVariables response, or ``None`` if it was refused as a whole.

    When the PLC refuses some items of a request, it sets the ReturnValue to
    SERVICE_EXECUTED_WITH_PARTIAL_ERROR and lists the refused items (#193); an
    S7-1500 (CPU 1512C-1 PN, FW V2.9) answers a one-item write of the wrong
    type with ``0x202C800000E50013`` and the item's own error. In a mixed batch
    the same PLC writes the good items and lists only the refused ones; when it
    refuses every item it still answers code 19 and lists them all. Such a
    reply is returned per item when its list names at least one item. A reply with any
    other non-zero ReturnValue, or a partial error without a readable item
    list, is a request refused as a whole: no item can be taken as written.
    """
    return_value, offset = decode_uint64_vlq(response, 0)
    if return_value == 0:
        return _parse_write_error_list(response, offset, expected_count)
    result = ReturnValue.from_int(return_value)
    if result.source != 0 or result.code != ServiceResult.SERVICE_EXECUTED_WITH_PARTIAL_ERROR:
        return None
    try:
        errors = _parse_write_error_list(response, offset, expected_count)
    except ValueError:  # the item list is cut off
        return None
    return errors or None


def _parse_write_error_list(response: bytes, offset: int, expected_count: Optional[int]) -> dict[int, int]:
    """Parse the error list of a SetMultiVariables reply, starting at ``offset``."""
    errors: dict[int, int] = {}
    while offset < len(response):
        err_item_nr, consumed = decode_uint32_vlq(response, offset)
        offset += consumed
        if err_item_nr == 0:
            break
        err_value, consumed = decode_uint64_vlq(response, offset)
        offset += consumed
        if expected_count is not None and (err_item_nr > expected_count or err_item_nr in errors):
            raise S7RequestError(f"Symbolic multi-write failed: unexpected or duplicate item {err_item_nr}")
        errors[err_item_nr] = err_value
    return errors


def _build_area_read_payload(area_rid: int, start: int, size: int, protocol_version: int = ProtocolVersion.V2) -> bytes:
    """Build a GetMultiVariables payload for controller memory area access.

    Unlike DB access, controller areas (M, I, Q, counters, timers) use a
    native RID and the CONTROLLER_AREA_VALUE_ACTUAL sub-area.
    """
    addr_bytes, field_count = encode_item_address(
        access_area=area_rid,
        access_sub_area=Ids.CONTROLLER_AREA_VALUE_ACTUAL,
        lids=[Ids.LID_OMS_STB_CLASSIC_BLOB, start, size],
    )

    payload = bytearray()
    payload += struct.pack(">I", 0)
    payload += encode_uint32_vlq(1)
    payload += encode_uint32_vlq(field_count)
    payload += addr_bytes
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)
    return bytes(payload)


def _build_area_write_payload(
    area_rid: int, start: int, data: bytes, protocol_version: int = ProtocolVersion.V2, *, datatype: DataType = DataType.BLOB
) -> bytes:
    """Build a SetMultiVariables payload for controller memory area access."""
    addr_bytes, field_count = encode_item_address(
        access_area=area_rid,
        access_sub_area=Ids.CONTROLLER_AREA_VALUE_ACTUAL,
        lids=[Ids.LID_OMS_STB_CLASSIC_BLOB, start, len(data)],
    )

    payload = bytearray()
    payload += struct.pack(">I", 0)
    payload += encode_uint32_vlq(1)
    payload += encode_uint32_vlq(field_count)
    payload += addr_bytes
    payload += encode_uint32_vlq(1)  # item number 1
    encode_pvalue_typed(datatype, data)  # validate size; classic-blob access is wire-untyped
    payload += encode_pvalue_blob(data)
    payload += bytes([0x00])
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)
    return bytes(payload)


def _build_symbolic_read_payload(
    access_area: int,
    lids: list[int],
    symbol_crc: int = 0,
    protocol_version: int = ProtocolVersion.V2,
) -> bytes:
    """Build a GetMultiVariables payload for symbolic (LID-based) access.

    Used for optimized block access on S7-1200/1500 where byte offsets
    are unreliable. The PLC navigates its symbol tree using the LIDs.

    For DBs, ``access_sub_area`` is ``DB_VALUE_ACTUAL``.  For controller
    areas (M/I/Q), it's ``CONTROLLER_AREA_VALUE_ACTUAL``.
    """
    return _build_multi_symbolic_read_payload([(access_area, lids, symbol_crc)], protocol_version=protocol_version)


def _build_multi_symbolic_read_payload(items: Sequence[SymbolicReadItem], protocol_version: int = ProtocolVersion.V2) -> bytes:
    """Build a GetMultiVariables payload for reading multiple symbolic LID addresses at once.

    Used for optimized block access on S7-1200/1500 where byte offsets
    are unreliable. The PLC navigates its symbol tree using the LIDs.

    For DBs, ``access_sub_area`` is ``DB_VALUE_ACTUAL``.  For controller
    areas (M/I/Q), it's ``CONTROLLER_AREA_VALUE_ACTUAL``.

    Args:
        items: List of ``(access_area, lids)`` tuples, or three-tuples adding a
            symbol CRC, one per variable.

    Returns:
        Encoded payload bytes.
    """
    addresses: list[bytes] = []
    total_field_count = 0
    for access_area, lids, symbol_crc in (_normalize_symbolic_read_item(item) for item in items):
        access_sub_area = Ids.DB_VALUE_ACTUAL if access_area >= 0x8A0E0000 else Ids.CONTROLLER_AREA_VALUE_ACTUAL
        addr_bytes, field_count = encode_item_address(
            access_area=access_area,
            access_sub_area=access_sub_area,
            lids=lids,
            symbol_crc=symbol_crc,
        )
        addresses.append(addr_bytes)
        total_field_count += field_count

    payload = bytearray()
    payload += struct.pack(">I", 0)
    payload += encode_uint32_vlq(len(items))
    payload += encode_uint32_vlq(total_field_count)
    for addr in addresses:
        payload += addr
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)
    return bytes(payload)


def _build_symbolic_write_payload(
    access_area: int,
    lids: list[int],
    data: bytes,
    symbol_crc: int = 0,
    protocol_version: int = ProtocolVersion.V2,
    *,
    datatype: DataType = DataType.BLOB,
) -> bytes:
    """Build a SetMultiVariables payload for symbolic (LID-based) access."""
    return _build_multi_symbolic_write_payload(
        [(access_area, lids, data, symbol_crc, datatype)], protocol_version=protocol_version
    )


def _build_multi_symbolic_write_payload(items: Sequence[SymbolicWriteItem], protocol_version: int = ProtocolVersion.V2) -> bytes:
    """Build one typed SetMultiVariables payload for symbolic addresses."""
    addresses: list[bytes] = []
    total_field_count = 0
    for access_area, lids, _data, symbol_crc, _datatype in items:
        access_sub_area = Ids.DB_VALUE_ACTUAL if access_area >= 0x8A0E0000 else Ids.CONTROLLER_AREA_VALUE_ACTUAL
        address, field_count = encode_item_address(
            access_area=access_area,
            access_sub_area=access_sub_area,
            lids=lids,
            symbol_crc=symbol_crc,
        )
        addresses.append(address)
        total_field_count += field_count

    payload = bytearray()
    payload += struct.pack(">I", 0)
    payload += encode_uint32_vlq(len(items))
    payload += encode_uint32_vlq(total_field_count)
    for address in addresses:
        payload += address
    for index, (_access_area, _lids, data, _symbol_crc, datatype) in enumerate(items, 1):
        payload += encode_uint32_vlq(index)
        if isinstance(datatype, PValueArray):
            payload += encode_pvalue_array(datatype.element, data)
        else:
            payload += encode_pvalue_typed(datatype, data)
    payload += bytes([0x00])
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)
    return bytes(payload)


def _build_explore_payload_v3(explore_id: int, sequence: int = 10) -> bytes:
    """Build a V3-style EXPLORE request payload matching TIA Portal format.

    V1-initial PLCs use a 4-byte big-endian InObjectId followed by
    fixed parameters, rather than the VLQ-based format.
    """
    payload = struct.pack(">I", explore_id)
    payload += bytes([0x00, 0x01, 0x00, 0x01, 0x00, 0x00])
    payload += bytes([sequence & 0xFF])
    payload += bytes([0x00, 0x00, 0x00, 0x00, 0x00])
    return payload


# ---------------------------------------------------------------------------
# EXPLORE helpers (experimental)
# ---------------------------------------------------------------------------


# The flags of a scalar PValue: 0x00, or 0x80, which a CPU 1512SP F-1 PN FW V1.8.4 sets on every
# value of a read reply (``00 01 80 14 00 04 ...``, s7commplus-lean Tests.lean, gijzelaerr/s7commplus-lean#42);
# ArrayKind.from_flags ignores that bit too. Not seen on the CPU execution unit's attributes.
_SCALAR_FLAGS = (0x00, 0x80)


def _parse_cpu_state(response: bytes) -> str:
    """Parse the CPU operating state from an EXPLORE(theCPUexecUnit) reply.

    The state code is the DINT member OperatingState (0xD9E) of the Struct
    attribute 0x8BD (struct id 0xD99): 8 in RUN and 4 in STOP on PLCSIM
    Advanced (CPU 1511, FW V2.9). It decides whenever present; other codes
    (startup, hold) and conflicting duplicates give ``"UNKNOWN"``.

    Without it, fall back to the cycle-load attributes 0x1F80 and 0x1F81, which
    a hardware capture showed as 1/7 in RUN and 0/0 in STOP. Both must agree so
    that an absent or default-initialized attribute is not mistaken for STOP.
    """
    state_codes: set[int] = set()
    values: dict[int, set[int]] = {
        Ids.CPU_EXEC_UNIT_EXECUTING: set(),
        Ids.CPU_EXEC_UNIT_OPERATING_MODE: set(),
    }

    offset = 0
    while offset < len(response):
        found = response.find(bytes([ElementID.ATTRIBUTE]), offset)
        if found < 0:
            break
        offset = found + 1
        try:
            attribute_id, consumed = decode_uint32_vlq(response, offset)
        except (ValueError, IndexError):
            continue
        value_offset = offset + consumed
        if attribute_id == Ids.CPU_EXEC_UNIT_OPERATING_STATE_STRUCT:
            code = _parse_operating_state_struct(response, value_offset)
            if code is not None:
                state_codes.add(code)
            continue
        if attribute_id not in values:
            continue
        # Both observed state attributes are scalar UINT values. Checking the
        # exact PValue header also makes a chance match inside opaque data inert.
        if (
            value_offset + 4 > len(response)
            or response[value_offset] not in _SCALAR_FLAGS
            or response[value_offset + 1] != DataType.UINT
        ):
            continue
        values[attribute_id].add(struct.unpack_from(">H", response, value_offset + 2)[0])

    if state_codes:
        if state_codes == {OPERATING_STATE_RUN_OBSERVED}:
            return "RUN"
        if state_codes == {OPERATING_STATE_STOP_OBSERVED}:
            return "STOP"
        return "UNKNOWN"

    executing = values[Ids.CPU_EXEC_UNIT_EXECUTING]
    operating_mode = values[Ids.CPU_EXEC_UNIT_OPERATING_MODE]
    if executing == {1} and operating_mode == {7}:
        return "RUN"
    if executing == {0} and operating_mode == {0}:
        return "STOP"
    return "UNKNOWN"


def _parse_operating_state_struct(response: bytes, offset: int) -> Optional[int]:
    """Return the OperatingState code from the Struct value at ``offset``, or None.

    The value is a scalar Struct PValue: flags 0x00, type 0x17, a UInt32 struct
    id, then ``[VLQ member id][flags][type][value]`` members up to a 0x00 byte.
    A struct with another id than the captured 0xD99 is not read.
    """
    if response[offset : offset + 2] != bytes([0, DataType.STRUCT]) or offset + 6 > len(response):
        return None
    if struct.unpack_from(">I", response, offset + 2)[0] != Ids.CPU_EXEC_UNIT_OPERATING_STATE_STRUCT_ID:
        return None
    offset += 6
    try:
        while offset < len(response) and response[offset] != 0x00:
            member_id, consumed = decode_uint32_vlq(response, offset)
            offset += consumed
            if offset + 2 > len(response):
                return None
            flags, datatype = response[offset], response[offset + 1]
            offset += 2
            if member_id == Ids.CPU_EXEC_UNIT_OPERATING_STATE:
                if flags not in _SCALAR_FLAGS or datatype != DataType.DINT or offset >= len(response):
                    return None
                code, _ = decode_int32_vlq(response, offset)
                return code
            next_offset = skip_typed_value(response, offset, datatype, flags)
            if next_offset <= offset and datatype != DataType.NULL:
                return None  # a member type skip_typed_value cannot walk
            offset = next_offset
    except (ValueError, IndexError):
        return None
    return None


def _build_explore_request(explore_id: int, attribute_ids: list[int]) -> bytes:
    """Build a structured EXPLORE request for a specific object.

    Args:
        explore_id: RID of the object to explore.
        attribute_ids: List of attribute IDs to request.

    Returns:
        Encoded EXPLORE payload.
    """
    payload = bytearray()
    payload += struct.pack(">I", explore_id)  # ExploreId (fixed UInt32, not VLQ)
    payload += encode_uint32_vlq(0)  # ExploreRequestId (0 = none)
    payload += bytes([1])  # ExploreChildsRecursive
    payload += bytes([1])  # flag between ChildsRecursive and Parents. TIA
    # sends 1 on the device tree explore and 0 on the event tree / pair
    # explores; 1 is fine here since this always builds an attribute explore.
    payload += bytes([0])  # ExploreParents
    payload += bytes([0])  # number of following filter objects (none)
    payload += encode_uint32_vlq(len(attribute_ids))  # AddressList count
    for attr_id in attribute_ids:
        payload += encode_uint32_vlq(attr_id)
    # Trailer: UInt32 fill + a single filler byte. For V2+, send_request(integrity_tail=5)
    # splices the IntegrityId in just before these 5 bytes.
    payload += struct.pack(">I", 0) + bytes([0])
    return bytes(payload)


# EXPLORE of thePLCProgram asking for each object's name and block number, as sent by
# list_datablocks() and program_objects().
_PROGRAM_TREE_EXPLORE = _build_explore_request(
    Ids.NATIVE_THE_PLC_PROGRAM_RID, [Ids.OBJECT_VARIABLE_TYPE_NAME, Ids.BLOCK_BLOCK_NUMBER, Ids.DB_TYPE_INFO_RID]
)


def _check_block(block: str | int, block_type: str) -> None:
    """Check the arguments of block_properties() before anything is sent.

    Raises:
        TypeError: If `block` is neither a name nor a number.
        ValueError: If `block_type` is not one of `BLOCK_TYPES`, or the number is not 1 to 65535.
    """
    if block_type not in BLOCK_TYPES:
        raise ValueError(f"Block type {block_type!r} is not one of {', '.join(BLOCK_TYPES)}")
    if isinstance(block, bool) or not isinstance(block, (int, str)):
        raise TypeError(f"Expected a block name or number, got {type(block).__name__}")
    if isinstance(block, int) and not 0 < block <= 0xFFFF:
        label = "Data block" if block_type == "DB" else block_type
        raise ValueError(f"{label} number {block} is not 1 to 65535")


#: The most types that browse(datablocks=...) follows, so a PLC that keeps naming new ones cannot hold it for ever.
MAX_BROWSED_TYPES = 65536


def _checked_datablocks(datablocks: Collection[str | int] | None) -> list[str | int] | None:
    """The argument of ``browse()``, checked before anything is sent.

    Raises:
        TypeError: If it is one name or number, an iterator, or holds something that is neither.
        ValueError: If a number is not 1 to 65535.
    """
    if datablocks is None:
        return None
    # browse() may run twice, on a reconnect, and an iterator would then name no blocks.
    if isinstance(datablocks, (str, bytes, int, Iterator)):
        raise TypeError(f"Expected a list of data block names or numbers, got {type(datablocks).__name__}")
    checked = list(datablocks)
    for block in checked:
        _check_block(block, "DB")
    return checked


def _wanted_datablocks(blocks: Iterable[ProgramObject], datablocks: Sequence[str | int] | None) -> list[ProgramObject]:
    """The blocks that ``browse()`` reads, in the PLC's order: all of ``blocks``, or those that ``datablocks`` names.

    Raises:
        KeyError: If no block has one of the names or numbers.
    """
    known = [block for block in blocks if block.number and block.rid]
    if datablocks is None:
        return known
    held = {block.name for block in known} | {block.number for block in known}
    for wanted in datablocks:
        if wanted not in held:
            raise KeyError(f"No data block named {wanted!r}" if isinstance(wanted, str) else f"No data block numbered {wanted}")
    names = set(datablocks)
    return [block for block in known if block.name in names or block.number in names]


def _typeinfo_rid_of(raw: bytes | None) -> int:
    """The type-info RID in the value of a DB's LID 1; 0 for a DB that gave none."""
    return int.from_bytes(raw[:4], "big") if raw is not None and len(raw) >= 4 else 0


def _block_rid(block: str | int, block_type: str, objects: Iterable[ProgramObject]) -> int:
    """The RID of a block given by name or number among `objects`; a data block by number needs none.

    The arguments are those `_check_block` accepted.

    Raises:
        KeyError: If no block of that type in `objects` has that name or number.
    """
    if block_type == "DB":
        if isinstance(block, int):
            return Ids.DB_ACCESS_AREA_BASE | block
        for obj in objects:
            if obj.is_datablock and obj.name == block:
                return obj.rid
        raise KeyError(f"No data block named {block!r}")
    # TIA Portal shows some system FBs, such as Program_Alarm, as FBs, and an OB's class is not known
    # from its number, so the block is looked up. "FB" and "FC" find a system block when no other has the name or number.
    matches = [obj for obj in objects if (obj.name == block if isinstance(block, str) else obj.block_number == block)]
    for wanted in (block_type, f"S{block_type}"):
        for obj in matches:
            if obj.block_type == wanted:
                return obj.rid
    raise KeyError(f"No {block_type} named {block!r}" if isinstance(block, str) else f"No {block_type} numbered {block}")


def _parse_explore_datablocks(response: bytes) -> list[ProgramObject]:
    """Parse an EXPLORE(thePLCProgram) response to extract the data blocks.

    A DataBlock is an object whose ClassId is ``DB_CLASS_RID`` and whose RelationId is a
    DB area id (``relid >> 16 == 0x8A0E``).
    """
    return [obj for obj in _parse_program_objects(response) if obj.is_datablock]


def _parse_program_objects(response: bytes) -> list[ProgramObject]:
    """Parse an EXPLORE response's PObject tree into its objects, each listed when it closes.

    Walks StartOfObject / Attribute / TerminatingObject keeping a stack of
    ``[relation_id, class_id, name, language, knowhow, unlinked, block_number, type_info_rid,
    class_flags]``. The name comes from the
    ObjectVariableTypeName attribute (the first step of the symbol-tree browse). Children close,
    and so are listed, before their parent. The walk stops at the first attribute value the
    codec cannot decode, and logs a warning when it does or when objects are left open.
    """
    offset = 0

    # ReturnValue (UInt64 VLQ) at the start of the response.
    if offset < len(response):
        _, consumed = decode_uint64_vlq(response, offset)
        offset += consumed

    objects: list[ProgramObject] = []
    # Each stack entry: [relation_id, class_id, name, language, knowhow, unlinked, block_number, type_info_rid, class_flags]
    stack: list[list[Any]] = []
    while offset < len(response):
        tag = response[offset]

        if tag == ElementID.START_OF_OBJECT:
            offset += 1
            if offset + 4 > len(response):
                break
            relid = struct.unpack_from(">I", response, offset)[0]
            offset += 4
            class_id, consumed = decode_uint32_vlq(response, offset)
            offset += consumed
            class_flags, consumed = decode_uint32_vlq(response, offset)
            offset += consumed
            _attr_id, consumed = decode_uint32_vlq(response, offset)  # AttributeId
            offset += consumed
            stack.append([relid, class_id, "", None, False, False, None, None, class_flags])

        elif tag == ElementID.TERMINATING_OBJECT:
            offset += 1
            if stack:
                objects.append(ProgramObject(*stack.pop()))

        elif tag == ElementID.ATTRIBUTE:
            offset += 1
            attr_id, consumed = decode_uint32_vlq(response, offset)
            offset += consumed
            value_start = offset
            try:
                value, consumed = decode_pvalue_to_bytes(response, offset)
            except (ValueError, IndexError):
                logger.warning(
                    "EXPLORE reply has an undecodable value of attribute %d at offset %d; object list is partial",
                    attr_id,
                    value_start,
                )
                break
            # The two typed-value header bytes ([flags][datatype]) sit at the
            # value's start; decode_pvalue_to_bytes returns only the payload.
            attribute_flags = response[value_start] if value_start < len(response) else 0
            attribute_datatype = response[value_start + 1] if value_start + 1 < len(response) else 0
            offset = value_start + consumed
            if attr_id == Ids.OBJECT_VARIABLE_TYPE_NAME and stack:
                # Block names arrive as a WString: UTF-16-BE when it holds a null byte, else UTF-8 (issue #325)
                stack[-1][2] = decode_object_name(value)

            elif attr_id == Ids.BLOCK_BLOCK_LANGUAGE and stack:
                # Language is a fixed-width USINT (one byte) or UINT (two,
                # big-endian) depending on firmware — never a VLQ, so a code
                # of 0x80 or more must not be read as a continuation byte.
                if value:
                    if not attribute_flags & 0x10 and attribute_datatype == DataType.USINT and len(value) >= 1:
                        stack[-1][3] = block_language_name(value[0])
                    elif not attribute_flags & 0x10 and attribute_datatype in (DataType.UINT, DataType.WORD) and len(value) >= 2:
                        stack[-1][3] = block_language_name(int.from_bytes(value[:2], "big"))
                    else:
                        # Unknown shape: leave the language unset rather than
                        # misread it.
                        pass

            elif attr_id == Ids.BLOCK_KNOWHOW_PROTECTED and stack:
                # A full EXPLORE sends KnowhowProtected for every block as a WORD, 0 when
                # the block is not protected (CPUs 1211C V4.7, 1512SP F-1 V1.8.4/V4.1.6,
                # 1511-1 V2.9.9; lab, 2026-12-17). Struct 0xD77 (Mode, Password) is taken
                # as protected: it has only been built, not seen on a PLC.
                if not attribute_flags & 0x10 and attribute_datatype in (
                    DataType.USINT,
                    DataType.UINT,
                    DataType.UDINT,
                    DataType.BYTE,
                    DataType.WORD,
                    DataType.DWORD,
                ):
                    stack[-1][4] = any(value)
                else:
                    stack[-1][4] = True

            elif attr_id == Ids.BLOCK_UNLINKED and stack:
                if value:
                    stack[-1][5] = value[0] != 0

            elif attr_id == Ids.BLOCK_BLOCK_NUMBER and stack:
                # UINT on an S7-1500 (lab captures), UDINT from the emulator
                if value and not attribute_flags & 0x10 and attribute_datatype in (DataType.UINT, DataType.UDINT):
                    stack[-1][6] = int.from_bytes(value, "big")

            elif attr_id == Ids.DB_TYPE_INFO_RID and stack:
                if not attribute_flags & 0x10 and attribute_datatype == DataType.RID and len(value) == 4:
                    stack[-1][7] = int.from_bytes(value, "big")

        else:
            # Response-preamble fields before the first object, or unhandled element
            # tags (e.g. Relation): advance one byte and keep scanning.
            offset += 1

    if stack:
        logger.warning("EXPLORE reply ends inside %d open object(s); their entries are missing from the object list", len(stack))
    return objects
