"""Async S7CommPlus client for S7-1200/1500 PLCs.

Reference: thomas-v2/S7CommPlusDriver (C#, LGPL-3.0)
"""

import asyncio
import datetime
import functools
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Collection, Coroutine, Iterable, Mapping, Sequence
from typing import Any, Awaitable, Callable, Concatenate, Literal, Optional, ParamSpec, TypeVar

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
    S7TimeoutError,
    S7TlsHandshakeError,
)

from . import typeinfo
from .vlq import decode_uint64_vlq
from .async_connection import S7CommPlusAsyncConnection
from ._handshake import _build_set_variable_payload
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
from .block_properties import BLOCK_PROPERTY_ATTRIBUTES, BlockProperties, parse_block_properties
from .comments import CommentCollector, Comments, collect_comments
from .client import (
    _OPERATING_STATE_POLL_INTERVAL,
    _operating_state_target,
    _BLOCK_WATCH_QUEUE_SIZE,
    _ClientMethods,
    _AUTO_REFRESH_MIN_INTERVAL,
    _block_signature,
    _type_info_times,
    _AUTO_RECONNECT_ACTIVE,
    _AUTO_RECONNECT_MARKER,
    _AUTO_RECONNECT_MIN_INTERVAL,
    _AUTO_RECONNECT_STAND_DOWN,
    _ValuePlan,
    _assemble_values,
    _encode_values,
    _raise_failures,
    _value_plans,
    _LEGACY_KEY_CACHE,
    DBWriteItem,
    OperatingStateChange,
    SymbolicReadItem,
    SymbolicWriteItem,
    _build_area_read_payload,
    _build_area_write_payload,
    _build_explore_payload_v3,
    _build_explore_request,
    _block_rid,
    _check_block,
    _checked_datablocks,
    _chunks,
    _build_multi_symbolic_write_payload,
    _build_multi_symbolic_read_payload,
    _build_read_payload,
    _build_symbolic_read_payload,
    _build_symbolic_write_payload,
    _build_write_payload,
    ProgramObject,
    _PROGRAM_TREE_EXPLORE,
    _parse_program_objects,
    _parse_explore_datablocks,
    _parse_cpu_state,
    _parse_read_response,
    _parse_write_response,
    _db_read_values,
    _sized_value,
    _typeinfo_rid_of,
    _wanted_datablocks,
    MAX_BROWSED_TYPES,
    _interrupt_tag_writes,
    _record_tag_writes,
    _write_interrupted,
    _write_item_errors,
    _write_refused,
    _check_subscription_size,
    _normalize_subscription_items,
    _plan_subscription_groups,
    _plan_tag_writes,
    _subscriptions_interrupted,
)
from .catalog import SymbolCatalog, SymbolicTag, TagResult, _browse_entry
from .codec import (
    parse_create_object_session_id,
    parse_or_raise_for_return_value,
)
from .connection import (
    _DEFAULT_LEGACY_SESSION_KEY_REFRESH_INTERVAL,
    FamilyOnlyFingerprintError,
    SessionKeyCandidateRejectedError,
    _build_set_operating_state_payload,
    _check_timeout,
    _check_certificate_choice,
    _check_certificate_pin,
    _check_username,
    _check_plaintext_fallback,
    _resolve_use_tls,
    _request_frame_overhead,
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
from .protocol import (
    DataType,
    FunctionCode,
    Ids,
    ServiceResult,
    check_session_role,
    remote_tsap_for_connection_type,
)

logger = logging.getLogger(__name__)

# The async twin of client._sleep (see there).
_sleep = asyncio.sleep

_T = TypeVar("_T")
_P = ParamSpec("_P")


class AsyncSubscriptionQueue:
    """Bounded queue-like view over one client's routed notifications."""

    def __init__(self, client: "S7CommPlusAsyncClient", subscription_id: int) -> None:
        self._client = client
        self._subscription_id = subscription_id

    async def get(self, timeout: Optional[float] = None) -> SubscriptionNotification:
        return await self._client.receive_subscription_notification(self._subscription_id, timeout=timeout)

    def get_nowait(self) -> SubscriptionNotification:
        notification = self._client._subscriptions.pop(self._subscription_id)
        if notification is None:
            raise asyncio.QueueEmpty
        return notification

    def qsize(self) -> int:
        return self._client.subscription_diagnostics(self._subscription_id).queued_notifications


def _retry_on_dropped_connection(
    method: Callable[Concatenate["S7CommPlusAsyncClient", _P], Coroutine[Any, Any, _T]],
) -> Callable[Concatenate["S7CommPlusAsyncClient", _P], Coroutine[Any, Any, _T]]:
    """Retry a read coroutine once on a fresh session when auto-reconnect is on.

    The asyncio counterpart of the sync client's decorator, with the same
    policy (see ``s7commplus.client._retry_on_dropped_connection``): reads
    only, never writes; only an ``S7ConnectionError``; once, by the outermost
    decorated call of a task. The wrapper keeps the method's name, docstring
    and signature, and sets ``_AUTO_RECONNECT_MARKER``.
    """

    @functools.wraps(method)
    async def wrapper(self: "S7CommPlusAsyncClient", /, *args: _P.args, **kwargs: _P.kwargs) -> _T:
        active = _AUTO_RECONNECT_ACTIVE.get()
        if not self._auto_reconnect or id(self) in active:
            return await method(self, *args, **kwargs)
        token = _AUTO_RECONNECT_ACTIVE.set(active | {id(self)})
        try:
            generation = self._generation
            try:
                return await method(self, *args, **kwargs)
            except S7ConnectionError as exc:
                if not await self._recover_dropped_connection(generation, exc):
                    raise
            logger.info("Retrying %s() on the new session", method.__name__)
            return await method(self, *args, **kwargs)
        finally:
            _AUTO_RECONNECT_ACTIVE.reset(token)

    setattr(wrapper, _AUTO_RECONNECT_MARKER, True)
    return wrapper


class S7CommPlusAsyncClient(_ClientMethods):
    """Async S7CommPlus client for S7-1200/1500 PLCs.

    Use ``from s7commplus import AsyncClient`` to instantiate.

    Attributes:
        max_items_per_request: Most items one multi-item read or write request
            carries (default 50; ``0`` sends a batch in one request). A larger
            batch is split over several requests, in order. A CPU 1215C FW V4.2
            refuses a read of more than 50 items; S7-1500 hardware has not been
            measured.
        max_request_bytes: Largest request frame a multi-item read or write,
            or a subscription, sends (default 900; ``0`` disables the check),
            counted as for :class:`S7CommPlusClient`. A larger batch is split;
            an item too large for one request raises ``ValueError`` before
            anything is sent.
        max_parallel: Most requests of one split read that are on their way at
            once (default 8), as for :class:`S7CommPlusClient`.
    """

    def __init__(self) -> None:
        # One connection for the client's lifetime: a reconnect resets and
        # reopens it, so tasks waiting on its request lock keep the same lock.
        self._connection = S7CommPlusAsyncConnection(
            on_close=self._clear_subscription_state,
            on_reset=self._forget_tag_catalog,
            blocked=self._blocked_by_rebuild,
        )
        self._connect_params: Optional[dict[str, Any]] = None
        self._symbol_catalog: Optional[SymbolCatalog] = None
        # Most items per request and largest request frame of a multi-item read
        # or write; see S7CommPlusClient for the defaults' evidence.
        self.max_items_per_request = 50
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
        # never tears down the session another has just built, and while one
        # runs only its task may use the stream (see _blocked_by_rebuild).
        self._generation = 0
        self._reconnect_lock = asyncio.Lock()
        self._rebuild_task: Optional[asyncio.Task[Any]] = None
        # Opt-in: a read that finds the connection dropped reconnects and retries once.
        self._auto_reconnect = False
        self._auto_reconnect_min_interval = _AUTO_RECONNECT_MIN_INTERVAL
        self._last_auto_reconnect = float("-inf")
        self._subscription_change_counter = 1
        self._subscription_relation_id = 0x7FFFC001
        self._subscriptions = SubscriptionRegistry()
        self._alarm_subscription_ids: set[int] = set()
        # The job and the subscription reference of each block watch, by the id of its subscription.
        self._block_watches: dict[int, tuple[int, int]] = {}
        self._retired_alarm_subscription_ids: set[int] = set()
        self._alarm_notification_frames: deque[bytes] = deque(maxlen=100)

    @property
    def connected(self) -> bool:
        return self._connection.connected

    @property
    def protocol_version(self) -> int:
        return self._connection.protocol_version

    @property
    def session_id(self) -> int:
        return self._connection.session_id

    @property
    def subscription_container_id(self) -> int:
        """Object ID assigned to the session's subscription container."""
        return self._connection.subscription_container_id

    @property
    def session_setup_ok(self) -> bool:
        """Whether the S7CommPlus session setup succeeded for data operations."""
        return self._connection.session_setup_ok

    @property
    def tls_active(self) -> bool:
        """Whether TLS is active on the connection."""
        return self._connection.tls_active

    @property
    def secured_session(self) -> bool:
        """Whether the PLC advertised a secured session requiring SessionKey auth.

        Read from the ServerSession.Role attribute of the CreateObject
        response (bit 0x20000000, observed set on secured PLCs in TIA Portal
        captures; not verified against a live PLC). ``False`` when the PLC did
        not report a role, which includes every PLC that does not implement
        the attribute.
        """
        return self._connection.secured_session

    @property
    def server_session_roles(self) -> Optional[int]:
        """The ServerSession.Roles mask (attribute 305), or ``None``.

        The mask of every role the session may take, as opposed to the single
        `Role` that `secured_session` reads. The individual bit meanings are
        not decoded; ``None`` when the PLC did not send the attribute.
        """
        return self._connection.server_session_roles

    @property
    def oms_secret(self) -> Optional[bytes]:
        """OMS exporter secret from TLS session (None if TLS not active)."""
        return self._connection.oms_secret

    @property
    def protection_level(self) -> Optional[int]:
        """Effective protection level reported by the PLC (see `AccessLevel`)."""
        return self._connection.protection_level

    @property
    def session_oms_version(self) -> Optional[tuple[int, Optional[int]]]:
        """(SystemOMS, ProjectOMS) negotiated for the session, or ``None``.

        SystemOMS is the OMS session version (64..448, V1..V7); ProjectOMS is
        the loaded project's version, where an explicit 0 means the controller
        has no project loaded and ``None`` means the element was not sent.
        ``None`` for the whole tuple before connect or when unreadable.
        """
        return self._connection.session_oms_version

    @property
    def device_info(self) -> Optional[DeviceInfo]:
        """Order number, firmware and module name the PLC reported, or ``None``.

        Read from the device string of the ServerSessionVersion the PLC sends at
        connect, e.g. ``1;6ES7 512-1SK01-0AB0;V1.8``; no extra request is made.
        """
        return self._connection.device_info

    @property
    def session_key_fingerprint(self) -> Optional[str]:
        """Public key of the V1 SessionKey in use, ``family:key id``; ``None`` on TLS or without one."""
        return self._connection.session_key_fingerprint

    @property
    def object_qualifier_version(self) -> int:
        """Protocol version whose ObjectQualifier layout data requests use.

        The opt-in non-TLS profile sends the V2 layout although the session
        negotiated V1; its PLCs reset the connection on the V1 layout.
        """
        return self._connection.object_qualifier_version

    @property
    def write_delete_qualifier_version(self) -> int:
        """ObjectQualifier layout version of ``write_symbolic`` and the subscription deletes.

        See ``_write_delete_qualifier_version``: PLCSIM and the S7-1200 use
        :attr:`object_qualifier_version`, the S7-1500 the negotiated protocol version.
        """
        return self._connection.write_delete_qualifier_version

    @property
    def alarm_texts_and_domain_filter(self) -> bool:
        """Whether an alarm subscription may send the domain filter and texts; see ``_alarm_texts_and_domain_filter``."""
        return self._connection.alarm_texts_and_domain_filter

    @property
    def legacy_s7_1500(self) -> bool:
        """Whether the V1 SessionKey profile is active (automatic unless overridden)."""
        return self._connection.legacy_s7_1500

    def peer_certificate_fingerprint(self) -> Optional[bytes]:
        """SHA-256 of the TLS certificate the PLC presented, or None without TLS.

        The raw 32-byte digest; ``.hex()`` gives the hex string that
        ``tls_cert_fingerprint`` takes.
        """
        return self._connection.peer_certificate_fingerprint()

    def _clear_subscription_state(self) -> None:
        """Forget the data and alarm subscriptions; the connection calls this when it closes a session."""
        self._subscriptions.clear()
        self._alarm_subscription_ids.clear()
        self._block_watches.clear()
        self._retired_alarm_subscription_ids.clear()
        self._alarm_notification_frames.clear()

    def _frame_overhead(self) -> int:
        """Bytes this session's request frames add to a payload."""
        return _request_frame_overhead(self._connection._with_integrity_id, self._connection._session_key is not None)

    async def connect(
        self,
        host: str,
        port: int = 102,
        rack: int = 0,
        slot: int = 1,
        *,
        use_tls: bool | Literal["auto"] = False,
        tls_cert: Optional[str] = None,
        tls_key: Optional[str] = None,
        tls_ca: Optional[str] = None,
        tls_cert_fingerprint: Optional[str] = None,
        tls_allow_untrusted: bool = False,
        password: Optional[str] = None,
        username: str = "",
        allow_legacy_key_fallback: bool = True,
        legacy_session_key_refresh_interval: Optional[float] = _DEFAULT_LEGACY_SESSION_KEY_REFRESH_INTERVAL,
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
            use_tls: Whether to activate TLS after InitSSL. TLS needs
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
            password: PLC password. V1 SessionKey sessions use it for the
                post-handshake legitimation; TLS sessions pass it to
                :meth:`authenticate` after connecting.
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
                is done (and for each further part of a multi-part reply, and
                for a send the PLC does not accept), or ``None`` to use
                ``timeout``. Running out raises ``S7TimeoutError`` and closes
                the session, as its state is then unknown; ``connected`` turns
                ``False``.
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
        if legacy_session_key_refresh_interval is not None and legacy_session_key_refresh_interval <= 0:
            raise ValueError("legacy_session_key_refresh_interval must be positive or None")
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
            "rack": rack,
            "slot": slot,
            "use_tls": tls_first,
            "auto_tls": auto_tls,
            "tls_cert": tls_cert,
            "tls_key": tls_key,
            "tls_ca": tls_ca,
            "tls_cert_fingerprint": tls_cert_fingerprint,
            "tls_allow_untrusted": tls_allow_untrusted,
            "password": password,
            # A successful authenticate() replaces both, so a reconnect legitimates the same way.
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
        try:
            await self._open_connection()
        except Exception:
            self._connect_params = None
            raise

    async def _open_connection(self) -> None:
        """(Re)open the connection using the stored ``connect()`` arguments.

        With ``use_tls="auto"`` every (re)connect tries TLS first, so a
        fallback to plaintext never outlives the connection it was made for.
        """
        assert self._connect_params is not None
        p = self._connect_params
        if not p["auto_tls"]:
            await self._open_connection_with_key_fallback()
            return
        p["use_tls"] = True
        try:
            await self._open_connection_with_key_fallback()
        except S7TlsHandshakeError as exc:
            _check_plaintext_fallback(p, exc)
            p["use_tls"] = False
            await self._open_connection_with_key_fallback()

    async def _open_connection_with_key_fallback(self) -> None:
        """Open the connection, trying bundled same-family keys when the PLC withholds its key id."""
        assert self._connect_params is not None
        p = self._connect_params
        cache_key = (p["host"], p["port"])
        cached = _LEGACY_KEY_CACHE.get(cache_key) if p["allow_legacy_key_fallback"] else None
        if cached is not None:
            try:
                await self._open_connection_once(cached)
                return
            except SessionKeyCandidateRejectedError:
                logger.info("Cached SessionKey candidate %s was rejected; trying remaining family keys", cached)
                _LEGACY_KEY_CACHE.pop(cache_key, None)
                from .v1_session_key.keys import parse_fingerprint

                family, _ = parse_fingerprint(cached)
                await self._probe_family_keys(family, excluded={cached})
                return

        try:
            await self._open_connection_once()
        except FamilyOnlyFingerprintError as exc:
            if not p["allow_legacy_key_fallback"]:
                raise S7ConnectionError(
                    f"PLC advertised family-only key id {exc.family:02X}, but legacy key fallback is disabled"
                ) from exc
            await self._probe_family_keys(exc.family)

    async def _probe_family_keys(self, family: int, excluded: set[str] | None = None) -> None:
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
                await self._open_connection_once(fingerprint)
            except SessionKeyCandidateRejectedError:
                continue
            _LEGACY_KEY_CACHE[(self._connect_params["host"], self._connect_params["port"])] = fingerprint
            logger.info("Confirmed and cached SessionKey candidate %s", fingerprint)
            return
        raise S7ConnectionError(
            f"PLC rejected all {len(candidates)} bundled SessionKey candidates for public-key family {family:02X}"
        )

    async def _open_connection_once(self, fingerprint: Optional[str] = None) -> None:
        """Open exactly one transport and session, optionally with one SessionKey candidate."""
        assert self._connect_params is not None
        p = self._connect_params
        await self._connection.connect(p, fingerprint)
        if p["password"] is not None and self._connection.tls_active:
            logger.info("Performing PLC legitimation (password authentication)")
            await self.authenticate(p["password"], p["username"])

    async def authenticate(self, password: str, username: str = "") -> None:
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
        await connection.authenticate(password, username)
        level_after = connection.protection_level
        # The level only drops when the PLC confirmed a legitimation; a CPU that
        # already grants full access returns early and keeps the old parameters.
        legitimated = level_before is not None and level_after is not None and level_after < level_before
        if legitimated and self._connect_params is not None:
            self._connect_params["password"] = password
            self._connect_params["username"] = username

    async def reconnect(self) -> None:
        """Re-establish the connection with the parameters from the last connect().

        The new session is legitimated with the password and username given to ``connect()``,
        or with the password and username of the last successful
        :meth:`authenticate`. Data subscriptions that were live are remembered
        so :meth:`resubscribe` can recreate them; alarm subscriptions must be
        created again, and notifications from the gap are not replayed. A failed
        attempt keeps the parameters, so ``reconnect()`` can be repeated once
        the PLC is back. Concurrent reconnects run one after the other.

        Raises:
            RuntimeError: ``connect()`` was never called, or ``disconnect()``
                cleared its parameters.
        """
        if self._connect_params is None:
            raise S7NotConnectedError("Not connected")
        logger.info("Reconnecting to the PLC")
        await self._reconnect()

    async def disconnect(self) -> None:
        """Disconnect from PLC."""
        await self._connection._close()
        self._connection._session_key_refresh_error = None
        self._connect_params = None

    async def _reconnect(self) -> None:
        """Tear down and re-establish the connection with the same parameters."""
        async with self._reconnect_lock:
            await self._rebuild_session()

    async def _rebuild_session(self) -> None:
        """Replace the session using the stored parameters; the caller holds the reconnect lock.

        A failed attempt keeps the parameters, so a later reconnect can still
        succeed once the PLC is reachable again. Until this returns, the stream
        belongs to this task: other tasks' requests fail with "Not connected"
        instead of interleaving with the handshake.
        """
        if self._connect_params is None:
            raise S7NotConnectedError("Not connected")
        self._rebuild_task = asyncio.current_task()
        try:
            await self._connection._close()
            await self._open_connection()
        finally:
            self._rebuild_task = None
        self._generation += 1

    def _require_connected(self) -> S7CommPlusAsyncConnection:
        """The connection, or ``S7NotConnectedError`` when its session is not up.

        Operations call this before doing any work, as the sync client does.
        """
        if not self._connection._connected:
            raise S7NotConnectedError("Not connected")
        return self._connection

    def _blocked_by_rebuild(self) -> bool:
        """Whether another task is rebuilding the session right now."""
        return self._rebuild_task is not None and asyncio.current_task() is not self._rebuild_task

    async def _with_reconnect(self, op: Callable[[], Awaitable[_T]]) -> _T:
        """Run ``op``; if the PLC dropped the socket, reconnect once and retry."""
        try:
            return await op()
        except S7ConnectionError as exc:
            logger.info("Connection dropped by PLC (%s); reconnecting and retrying", exc)
            try:
                await self._reconnect()
            finally:
                # Counts as an automatic attempt, so an auto-reconnecting browse()
                # does not try again at once when this one failed.
                self._last_auto_reconnect = time.monotonic()
            return await op()

    async def _recover_dropped_connection(self, generation: int, exc: S7ConnectionError) -> bool:
        """Prepare the retry of an auto-reconnecting read that found the connection dropped.

        ``generation`` is the session the read started on. Returns ``False``
        to hand the original error to the caller instead of retrying. Tasks
        that see the same drop queue on the reconnect lock; the first rebuilds
        the session and the others retry on it.
        """
        async with self._reconnect_lock:
            if self._generation != generation:
                return True  # another task already rebuilt the session; retry on it
            if self._connect_params is None:
                return False
            if self._subscriptions.subscription_ids or self._subscriptions.pending_restore or self._alarm_subscription_ids:
                raise S7ConnectionError(_AUTO_RECONNECT_STAND_DOWN) from exc
            if time.monotonic() - self._last_auto_reconnect < self._auto_reconnect_min_interval:
                logger.debug("Connection lost (%s); the last automatic reconnect ended too recently to try again", exc)
                return False
            logger.info("Connection lost (%s); reconnecting", exc)
            try:
                await self._rebuild_session()
            finally:
                self._last_auto_reconnect = time.monotonic()
            return True

    @_retry_on_dropped_connection
    async def db_read(self, db_number: int, start: int, size: int) -> bytes:
        """Read raw bytes from a data block."""
        connection = self._require_connected()
        payload = _build_read_payload([(db_number, start, size)], connection.object_qualifier_version)
        response = await connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)

        results = _parse_read_response(response)
        if not results:
            raise S7RequestError("Read returned no data")
        if results[0] is None:
            raise S7RequestError("Read failed: PLC returned error for item")
        return _sized_value(results[0], size)

    async def db_write(self, db_number: int, start: int, data: bytes, datatype: DataType = DataType.BLOB) -> None:
        """Write raw bytes to a data block with an optional explicit PValue datatype."""
        await self.db_write_multi([(db_number, start, data, datatype)])

    async def db_write_multi(self, items: list[DBWriteItem]) -> None:
        """Write (db_number, start_offset, data, datatype) tuples matching the PLC target types.

        A batch over :attr:`max_items_per_request` items or
        :attr:`max_request_bytes` is split over several requests, sent in order,
        so it is not atomic. The PLC writes every item it does not refuse, and a
        refused item does not stop the batch.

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
                response = await connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
                errors = _write_item_errors(response, len(chunk))
            except Exception as error:
                if answered == 0:
                    raise
                raise _write_interrupted(item_errors, answered, len(chunk), len(items), error) from error
            item_errors.update((answered + number, code) for number, code in errors.items())
            answered += len(chunk)
        if item_errors:
            raise _write_refused(item_errors)

    async def write_multi(self, items: list[DBWriteItem]) -> None:
        """Alias for :meth:`db_write_multi`."""
        await self.db_write_multi(items)

    @_retry_on_dropped_connection
    async def db_read_multi(self, items: list[tuple[int, int, int]]) -> list[bytes]:
        """Read multiple data block regions, one value per item in item order.

        A batch over :attr:`max_items_per_request` items or
        :attr:`max_request_bytes` is split over several requests. An item the
        PLC could not read, including every item of a request it refused as a
        whole, is ``b""``; see :meth:`S7CommPlusClient.db_read_multi`.
        """

        connection = self._require_connected()

        def build_read(chunk: list[tuple[int, int, int]]) -> bytes:
            return _build_read_payload(chunk, connection.object_qualifier_version)

        results: list[bytes] = []
        requests = self._plan_requests(items, build_read)
        payloads = [payload for _, payload in requests]
        responses = await connection.send_requests(FunctionCode.GET_MULTI_VARIABLES, payloads, parallel=self.max_parallel)
        for (chunk, _), response in zip(requests, responses, strict=True):
            results.extend(_db_read_values(response, [size for _, _, size in chunk]))
        return results

    @_retry_on_dropped_connection
    async def read_area(self, area_rid: int, start: int, size: int) -> bytes:
        """Read raw bytes from a controller memory area (M, I, Q, counters, timers)."""
        connection = self._require_connected()
        payload = _build_area_read_payload(area_rid, start, size, connection.object_qualifier_version)
        response = await connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        results = _parse_read_response(response)
        if not results or results[0] is None:
            raise S7RequestError("Area read failed")
        return _sized_value(results[0], size)

    async def write_area(self, area_rid: int, start: int, data: bytes, *, datatype: DataType = DataType.BLOB) -> None:
        """Write a controller memory area, specifying the target datatype for scalar writes."""
        connection = self._require_connected()
        payload = _build_area_write_payload(area_rid, start, data, connection.object_qualifier_version, datatype=datatype)
        response = await connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
        _parse_write_response(response)

    async def explore(self, explore_id: int = 0, attributes: Sequence[int] | None = None) -> bytes:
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
        response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, f"EXPLORE of 0x{explore_id:08X}")
        return response

    async def explore_xml(self, explore_id: int = 0, attributes: Sequence[int] | None = None) -> str | None:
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
        raw = await self.explore(explore_id, attributes)
        return find_and_decompress(raw)

    async def set_plc_operating_state(self, state: int, timeout: Optional[float] = 20.0) -> None:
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
        reports_state = timeout is not None and (await self.get_cpu_state()) != "UNKNOWN"
        change = await self.request_operating_state(requested)
        parse_or_raise_for_return_value(change.response, f"operating-state request {requested.name}")
        if timeout is None:
            return
        deadline = time.monotonic() + timeout
        while True:
            reached = await self.get_cpu_state()
            if reached == target or (reached == "UNKNOWN" and not reports_state):
                return
            if time.monotonic() >= deadline:
                raise S7TimeoutError(f"The CPU reports {reached}, not {target}, {timeout:g} s after the request was accepted")
            await _sleep(_OPERATING_STATE_POLL_INTERVAL)

    @_retry_on_dropped_connection
    async def get_cpu_state(self) -> str:
        """Get PLC CPU operating state via S7CommPlus.

        .. warning:: This method is **experimental** and may change.

        Returns:
            One of ``"RUN"``, ``"STOP"``, or ``"UNKNOWN"``.
        """
        connection = self._require_connected()
        payload = _build_explore_request(Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, [])
        response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, "CPU state read")
        return _parse_cpu_state(response)

    @_retry_on_dropped_connection
    async def get_station_name(self) -> Optional[str]:
        """Read the station name: the CPU's name in the TIA project, e.g. ``"PLC_1"``.

        .. warning:: This method is **experimental** and may change. Read from a CPU 1211C FW V4.7, a CPU
           1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6.

        See `S7CommPlusClient.get_station_name`. Sends one EXPLORE of the CPU object (RID ``0x30``) and reads its ObjectVariableTypeName (233).

        Returns:
            The station name, or None when the PLC's reply does not carry it.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        return parse_station_name(await self.explore(STATION_RID, [STATION_NAME_ATTRIBUTE]))

    @_retry_on_dropped_connection
    async def get_network_parameters(self) -> NetworkParameters:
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
        return parse_network_parameters(await self.explore(NETWORK_PARAMETERS_RID, [NETWORK_PARAMETERS_ATTRIBUTE]))

    @_retry_on_dropped_connection
    async def get_languages(self) -> tuple[int, ...]:
        """Read the languages of the texts in the PLC, as Windows LCIDs (see `LanguageId`), e.g. ``(1031, 1033)``.

        .. warning:: This method is **experimental** and may change. See `s7commplus.text_library` for the PLCs seen.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed.
        """
        return parse_languages(await self.explore(Ids.NATIVE_THE_TEXT_CONTAINER_RID, [Ids.TEXT_CONTAINER_LANGUAGES]))

    @_retry_on_dropped_connection
    async def get_text_lists(self, language_ids: Optional[Sequence[int]] = None) -> TextLists:
        """Read the text lists of the TIA project and of the PLC's system diagnostics.

        .. warning:: This method is **experimental** and may change. See `s7commplus.text_library` for the PLCs seen.

        Pass the result to `read_alarms` or `receive_alarm_notification` to have the lists filled in the alarm texts.
        Sends one EXPLORE per language and two or three more. The lists change only with a download, so read them once.

        Example::

            lists = await client.get_text_lists()
            print(lists.find(2, 4, 1033))  # "STOP": the text of value 4 in the list of CPU states
            alarms = await client.read_alarms(text_lists=lists)

        Args:
            language_ids: The languages to read; None reads every language of the project. The texts of no language are
                always read.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue, e.g. for a language it does not have.
            ValueError: If a reply is truncated or malformed.
        """
        languages = await self.get_languages() if language_ids is None else tuple(language_ids)
        lists: list[TextList] = []
        for language_id in dict.fromkeys((0, *languages)):
            reply = await self._explore_if_found(
                Ids.TEXT_LISTS_BASE_RID + language_id, [], language_ids is None or not language_id
            )
            if reply is not None:
                lists.extend(parse_text_lists(reply, language_id))
        reply = await self._explore_if_found(Ids.SYSTEM_DIAGNOSTICS_RID, [Ids.SYSTEM_DIAGNOSTICS_TEXT_LIST_NAMES])
        names = {} if reply is None else parse_text_list_names(reply)
        return TextLists(languages, tuple(lists), PRODIAG_TEXT_LISTS | names)

    @_retry_on_dropped_connection
    async def get_alarm_texts(self, language_ids: Optional[Sequence[int]] = None) -> dict[int, dict[int, AlarmText]]:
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
        for language_id in (await self.get_languages()) if language_ids is None else language_ids:
            reply = await self._explore_if_found(Ids.ALARM_TEXTS_BASE_RID + language_id, [], language_ids is None)
            for cpu_alarm_id, text in () if reply is None else parse_alarm_texts(reply, language_id).items():
                alarms.setdefault(cpu_alarm_id, {})[language_id] = text
        return alarms

    async def _explore_if_found(self, relation_id: int, attributes: Sequence[int], optional: bool = True) -> Optional[bytes]:
        """An EXPLORE of an object; None when it is ``optional`` and the PLC does not have it."""
        try:
            return await self.explore(relation_id, attributes)
        except S7ReturnValueError as error:
            if optional and error.error_code == ServiceResult.OBJECT_NOT_FOUND:
                return None
            raise

    @_retry_on_dropped_connection
    async def get_alarm_classes(self) -> tuple[AlarmClass, ...]:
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
        return parse_alarm_classes(await self.explore(Ids.NATIVE_THE_PLC_PROGRAM_RID, [Ids.BLOCK_ALARM_DESCRIPTION]))

    @_retry_on_dropped_connection
    async def get_communication_limits(self) -> CommunicationLimits:
        """Read how many tags a request may hold, and how many subscriptions the CPU takes and has left.

        .. warning:: This method is **experimental** and may change. See `s7commplus.cpu_limits` for the PLCs seen.

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses the read.
            S7ProtocolError: If the reply is malformed.
        """
        connection = self._require_connected()
        payload = limits_read_payload(connection.object_qualifier_version)
        reply = await connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        return limits_from_values(variables_from_reply(reply, range(len(LIMIT_VARIABLES)), "Read of the communication limits"))

    @_retry_on_dropped_connection
    async def get_program_structure(self) -> ProgramStructure:
        """Read the program's blocks, data types and tag tables with the folders they are in in TIA Portal.

        .. warning:: This method is **experimental** and may change. See `s7commplus.program_structure` for the PLCs seen.

        Example::

            for block in (await client.get_program_structure()).blocks:
                print("/".join(block.folder), block.name, block.language, block.modified)

        Raises:
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
            ValueError: If the reply is truncated or malformed, or does not carry the structure.
        """
        return parse_program_structure(await self.explore(Ids.ES_INFO_RID, [Ids.CONSTANTS_GLOBAL_SYMBOLICS]))

    @_retry_on_dropped_connection
    async def read_identification(self) -> PlcIdentification:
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
            key: await connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, payload, integrity_tail=4)
            for key, payload in identification_reads()
        }
        return identification_from_replies(replies)

    @_retry_on_dropped_connection
    async def get_plc_time(self) -> datetime.datetime:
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
        reply = await connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, clock_read_payload(), integrity_tail=4)
        return clock_from_reply(reply)

    @_retry_on_dropped_connection
    async def get_cycle_time(self) -> CycleTime:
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
        values = await self._read_cpu_variables(Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, CYCLE_TIME_VARIABLES, "Read of the cycle time")
        return cycle_time_from_values(values)

    @_retry_on_dropped_connection
    async def get_memory_usage(self) -> MemoryUsage:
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
        values = await self._read_cpu_variables(Ids.NATIVE_THE_CPU_COMMON_RID, MEMORY_VARIABLES, "Read of the memory usage")
        # only an S7-1500's load memory needs the card, so a refusal is no error
        card = await self._read_cpu_variables(Ids.NATIVE_THE_CARD_READER_WRITER_RID, MEMORY_CARD_VARIABLES)
        return memory_usage_from_values(values | card)

    async def _read_cpu_variables(
        self, object_id: int, variables: Sequence[int], operation: Optional[str] = None
    ) -> dict[int, int]:
        """The values of several variables of one CPU object; without ``operation`` a refusal gives none."""
        connection = self._require_connected()
        payload = variables_read_payload(object_id, variables, connection.object_qualifier_version)
        reply = await connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        return variables_from_reply(reply, variables, operation)

    async def set_plc_time(self, value: datetime.datetime) -> None:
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
        response = await connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4)
        parse_or_raise_for_return_value(response, "Write of the PLC time")

    @_retry_on_dropped_connection
    async def take_snapshot(self, block: str | int) -> DataBlockSnapshot:
        """Read all values of a data block at once, to put them back later with `load_snapshot`.

        .. warning:: This method is **experimental** and may change.

        See `S7CommPlusClient.take_snapshot`.
        """
        return await self._read_block_values(await self._datablock_number(block), Ids.DB_VALUE_ACTUAL)

    async def load_snapshot(self, snapshot: DataBlockSnapshot) -> None:
        """Write all values of a snapshot back to its data block, as TIA Portal's "Load snapshots as actual values" does.

        .. warning:: This method is **experimental** and may change. It overwrites every value of the block, and
           needs a connection made with ``session_role=1``.

        See `S7CommPlusClient.load_snapshot`.
        """
        connection = self._require_connected()
        payloads = part_write_payloads(snapshot, self.max_request_bytes, self._frame_overhead())
        response = await connection.send_request(
            FunctionCode.SET_VARIABLE, begin_load_payload(connection.session_id), integrity_tail=4
        )
        check_load_started(response)
        attempted: list[str] = []
        try:
            layout = await self._read_block_layout(snapshot.number)
            sizes = {}
            for part in PARTS:
                payload = part_size_payload(snapshot.number, part)
                reply = await connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, payload, integrity_tail=4)
                sizes[part] = part_size_from_reply(reply, snapshot.number, part)
            check_layout(snapshot, layout, sizes)
            for part, name in PARTS.items():
                attempted.append(name)
                response = await connection.send_request(FunctionCode.SET_VAR_SUBSTREAMED, payloads[part], integrity_tail=4)
                parse_or_raise_for_return_value(response, f"Write of the {name} values of DB{snapshot.number}")
        except Exception as error:
            if attempted:
                error.add_note(f"The {' and '.join(attempted)} values of DB{snapshot.number} may have been written")
            try:
                payload = end_load_payload(connection.session_id)
                await connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4)
            except S7Error as ending:
                logger.debug("Could not end loading data block values: %s", ending)
            raise
        response = await connection.send_request(
            FunctionCode.SET_VARIABLE, end_load_payload(connection.session_id), integrity_tail=4
        )
        parse_or_raise_for_return_value(response, "End of loading data block values; the values were written")

    async def reset_to_start_values(self, block: str | int) -> None:
        """Set all values of a data block to their start values, as TIA Portal's "Load start values as actual values" does.

        .. warning:: This method is **experimental** and may change. It overwrites every value of the block, and
           needs a connection made with ``session_role=1``.

        See `S7CommPlusClient.reset_to_start_values`.
        """
        await self.load_snapshot(await self._read_block_values(await self._datablock_number(block), Ids.DB_VALUE_INITIAL))

    async def _datablock_number(self, block: str | int) -> int:
        """The number of a data block given by name or number."""
        self._require_connected()
        _check_block(block, "DB")
        return _block_rid(block, "DB", await self.list_datablocks() if isinstance(block, str) else ()) & 0xFFFF

    async def _read_block_layout(self, number: int) -> tuple[int, int]:
        """What tells that a data block still has the same layout: its type info RID and layout stamp."""
        connection = self._require_connected()
        type_info, stamp = layout_payloads(number)
        type_info_reply = await connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, type_info, integrity_tail=4)
        stamp_reply = await connection.send_request(FunctionCode.GET_VAR_SUBSTREAMED, stamp, integrity_tail=4)
        return layout_from_replies(type_info_reply, stamp_reply, number)

    async def _read_block_values(self, number: int, values: int) -> DataBlockSnapshot:
        """All actual or start values of a data block."""
        connection = self._require_connected()
        type_info_rid, layout_stamp = await self._read_block_layout(number)
        parts = {}
        for part, name in PARTS.items():
            reply = await connection.send_request(
                FunctionCode.GET_VAR_SUBSTREAMED, part_payload(number, values, part), integrity_tail=4
            )
            parts[name] = part_from_reply(reply, number, part)
        return DataBlockSnapshot(number, type_info_rid, layout_stamp, **parts)

    async def request_operating_state(self, state: int) -> OperatingStateChange:
        """Send an operating-state (RUN/STOP) request and return the raw exchange.

        .. warning::

            ``STOP`` and ``RUN`` are confirmed on five CPUs (issue #8): a CPU 1211C FW
            V4.7, a CPU 1511-1 PN FW V2.9, a CPU 1512C-1 PN FW V2.9, and two CPU 1512SP
            F-1 PN at FW V2.6 (without TLS) and V4.1. The other
            :class:`~s7commplus.protocol.OperatingStateRequest` values are
            untested. Use only against a dedicated, non-production,
            non-safety-critical controller. :meth:`set_plc_operating_state`
            sends the same request, checks the answer and waits for the state.

        Mirrors :meth:`s7commplus.Client.request_operating_state`: it does **not**
        raise on a non-zero ReturnValue, and makes no claim that the state
        actually changed — read it back with :meth:`get_cpu_state` to confirm.

        Args:
            state: Target operating state, an ``OperatingStateRequest`` value
                (``STOP=1``, ``RESET_RETENTIVE=2``, ``RUN=3``, ``RUN_REDUNDANT=4``).

        Returns:
            An :class:`~s7commplus.client.OperatingStateChange` with the sent and
            received bytes.
        """
        connection = self._require_connected()
        payload = _build_set_operating_state_payload(Ids.NATIVE_THE_CPU_EXEC_UNIT_RID, int(state))
        response = await connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4)
        return_value, _ = decode_uint64_vlq(response, 0)
        return OperatingStateChange(state=int(state), request=payload, response=response, return_value=return_value)

    async def upload_block(self, block_type: int, block_number: int) -> bytes:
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

    async def download_block(self, block_type: int, block_number: int, data: bytes) -> None:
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

    async def create_subscription(
        self,
        items: Sequence[SubscriptionItem | SymbolicTag | str],
        cycle_ms: int = 100,
        credit_limit: int = 10,
        credit_step: int = 5,
        queue_size: int = 100,
    ) -> int:
        """Create a data change subscription.

        .. warning:: This method is **experimental** and may change.

        Args:
            items: Symbolic access sequences, catalog tags, or explicit items.
            cycle_ms: Sampling cycle in milliseconds.
            credit_limit: Initial notification credit limit, or -1 for unlimited.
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
        response = await connection.send_request(FunctionCode.CREATE_OBJECT, payload, integrity_tail=integrity_tail)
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

    async def create_subscriptions(
        self,
        items: Sequence[SubscriptionItem | SymbolicTag | str],
        cycle_ms: int = 100,
        credit_limit: int = 10,
        credit_step: int = 5,
        queue_size: int = 100,
    ) -> list[int]:
        """Create as many data change subscriptions as ``items`` needs.

        .. warning:: This method is **experimental** and may change.

        Splits ``items``, in order, into groups whose request fits
        :attr:`max_request_bytes` and creates one subscription per group. The
        reference ids, errors and :meth:`delete_subscription` caveat are those
        of :meth:`S7CommPlusClient.create_subscriptions`.

        Returns:
            The subscription object IDs, one per group, in item order.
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
                    await self.create_subscription(
                        group, cycle_ms=cycle_ms, credit_limit=credit_limit, credit_step=credit_step, queue_size=queue_size
                    )
                )
            except Exception as error:
                if not created:
                    raise
                raise _subscriptions_interrupted(created, len(groups), error) from error
        return created

    async def receive_subscription_notification(
        self, subscription_id: int | None = None, timeout: Optional[float] = None
    ) -> SubscriptionNotification:
        """Wait for one routed data notification.

        ``timeout`` bounds the whole call in seconds; the default is the
        ``notification_timeout`` passed to ``connect()``, else the request
        timeout. Raises :class:`~s7commplus.error.S7TimeoutError` when it runs
        out; the session stays usable unless a frame was cut off part-way.
        """
        _check_timeout("timeout", timeout)
        wait = self._connection._notification_wait(timeout)
        deadline = time.monotonic() + wait
        if subscription_id is not None:
            queued = self._subscriptions.pop(subscription_id)
            if queued is not None:
                return queued
        while True:
            async with self._connection._lock:
                if not self._connection._connected or self._blocked_by_rebuild():
                    raise S7NotConnectedError("Not connected")
                from_queue = bool(self._connection._notification_frames)
                if from_queue:
                    frame: Optional[bytes] = self._connection._notification_frames.popleft()
                else:
                    frame = await self._connection._recv_notification_frame(deadline, wait)
                if frame is not None and self._connection._skippable_system_event(frame):
                    frame = None
                if frame is not None and not from_queue:
                    # A queued frame was verified before it was queued; a SessionKey
                    # renewal since then changed the key, so it is not verified again.
                    await self._connection._verified_incoming_data(frame)
            if frame is None:
                continue  # the lock was free for other requests; wait on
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
                await self._connection._send_subscription_credit(notification.subscription_id, credit_update)
            target_id = notification.subscription_id if subscription_id is None else subscription_id
            queued = self._subscriptions.pop(target_id)
            if queued is not None:
                return queued

    async def iter_subscription_notifications(
        self, subscription_id: int, limit: int | None = None
    ) -> AsyncIterator[SubscriptionNotification]:
        """Yield routed notifications, optionally stopping after ``limit``."""
        delivered = 0
        while limit is None or delivered < limit:
            yield await self.receive_subscription_notification(subscription_id)
            delivered += 1

    def subscription_diagnostics(self, subscription_id: int) -> SubscriptionDiagnostics:
        diagnostics = self._subscriptions.diagnostics(subscription_id)
        return SubscriptionDiagnostics(
            diagnostics.subscription_id,
            diagnostics.queued_notifications,
            diagnostics.dropped_notifications,
            diagnostics.missed_sequence_updates,
            self._connection._notification_frame_overflows,
        )

    def subscription_queue(self, subscription_id: int) -> AsyncSubscriptionQueue:
        """Return a queue view for one active subscription."""
        self._subscriptions.diagnostics(subscription_id)
        return AsyncSubscriptionQueue(self, subscription_id)

    async def resubscribe(self) -> SubscriptionRestoreResult:
        """Recreate the data subscriptions lost with the previous session.

        Call it after reconnecting. Every subscription that was live when the
        session ended is created again with its items, cycle, credits, queue size
        and callbacks; the PLC assigns new IDs, which ``restored`` maps from the old
        ones. Queues and iterators are keyed by ID, so
        fetch them again for the new IDs. A subscription the PLC rejects (for example a renamed tag) lands in
        ``failed`` without stopping the others and stays pending for a retry.
        Notifications from the gap are not replayed. Alarm subscriptions are not
        restored.

        .. warning:: This method is **experimental** and may change.
        """
        restored: dict[int, int] = {}
        failed: dict[int, Exception] = {}
        for spec in self._subscriptions.pending_restore:
            try:
                new_id = await self.create_subscription(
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

    async def delete_subscription(self, subscription_id: int) -> None:
        """Delete one data change subscription; see :meth:`S7CommPlusClient.delete_subscription`.

        .. warning:: This method is **experimental** and may change.
        """
        connection = self._require_connected()
        if not self._subscriptions.contains(subscription_id):
            raise KeyError(f"Unknown subscription {subscription_id:#x}")
        payload = build_delete_subscription_request(subscription_id, connection.write_delete_qualifier_version)
        await connection.send_request(FunctionCode.DELETE_OBJECT, payload)
        self._subscriptions.unregister(subscription_id)
        logger.info(f"Subscription {subscription_id:#x} deleted")

    @_retry_on_dropped_connection
    async def get_traces(self, with_results: bool = False) -> tuple[Trace, ...]:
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
        return parse_traces(await self.explore(Ids.NATIVE_THE_TIS_JOB_CONTAINER_RID, attributes))

    @_retry_on_dropped_connection
    async def get_stored_traces(self, with_results: bool = False) -> tuple[StoredTrace, ...]:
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
        reply = await self._explore_if_found(Ids.NATIVE_THE_MEASUREMENT_CONTAINER_RID, attributes)
        return () if reply is None else parse_stored_traces(reply)

    async def create_trace(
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
        trace_id = (await self._create_job_objects(payload, 1, "Creation of the trace"))[0]
        if enabled:
            try:
                await self.set_trace_enabled(trace_id, True)
            except S7Error as error:
                error.add_note(f"The trace job {trace_id:#x} is in the PLC, and was not enabled")
                raise
        return trace_id

    async def set_trace_enabled(self, trace_id: int, enabled: bool) -> None:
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
        await self._set_job_variable(trace_id, Ids.TIS_JOB_ENABLED_CONFIGURED, value, "Enabling or disabling the trace")

    async def delete_trace(self, trace_id: int) -> None:
        """Remove a trace job and its recording from the PLC.

        .. warning:: This method is **experimental** and was never run on a PLC. It is never retried.

        Args:
            trace_id: The `Trace.object_id`.

        Raises:
            KeyError: If the PLC has no trace with that id. Nothing is deleted.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it.
        """
        if trace_id not in {trace.object_id for trace in await self.get_traces()}:
            raise KeyError(f"Unknown trace {trace_id:#x}")
        await self._delete_job_object(trace_id, "Deletion of the trace")

    async def delete_stored_trace(self, trace_id: int) -> None:
        """Delete a trace measurement from the PLC's memory card.

        .. warning:: This method is **experimental** and was never run on a PLC. It is never retried.

        Args:
            trace_id: The `StoredTrace.object_id`.

        Raises:
            KeyError: If the PLC has no measurement with that id. Nothing is deleted.
            S7NotConnectedError: If the client is not connected (also a ``RuntimeError``).
            S7ReturnValueError: If the PLC refuses it.
        """
        if trace_id not in {trace.object_id for trace in await self.get_stored_traces()}:
            raise KeyError(f"Unknown trace measurement {trace_id:#x}")
        await self._delete_job_object(trace_id, "Deletion of the trace measurement")

    async def create_block_watch(self, name: str, request: bytes, trigger: bytes) -> int:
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
        job = (
            await self._create_job_objects(
                create_watch_payload(session, name, request, trigger), 1, "Creation of the block watch"
            )
        )[0]
        created = [job]
        try:
            payload = create_watch_subscription_payload(container, session, job, name)
            watch_id, reference = (await self._create_job_objects(payload, 2, "Subscription to the block watch"))[:2]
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
            await self._set_job_variable(
                job, Ids.TIS_JOB_ENABLED_CONFIGURED, bytes([0x00, DataType.BOOL, 1]), "Start of the block watch"
            )
            await self._add_block_watch_credit(reference)
        except S7Error:
            for object_id in created:
                try:
                    await self._delete_job_object(object_id, "Removal of the block watch")
                except S7Error as ending:
                    logger.debug("Could not remove the block watch: %s", ending)
            self._subscriptions.unregister(created[0])
            raise
        self._block_watches[watch_id] = (job, reference)
        return watch_id

    async def receive_block_watch_result(self, watch_id: int, timeout: Optional[float] = None) -> BlockWatchResult:
        """Wait until the PLC reports on a block watch, and ask it for the next report.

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
        notification = await self.receive_subscription_notification(watch_id, timeout)
        await self._add_block_watch_credit(self._block_watches[watch_id][1])
        return watch_result(notification)

    async def delete_block_watch(self, watch_id: int) -> None:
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
            await self._delete_job_object(watch_id, "Deletion of the subscription to the block watch")
        finally:
            await self._delete_job_object(job, "Deletion of the block watch")

    async def _add_block_watch_credit(self, reference: int) -> None:
        """Let the PLC send one more report of a block watch."""
        value = bytes([0x00, DataType.USINT, 1])
        await self._set_job_variable(reference, Ids.TIS_SUBSCRIPTION_REF_ADD_CREDIT, value, "Request of a block watch report")

    async def _create_job_objects(self, payload: bytes, count: int, operation: str) -> list[int]:
        """Send a CreateObject and return the ids of the objects, at least ``count``."""
        connection = self._require_connected()
        response = await connection.send_request(FunctionCode.CREATE_OBJECT, payload, integrity_tail=len(payload) - 11)
        parse_or_raise_for_return_value(response, operation)
        object_ids, _, _ = parse_create_object_session_id(response)
        if len(object_ids) < count:
            raise S7ProtocolError(f"{operation}: the PLC returned {len(object_ids)} of {count} object ids")
        return object_ids

    async def _set_job_variable(self, object_id: int, attribute: int, value: bytes, operation: str) -> None:
        connection = self._require_connected()
        payload = _build_set_variable_payload(object_id, attribute, value)
        parse_or_raise_for_return_value(
            await connection.send_request(FunctionCode.SET_VARIABLE, payload, integrity_tail=4), operation
        )

    async def _delete_job_object(self, object_id: int, operation: str) -> None:
        connection = self._require_connected()
        payload = build_delete_subscription_request(object_id, connection.write_delete_qualifier_version)
        parse_or_raise_for_return_value(await connection.send_request(FunctionCode.DELETE_OBJECT, payload), operation)

    async def create_alarm_subscription(
        self,
        language_ids: Optional[list[LanguageId | int]] = None,
        domains: Optional[list[int]] = None,
        credit_limit: int = 10,
    ) -> int:
        """Subscribe to PLC alarm events and return the subscription ID.

        See :meth:`S7CommPlusClient.create_alarm_subscription`: on an S7-1200,
        with or without TLS, ``language_ids`` and ``domains`` must be ``None``
        (#173).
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
        response = await connection.send_request(FunctionCode.CREATE_OBJECT, payload, integrity_tail=len(payload) - 11)
        object_ids, _, return_value = parse_create_object_session_id(response)
        if return_value != 0 or not object_ids:
            raise S7RequestError(f"Alarm subscription failed: PLC returned {return_value:#x}")
        subscription_id = object_ids[0]
        self._alarm_subscription_ids.add(subscription_id)
        self._retired_alarm_subscription_ids.discard(subscription_id)
        return subscription_id

    async def delete_alarm_subscription(self, subscription_id: int) -> None:
        """Delete one alarm subscription; see :meth:`S7CommPlusClient.delete_alarm_subscription`."""
        connection = self._require_connected()
        if subscription_id not in self._alarm_subscription_ids:
            raise KeyError(f"Unknown alarm subscription {subscription_id:#x}")
        payload = build_delete_alarm_subscription_request(subscription_id, connection.write_delete_qualifier_version)
        await connection.send_request(FunctionCode.DELETE_OBJECT, payload)
        self._alarm_subscription_ids.discard(subscription_id)
        self._retired_alarm_subscription_ids.add(subscription_id)
        self._alarm_notification_frames = deque(
            (frame for frame in self._alarm_notification_frames if notification_subscription_id(frame) != subscription_id),
            maxlen=self._alarm_notification_frames.maxlen,
        )
        logger.info(f"Alarm subscription {subscription_id:#x} deleted")

    async def receive_alarm_notification(
        self,
        language_ids: Optional[list[LanguageId | int]] = None,
        timeout: Optional[float] = None,
        text_lists: Optional[TextLists] = None,
    ) -> AlarmNotification:
        """Wait for one alarm notification.

        ``timeout`` bounds the whole call in seconds; the default is the
        ``notification_timeout`` passed to ``connect()``, else the request
        timeout. Raises :class:`~s7commplus.error.S7TimeoutError` when it runs
        out; the session stays usable unless a frame was cut off part-way.
        Data notifications encountered first are routed to their bounded queues.
        ``text_lists``, from `get_text_lists`, fills in the texts that name a text list.
        """
        _check_timeout("timeout", timeout)
        wait = self._connection._notification_wait(timeout)
        deadline = time.monotonic() + wait
        while True:
            frame: Optional[bytes]
            if self._alarm_notification_frames:
                frame = self._alarm_notification_frames.popleft()
            else:
                async with self._connection._lock:
                    if not self._connection._connected or self._blocked_by_rebuild():
                        raise S7NotConnectedError("Not connected")
                    from_queue = bool(self._connection._notification_frames)
                    if from_queue:
                        frame = self._connection._notification_frames.popleft()
                    else:
                        frame = await self._connection._recv_notification_frame(deadline, wait)
                    if frame is not None and self._connection._skippable_system_event(frame):
                        frame = None
                    if frame is not None and not from_queue:
                        # Verified before it was queued (see receive_subscription_notification).
                        await self._connection._verified_incoming_data(frame)
                if frame is None:
                    continue  # the lock was free for other requests; wait on
            frame_subscription_id = notification_subscription_id(frame)
            if self._subscriptions.contains(frame_subscription_id):
                notification = parse_subscription_notification(frame)
                matched, credit_update = self._subscriptions.route(notification)
                if matched and credit_update is not None:
                    await self._connection._send_subscription_credit(frame_subscription_id, credit_update)
                continue
            if frame_subscription_id in self._retired_alarm_subscription_ids:
                continue  # sent before the PLC deleted that alarm subscription
            return parse_alarm_notification(frame, language_ids, text_lists)

    async def read_alarms(
        self, language_ids: Optional[list[LanguageId | int]] = None, text_lists: Optional[TextLists] = None
    ) -> list[Alarm]:
        """Return a snapshot of the PLC's active alarms without consuming notifications.

        ``text_lists``, from `get_text_lists`, fills in the texts that name a text list.

        Raises:
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
        """
        connection = self._require_connected()
        response = await connection.send_request(
            FunctionCode.EXPLORE, build_alarm_explore_request(), integrity_tail=5, reassemble=True
        )
        return parse_alarm_explore_response(response, language_ids, text_lists)

    @_retry_on_dropped_connection
    async def read_symbolic(self, access_area: int, lids: list[int], symbol_crc: int = 0) -> bytes:
        """Read a variable using S7CommPlus symbolic (LID-based) access.

        .. warning:: This method is **experimental** and may change.
        """
        connection = self._require_connected()
        payload = _build_symbolic_read_payload(access_area, lids, symbol_crc, connection.object_qualifier_version)
        response = await connection.send_request(FunctionCode.GET_MULTI_VARIABLES, payload)
        results = _parse_read_response(response)
        if not results or results[0] is None:
            raise S7RequestError("Symbolic read failed")
        return results[0]

    @_retry_on_dropped_connection
    async def read_symbolic_multi(self, items: Sequence[SymbolicReadItem]) -> list[Optional[bytes]]:
        """Read multiple variables using S7CommPlus symbolic (LID-based) access.

        .. warning:: This method is **experimental** and may change.

        A batch over :attr:`max_items_per_request` items or
        :attr:`max_request_bytes` is split over several requests, sent in order,
        and the values are merged.

        Args:
            items: `(access_area, lids)` tuples, or three-tuples adding a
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
        responses = await connection.send_requests(FunctionCode.GET_MULTI_VARIABLES, payloads, parallel=self.max_parallel)
        for (chunk, _), response in zip(requests, responses, strict=True):
            parsed = _parse_read_response(response, expected_count=len(chunk))
            if len(parsed) != len(chunk):
                raise S7RequestError(f"Symbolic multi-read failed: PLC returned {len(parsed)} of {len(chunk)} items")
            results.extend(parsed)
        return results

    async def write_symbolic(
        self, access_area: int, lids: list[int], data: bytes, symbol_crc: int = 0, *, datatype: DataType = DataType.BLOB
    ) -> None:
        """Write a variable using S7CommPlus symbolic (LID-based) access.

        .. warning:: This method is **experimental** and may change.

        Set ``datatype`` to the target PLC datatype reported by browse().
        The legacy BLOB default is not a generic replacement for scalar types.
        """
        connection = self._require_connected()
        payload = _build_symbolic_write_payload(
            access_area, lids, data, symbol_crc, protocol_version=connection.write_delete_qualifier_version, datatype=datatype
        )
        response = await connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
        _parse_write_response(response)

    async def refresh_tag_catalog(self) -> SymbolCatalog:
        """Browse the PLC and replace the cached symbolic tag catalog."""
        tree, signature, times = await self._browse_layout()
        self._symbol_catalog = SymbolCatalog._from_tree(tree)
        # A type-info object that did not answer the filtered EXPLORE stays checked by
        # block list only; recording it again would rebrowse the catalog on every check.
        times = {ti_rid: time for ti_rid, time in times.items() if ti_rid not in self._silent_type_infos}
        self._block_layout_signature, self._type_info_times = signature, times
        return self._symbol_catalog

    async def refresh_caches_if_program_changed(self) -> bool:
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
        if _block_signature(await self.list_datablocks()) != self._block_layout_signature:
            logger.info("The PLC data-block list changed; refreshing the tag catalog")
            await self.refresh_tag_catalog()
            return True
        for ti_rid, seen in list(self._type_info_times.items()):
            current = await self._read_type_info_time(ti_rid)
            if current != seen:
                logger.info("Type info %#x changed or no longer answers; refreshing the tag catalog", ti_rid)
                await self.refresh_tag_catalog()
                if current is None and self._type_info_times.get(ti_rid) == seen:
                    # Still there, unchanged: the PLC does not answer the filtered EXPLORE
                    # for it. Check that block by its list entry only, not rebrowse every
                    # time; later catalog refreshes leave it out as well.
                    self._silent_type_infos.add(ti_rid)
                    del self._type_info_times[ti_rid]
                return True
        return False

    async def _read_type_info_time(self, ti_rid: int) -> Optional[bytes]:
        """EXPLORE one type-info object for its modification time (``None`` if not reported)."""
        connection = self._require_connected()
        payload = _build_explore_request(ti_rid, [Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME])
        response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        return typeinfo.find_object_attribute(response, ti_rid, Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME)

    async def resolve_tag(self, name: str) -> SymbolicTag:
        """Resolve a browsed tag name to its typed symbolic descriptor."""
        catalog = self._symbol_catalog or await self.refresh_tag_catalog()
        return catalog.resolve(name)

    @_retry_on_dropped_connection
    async def read_tag(self, name: str) -> bytes:
        """Read one symbolic tag by name."""
        result = (await self.read_tags([name]))[0]
        if result.error is not None:
            raise result.error
        assert result.value is not None
        return result.value

    @_retry_on_dropped_connection
    async def read_tags(self, names: Sequence[str]) -> list[TagResult]:
        """Read names and return a success/error for every item.

        A batch over :attr:`max_items_per_request` names or
        :attr:`max_request_bytes` is split over several requests, as in
        :meth:`read_symbolic_multi`.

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
        tags, may_check = await self._resolve_tags(names)
        results = await self._read_resolved_tags(tags)
        if may_check and any(result.error is not None for result in results) and await self._auto_refresh_check():
            results = await self._read_resolved_tags([await self.resolve_tag(name) for name in names])
        return results

    async def _resolve_tags(self, names: Sequence[str]) -> tuple[list[SymbolicTag], bool]:
        """Resolve names; with ``auto_refresh_tags``, an unknown name checks for a program change.

        Also returns whether the caller may still run an automatic check: not
        after one ran here, and not when resolving browsed the catalog, which is
        then current.
        """
        may_check = bool(self._symbol_catalog)  # resolve_tag() browses a missing or empty catalog
        try:
            return [await self.resolve_tag(name) for name in names], may_check
        except KeyError:
            if not (may_check and await self._auto_refresh_check()):
                raise
        return [await self.resolve_tag(name) for name in names], False

    async def _auto_refresh_check(self) -> bool:
        """Run the automatic program-change check, unless one ran recently; ``True`` if it refreshed."""
        if not self.auto_refresh_tags:
            return False
        now = time.monotonic()
        last = self._last_auto_refresh_check
        if last is not None and now - last < _AUTO_REFRESH_MIN_INTERVAL:
            logger.debug("Skipping the automatic program-change check; the last one ran %.1f s ago", now - last)
            return False
        self._last_auto_refresh_check = now
        return await self.refresh_caches_if_program_changed()

    async def _read_resolved_tags(self, tags: Sequence[SymbolicTag]) -> list[TagResult]:
        values = await self.read_symbolic_multi([(tag.access_area, list(tag.lids), 0) for tag in tags])
        return [
            TagResult(tag=tag, value=value)
            if value is not None
            else TagResult(tag=tag, error=S7RequestError(f"Symbolic read failed for {tag.name!r}"))
            for tag, value in zip(tags, values)
        ]

    async def write_tag(self, name: str, data: bytes) -> None:
        """Write one symbolic tag by name using its resolved PValue datatype."""
        result = (await self.write_tags({name: data}))[0]
        if result.error is not None:
            raise result.error

    async def write_tags(self, values: Mapping[str, bytes]) -> list[TagResult]:
        """Write names once and return per-item results without automatic retry.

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
        the caller unable to know whether the PLC applied the request.

        With ``auto_refresh_tags`` set, an unknown name, before anything is sent,
        runs the program-change check as in :meth:`read_tags`; a write to a stale
        address does not, so call :meth:`refresh_caches_if_program_changed` before
        writing after a possible download.

        Raises:
            ValueError: A value is too large for one request on its own;
                nothing is sent.
        """
        self._require_connected()
        if not values:
            return []
        tags, _ = await self._resolve_tags(list(values))
        # Resolving may browse and reconnect, which gives the sync client a new connection.
        connection = self._require_connected()
        items = _plan_tag_writes(tags, values.values())

        def build_write(chunk: list[SymbolicWriteItem]) -> bytes:
            return _build_multi_symbolic_write_payload(chunk, connection.object_qualifier_version)

        results: list[TagResult] = [TagResult(tag=tag) for tag in tags]
        answered = 0
        for chunk, payload in self._plan_requests(items, build_write):
            try:
                response = await connection.send_request(FunctionCode.SET_MULTI_VARIABLES, payload)
            except Exception as error:
                if answered == 0:
                    raise
                _interrupt_tag_writes(results, answered, len(chunk), error)
                break
            _record_tag_writes(results, answered, len(chunk), response)
            answered += len(chunk)
        return results

    @_retry_on_dropped_connection
    async def read_value(self, name: str) -> Any:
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
        return (await self.read_values([name]))[0]

    @_retry_on_dropped_connection
    async def read_values(self, names: Sequence[str]) -> list[Any]:
        """Read several tags, structs or arrays as one batch of leaves; see :meth:`read_value`."""
        plans = await self._plan_values(names)
        results = await self.read_tags([tag.name for _, _, tags in plans for tag in tags])
        return _assemble_values(plans, results)

    async def write_value(self, name: str, value: Any) -> None:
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
        await self.write_values({name: value})

    async def write_values(self, values: Mapping[str, Any]) -> None:
        """Write several tags, structs or arrays as one batch of leaves; see :meth:`write_value`."""
        encoded = _encode_values(await self._plan_values(list(values)), values)
        _raise_failures(await self.write_tags(encoded), "writes")

    async def _plan_values(self, names: Sequence[str]) -> list[_ValuePlan]:
        """Look up each name's leaf tags; with ``auto_refresh_tags``, an unknown name checks once for a program change.

        Only the lookup is retried after the check, never an encoding or a
        request. As in :meth:`_resolve_tags`, no check runs when this call
        browsed the catalog, which is then current.
        """
        may_check = bool(self._symbol_catalog)  # refresh_tag_catalog() browses a missing or empty catalog
        catalog = self._symbol_catalog or await self.refresh_tag_catalog()
        try:
            return _value_plans(catalog, names)
        except KeyError:
            if not (may_check and await self._auto_refresh_check()):
                raise
        return _value_plans(self._symbol_catalog or await self.refresh_tag_catalog(), names)

    async def list_datablocks(self) -> list[ProgramObject]:
        """List all datablocks on the PLC via EXPLORE.

        .. warning:: This method is **experimental** and may change.

        See `S7CommPlusClient.list_datablocks`.
        """
        connection = self._require_connected()
        if connection._session_key is not None and not connection.legacy_s7_1500:
            # V1-initial PLCs: explore the DB wildcard address (0x8A11FFFF)
            # matching TIA Portal's browse pattern
            payload = _build_explore_payload_v3(0x8A11FFFF)
            response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
            parse_or_raise_for_return_value(response, "Data block list")
            return _parse_explore_datablocks(response)
        return [obj for obj in await self.program_objects() if obj.is_datablock]

    async def program_objects(self) -> list[ProgramObject]:
        """List every object of the PLC program: blocks, UDTs and the objects that contain them.

        .. warning:: This method is **experimental** and may change.

        See `S7CommPlusClient.program_objects`.

        Raises:
            NotImplementedError: On a V1 SessionKey session without `legacy_s7_1500`, which does not explore the program.
            S7ReturnValueError: If the PLC answers with a non-zero ReturnValue.
        """
        connection = self._require_connected()
        if connection._session_key is not None and not connection.legacy_s7_1500:
            raise NotImplementedError("program_objects() is not supported on V1 SessionKey sessions")

        response = await connection.send_request(FunctionCode.EXPLORE, _PROGRAM_TREE_EXPLORE, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, "Program object list")
        return _parse_program_objects(response)

    async def get_comments(self, max_comments: int = 1_000_000, max_depth: int = 64) -> Comments:
        """Read the comments typed in TIA Portal for every data block and process area.

        .. warning:: This method is **experimental** and may change. Verified on S7-1200 and S7-1500 V2 TLS sessions only.

        See `S7CommPlusClient.get_comments`.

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
        payload = await self.explore(Ids.NATIVE_THE_PLC_PROGRAM_RID, CommentCollector.ATTRIBUTES)
        # parsing a large program takes over 100 ms, so it runs off the event loop
        return await asyncio.to_thread(collect_comments, payload, max_comments=max_comments, max_depth=max_depth)

    async def block_properties(self, block: str | int, block_type: str = "DB") -> BlockProperties:
        """Read the properties TIA Portal shows for a block: sizes, times, title, comment and header.

        .. warning:: This method is **experimental** and may change. Verified on S7-1500 only:
           data blocks on FW V1.8 without TLS, FW V2.9 and FW V3.0 over TLS; FBs, FCs and a
           program-cycle OB on FW V1.8 without TLS and FW V2.9 over TLS.

        See `S7CommPlusClient.block_properties`.

        Args:
            block: The block's name, or its number.
            block_type: ``"DB"`` (the default), ``"FB"``, ``"FC"``, ``"OB"``, ``"SFB"`` or ``"SFC"``.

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
            rid = _block_rid(block, block_type, await self.list_datablocks() if isinstance(block, str) else ())
        else:
            rid = _block_rid(block, block_type, await self.program_objects())
        payload = _build_explore_request(rid, list(BLOCK_PROPERTY_ATTRIBUTES))
        response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, f"Block properties of 0x{rid:08X}")
        return parse_block_properties(response, rid)

    @_retry_on_dropped_connection
    async def browse(self, datablocks: Collection[str | int] | None = None) -> list[dict[str, Any]]:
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
        tree, _, _ = await self._browse_layout(_checked_datablocks(datablocks))
        return [_browse_entry(info) for info in tree.iter_leaves()]

    async def _browse_layout(
        self, datablocks: Sequence[str | int] | None = None
    ) -> tuple[typeinfo.SymbolTree, list[tuple[str, int, int]], dict[int, bytes]]:
        """The symbol tree of the program or of ``datablocks``, with the block-list signature and type-info modification times."""
        self._require_connected()
        # Phase A: enumerate data blocks. Phase B/C: resolve each DB's type-info RID
        # (a LID=1 read — needed for instance DBs whose TI is not their own RID) and seed
        # a root node per DB.
        root_nodes: list[typeinfo.Node] = []
        blocks = await self.list_datablocks()
        wanted = _wanted_datablocks(blocks, datablocks)
        ti_rids: list[int] = []
        for chunk in _chunks([db_info.rid for db_info in wanted], self.max_items_per_request):
            ti_rids += await self._with_reconnect(lambda: self._read_typeinfo_rids(chunk))
        for db_info, ti_rid in zip(wanted, ti_rids, strict=True):
            if ti_rid == 0:
                if datablocks is not None:
                    raise S7RequestError(f"Data block {db_info.name!r} has no type info: it may be in load memory only")
                continue  # load-memory-only DB, skip
            root_nodes.append(
                typeinfo.Node(node_type=typeinfo.NodeType.ROOT, name=db_info.name, access_id=db_info.rid, relation_id=ti_rid)
            )

        if datablocks is not None:
            type_objects = await self._with_reconnect(lambda: self._explore_types([node.relation_id for node in root_nodes]))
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
        type_objects = await self._with_reconnect(self._explore_type_info_container)

        # Phase E: recombine type-info with the DB/area nodes.
        tree = typeinfo.SymbolTree(root_nodes, type_objects)
        return tree, _block_signature(blocks), _type_info_times(root_nodes, type_objects)

    async def _read_typeinfo_rids(self, db_rids: Sequence[int]) -> list[int]:
        """Read LID=1 of each DB, in one request, to get its type-info RID (0 for a DB with no readable value)."""
        try:
            values = await self.read_symbolic_multi([(db_rid, [1]) for db_rid in db_rids])
        except (S7ConnectionError, S7ProtocolError):
            raise
        except Exception:
            # The PLC refused the request as a whole: ask for each DB alone.
            return [await self._read_typeinfo_rid(db_rid) for db_rid in db_rids]
        return [_typeinfo_rid_of(raw) for raw in values]

    async def _read_typeinfo_rid(self, db_rid: int) -> int:
        """Read LID=1 of a DB to get its type-info RID (0 if the DB has no readable value)."""
        try:
            raw = await self.read_symbolic(db_rid, [1], 0)
        except (S7ConnectionError, S7ProtocolError):
            raise
        except Exception:
            return 0
        return _typeinfo_rid_of(raw)

    async def _explore_types(self, ti_rids: Iterable[int]) -> list["typeinfo.PObject"]:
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
            response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
            type_object = typeinfo.find_type_object(response, ti_rid)
            if type_object is None:
                logger.info("The PLC does not answer for type %#x alone; reading the type info of the whole program", ti_rid)
                return await self._explore_type_info_container()
            found[ti_rid] = type_object
            pending.extend(typeinfo.member_type_ids(type_object))
        return list(found.values())

    async def _explore_type_info_container(self) -> list["typeinfo.PObject"]:
        """EXPLORE the OMS type-info container and return its per-type objects."""
        connection = self._require_connected()
        payload = _build_explore_request(Ids.OBJECT_OMS_TYPE_INFO_CONTAINER, [])
        response = await connection.send_request(FunctionCode.EXPLORE, payload, integrity_tail=5, reassemble=True)
        parse_or_raise_for_return_value(response, "Type-info browse")
        return typeinfo.extract_type_info_objects(response)

    async def __aenter__(self) -> "S7CommPlusAsyncClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.disconnect()
