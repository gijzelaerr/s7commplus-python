"""The messages of connecting and legitimating, without I/O.

Builders and parsers for the handshake steps both clients run after the
COTP connection (CreateObject, SessionSetup and the V1 SessionKey blob it
carries), and for password legitimation and the session-variable requests
it uses. They moved here from the connection module, which re-exports them.
"""

from __future__ import annotations

import logging
import struct
from typing import Callable, Optional

from .codec import decode_header, encode_header, encode_object_qualifier
from .error import S7AuthenticationError, S7ConnectionError
from .legitimation import SESSION_VERSION_SYSTEM_OMS_ID, iter_struct_elements
from .protocol import (
    DataType,
    ErrorSource,
    FunctionCode,
    GenericError,
    Ids,
    LegitimationId,
    ObjectId,
    Opcode,
    ProtocolVersion,
    ReturnValue,
    ServiceResult,
)
from .v1_session_key.keys import KeyFamily
from .vlq import decode_uint32_vlq, decode_uint64_vlq, encode_int32_vlq, encode_uint32_vlq, encode_uint64_vlq

# Logged under the connection module's name, as before the move.
logger = logging.getLogger("s7commplus.connection")

# ServerSessionVersion elements 315-318. Echoing the PlcSim values back makes
# PLCSIM Advanced FW 2.8 accept the session and serve reads, but it then rejects
# the post-auth legitimation blob (the challenge/key derivation ends up wrong).
# The real-PLC (S7-1500) values are accepted for the setup *and* for the
# legitimation. Source: the S7-1500 session-setup capture in HarpoS7 (MIT),
# `HarpoS7.PoC/Packets/SetMultiVarsRequest.cs` (`S71500Data`, lines 40-42 at
# bonk-dev/HarpoS7@19411a7: 315/316 = 84 00, 317/318 = 84 81 82 40); verified
# live against PLCSIM Advanced V8 (#66).
_PLCSIM_SERVER_SESSION_VERSION_REWRITES: dict[int, bytes] = {
    315: bytes([0x84, 0x00]),
    316: bytes([0x84, 0x00]),
    317: bytes([0x84, 0x81, 0x82, 0x40]),
    318: bytes([0x84, 0x81, 0x82, 0x40]),
}


class SessionKeyAuthenticationDependencyError(S7ConnectionError):
    """Optional dependencies required for SessionKey authentication are absent."""


def _log_create_object_return_value(return_value: int, tls_active: bool) -> None:
    """Log a non-zero CreateObject status without guessing at TLS requirements."""
    if return_value == 0:
        return
    if tls_active:
        # Some firmware (e.g. S7-1200 FW V4.1) returns a non-zero value on a
        # usable TLS session, so keep this informational.
        logger.debug(
            "CreateObject returned non-zero 0x%X on an active TLS session; continuing to parse the returned session data",
            return_value,
        )
        return
    if not ReturnValue.from_int(return_value).failed:
        # A status, not an error: an S7-1500 on FW V1.8.4 answers every session with
        # 0x...0011 (SESSION_PRE_LEGITIMIZED), the key probe once per candidate.
        logger.info(
            "CreateObject returned status 0x%X (%s); continuing to parse the returned session data",
            return_value,
            ReturnValue.from_int(return_value),
        )
        return
    logger.warning(
        "CreateObject returned non-zero 0x%X; continuing to parse the returned session data",
        return_value,
    )


def _create_object_without_session_message(return_value: int) -> str:
    """Say why a CreateObject reply carries no session ObjectId, naming the ReturnValue when there is one.

    A PLC that refuses the session sends its reason as the ReturnValue and no
    ObjectId. An S7-1500 (CPU 1512C-1 PN, FW V2.9) set to allow only secure
    PG/PC and HMI communication answers a non-TLS CreateObject with
    ``SERVICE_TLS_ONLY`` (#34).
    """
    if return_value == 0:
        return "CreateObject response has no session ObjectId"
    result = ReturnValue.from_int(return_value)
    message = f"CreateObject response has no session ObjectId; the PLC returned {result} (0x{return_value:016X})"
    if result.failed and not result.source and result.code == ServiceResult.SERVICE_TLS_ONLY:
        message += ". The PLC accepts only TLS sessions; connect with use_tls=True"
    return message


def _refused_session_message(return_value: int) -> str:
    """Say why a CreateObject reply without a ServerSessionVersion refused the session.

    When its connection resources are used up, an S7-1200 (CPU 1211C FW V4.7)
    and S7-1500s (FW V2.9 and V4.1) still send session ObjectIds but no
    ServerSessionVersion, and the ReturnValue ``SERVICE_TOO_MANY_SESSIONS``.
    """
    result = ReturnValue.from_int(return_value)
    message = f"The PLC refused the session: it returned {result} (0x{return_value:016X})"
    if not result.source and result.code == ServiceResult.SERVICE_TOO_MANY_SESSIONS:
        message += ". It has no free connection resources; close other sessions (TIA Portal, HMIs, other clients) and retry"
    return message


def _strip_paom_string_in_session_version(struct_bytes: bytes) -> bytes:
    """Replace element 319 in a captured ServerSessionVersion struct with an empty WString.

    The element is the device "PAOM string" (e.g. ``1;6ES7 215-1BG40-0XB0 ;V4.2``)
    that the PLC sends in its CreateObject response. Real PLCs reject the V2
    SetMultiVariables echo if we write that identity back verbatim — TIA
    Portal strips this element to empty before echoing, and the V1-initial
    S7-1200 drops the connection without it.

    The input is a captured raw typed value: ``[flags][0x17 STRUCT][4-byte ID]
    [...elements...][0x00 terminator]``. Element 319 is encoded as VLQ key
    ``0x82 0x3f`` followed by ``[flags][0x15 WSTRING][len VLQ][utf-8 bytes]``.
    """
    needle = bytes([0x82, 0x3F, 0x00, 0x15])
    idx = struct_bytes.find(needle)
    if idx < 0:
        return struct_bytes
    after_dtype = idx + len(needle)
    length, consumed = decode_uint32_vlq(struct_bytes, after_dtype)
    return struct_bytes[:after_dtype] + bytes([0x00]) + struct_bytes[after_dtype + consumed + length :]


def _patch_plcsim_server_session_version(struct_bytes: bytes) -> bytes:
    """Rewrite ServerSessionVersion elements 315-318 to the real-PLC values.

    PLCSIM Advanced rejects the post-auth legitimation when the setup echo carries
    the emulator's own 315-318 values; the S7-1500 values are needed for both the
    setup and the legitimation.

    The struct is walked at element boundaries (`iter_struct_elements`), so only
    real elements with those keys are rewritten — never lookalike bytes inside
    another element's value. The first element the walk cannot size (or the
    terminator) ends the rewrite and everything from there is copied verbatim.
    """
    out = bytearray()
    cursor = 0
    for element in iter_struct_elements(struct_bytes):
        replacement = _PLCSIM_SERVER_SESSION_VERSION_REWRITES.get(element.key)
        if replacement is None:
            continue
        out += struct_bytes[cursor : element.value_start]
        out += replacement
        cursor = element.end
    out += struct_bytes[cursor:]
    return bytes(out)


# The SystemOMS version (ServerSessionVersion element 315) the PLC reports
# gates which post-auth legitimation it expects. Newer firmware reports a high
# value and then rejects the V1 SessionKey legitimation blob this client writes,
# demanding the AES "new" exchange that is otherwise only reachable over TLS.
# Echoing a legacy SystemOMS in the session-setup keeps the controller in the
# legacy regime, under which the V1 blob is accepted and the protection level
# drops to full access. Reported (with this value and the reject/accept flip
# isolated to element 315) against a CPU 1214C FW V4.7; see issue #353.
LEGACY_SYSTEM_OMS = 704  # 0x2C0


def _downgrade_system_oms_in_session_version(struct_bytes: bytes, value: int = LEGACY_SYSTEM_OMS) -> bytes:
    """Rewrite ServerSessionVersion element 315 (SystemOMS) down to ``value``.

    The struct is walked at element boundaries (`iter_struct_elements`), so only
    a real scalar UDINT element 315 is rewritten — never lookalike bytes inside
    another element's value — and the bytes after it (the PAOM string and the
    later version elements) are copied verbatim.

    Returns the input unchanged when element 315 is absent, is not a scalar
    UDINT, or already carries a value at or below ``value`` (so firmware that
    already reports a legacy SystemOMS, and the older-tool value itself, are
    left untouched).
    """
    for element in iter_struct_elements(struct_bytes):
        if element.key != SESSION_VERSION_SYSTEM_OMS_ID:
            continue
        if element.flags & 0x10 or element.datatype != DataType.UDINT:
            return struct_bytes
        current, _ = decode_uint32_vlq(struct_bytes, element.value_start)
        if current <= value:
            return struct_bytes
        return struct_bytes[: element.value_start] + encode_uint32_vlq(value) + struct_bytes[element.end :]
    return struct_bytes


def _generate_session_key_blob(
    challenge: bytes, fingerprint: str, blob_key_signs: bool = False
) -> Optional[tuple[bytes, bytes, bytes, KeyFamily]]:
    """Build the SecurityKey blob for ``fingerprint``'s public key (``blob_key_signs``: see `authenticate_real_plc`).

    Returns ``(blob, session_key, public_key, family)``, or ``None`` when the
    key is unknown or the blob cannot be built.
    """
    try:
        from .v1_session_key.keys import get_public_key, parse_fingerprint

        family, _key_id = parse_fingerprint(fingerprint)
        public_key = get_public_key(fingerprint)
        if public_key is None:
            logger.info(f"SessionKey auth: no matching public key for {fingerprint}")
            return None

        from .v1_session_key.handshake import authenticate_session_key

        blob, session_key = authenticate_session_key(challenge, public_key, family, blob_key_signs)
        logger.info(f"SessionKey auth blob generated with key {fingerprint} ({len(blob)} bytes)")
        return blob, session_key, public_key, family

    except ImportError as e:
        raise SessionKeyAuthenticationDependencyError(
            "Cannot load S7CommPlus SessionKey authentication dependencies. "
            "Install them with python -m pip install 's7commplus' "
            "(or python -m pip install -e '.[s7commplus]' for a source checkout). "
            f"Original error: {e}"
        ) from e
    except Exception as e:
        logger.warning(f"SessionKey auth failed: {e}")
        return None


def _encode_security_key_struct(public_key: bytes, family: KeyFamily, blob: bytes, session_key: bytes) -> bytes:
    """Encode the SecurityKey PObject struct (Struct 1800) wrapping the auth blob.

    Matches the wire format from TIA Portal / HarpoS7 PoC:
    Struct(1800) containing key descriptors for the public and symmetric
    keys, plus the encrypted blob.
    """
    from .v1_session_key.blob_metadata import get_public_key_flags, get_symmetric_key_flags
    from .v1_session_key.utils import derive_key_id

    if not public_key:
        raise ValueError("SessionKey authentication requires public key material")
    if not session_key:
        raise ValueError("SessionKey authentication requires generated session key material")

    public_key_id = derive_key_id(public_key)
    symmetric_key_id = derive_key_id(session_key)
    sym_flags = get_symmetric_key_flags(family)
    pub_flags = get_public_key_flags(family)

    # Inside a Struct, attributes are VLQ(absolute_id) + flags + type + value.
    # No 0xA3 tag prefix — that's only for PObject tree attributes.
    # Struct(1800): 1801=Version 1802=SecurityLevel 1803=PublicKey
    #               1804=SymmetricKey 1805=EncryptedKey
    # Struct(1825): 1826=KeyId 1827=KeyFlags 1828=InternalFlags

    def _udint_val(v: int) -> bytes:
        return bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(v)

    def _usint_val(v: int) -> bytes:
        return bytes([0x00, DataType.USINT]) + bytes([v & 0xFF])

    def _ulint_val(v: int) -> bytes:
        return bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(v)

    def _blob_val(data: bytes) -> bytes:
        return bytes([0x00, DataType.BLOB, 0x00]) + encode_uint32_vlq(len(data)) + data

    def _struct_begin(struct_id: int) -> bytes:
        return bytes([0x00, DataType.STRUCT]) + struct.pack(">I", struct_id)

    _STRUCT_END = bytes([0x00])

    def _key_descriptor(key_id: bytes, flags: int) -> bytes:
        key_id_int = int.from_bytes(key_id, byteorder="little", signed=False)
        out = _struct_begin(Ids.SECURITY_KEY_ID)
        out += encode_uint32_vlq(1826) + _ulint_val(key_id_int)  # KeyId
        out += encode_uint32_vlq(1827) + _udint_val(flags)  # KeyFlags
        out += encode_uint32_vlq(1828) + _udint_val(0)  # InternalFlags
        out += _STRUCT_END
        return out

    result = _struct_begin(Ids.STRUCT_SECURITY_KEY)
    result += encode_uint32_vlq(1801) + _udint_val(0)  # Version
    result += encode_uint32_vlq(1802) + _usint_val(0)  # SecurityLevel
    result += encode_uint32_vlq(1803) + _key_descriptor(public_key_id, pub_flags)  # PublicKey
    result += encode_uint32_vlq(1804) + _key_descriptor(symmetric_key_id, sym_flags | 0x10000)  # SymmetricKey
    result += encode_uint32_vlq(1805) + _blob_val(blob)  # EncryptedKey
    result += _STRUCT_END

    return result


def _build_session_setup_frame(
    session_id: int,
    sequence_number: int,
    server_session_version: bytes,
    protocol_version: int,
    security_key: Optional[bytes] = None,
) -> bytes:
    """Build the complete setup frame echoing ServerSessionVersion, optionally with the SecurityKey.

    Always uses V2 framing, transport flags 0x34, and no IntegrityId. On
    V1-initial PLCs the SecurityKey struct goes to address 1830 as a second
    item.
    """
    request = struct.pack(
        ">BHHHHIB",
        Opcode.REQUEST,
        0x0000,
        FunctionCode.SET_MULTI_VARIABLES,
        0x0000,
        sequence_number,
        session_id,
        0x34,
    )

    payload = bytearray()
    payload += struct.pack(">I", session_id)  # InObjectId

    if security_key is not None:
        payload += encode_uint32_vlq(2)  # ItemCount
        payload += encode_uint32_vlq(2)  # AddressCount
        payload += encode_uint32_vlq(LegitimationId.SESSION_SETUP_LEGITIMATION)  # 1830
        payload += encode_uint32_vlq(ObjectId.SERVER_SESSION_VERSION)  # 306
        payload += encode_uint32_vlq(1)  # ItemNumber for SecurityKey
        payload += security_key
        payload += encode_uint32_vlq(2)  # ItemNumber for ServerSessionVersion
    else:
        payload += encode_uint32_vlq(1)  # ItemCount
        payload += encode_uint32_vlq(1)  # AddressCount
        payload += encode_uint32_vlq(ObjectId.SERVER_SESSION_VERSION)  # 306
        payload += encode_uint32_vlq(1)  # ItemNumber

    # PValue: echo the ServerSessionVersion typed value verbatim (it may be a Struct).
    # Strip the PAOM device string (element 319) which V1-initial PLCs reject.
    payload += _strip_paom_string_in_session_version(server_session_version)

    payload += bytes([0x00])  # Fill byte
    payload += encode_object_qualifier(protocol_version=protocol_version)
    payload += struct.pack(">I", 0)  # Trailing padding

    request += bytes(payload)

    # Outer S7+ frame is always V2 for the setup write, even if the PLC
    # negotiated V1 on the initial CreateObject.
    frame = encode_header(ProtocolVersion.V2, len(request)) + request
    frame += struct.pack(">BBH", 0x72, ProtocolVersion.V2, 0x0000)
    return frame


def _session_setup_accepted(response_frame: bytes) -> bool:
    """Whether the PLC's response to the setup frame reports success."""
    version, data_length, consumed = decode_header(response_frame)
    response = response_frame[consumed : consumed + data_length]

    if len(response) < 10:
        raise S7ConnectionError("SetupSession response too short")

    resp_func = struct.unpack_from(">H", response, 3)[0]
    logger.debug(f"SetupSession response: function=0x{resp_func:04X}")

    # Parse return value from payload (data responses use a 10-byte header)
    resp_payload = response[10:]
    if len(resp_payload) >= 1:
        return_value, _ = decode_uint64_vlq(resp_payload, 0)
        if return_value != 0:
            logger.warning(f"SetupSession: PLC returned error {return_value}")
            return False
        return True
    return False


# --- Legitimation and other session requests ---

_LEGITIMATION_ACCEPTED = frozenset(
    {
        ServiceResult.OK,
        ServiceResult.SESSION_PRE_LEGITIMIZED,
        ServiceResult.SERVICE_LEGITIMATED_FOR_LEVEL1,
        ServiceResult.SERVICE_LEGITIMATED_FOR_LEVEL2,
        ServiceResult.SERVICE_LEGITIMATED_FOR_LEVEL3,
    }
)
_LEGITIMATION_REJECTED = frozenset(
    {
        ServiceResult.SERVICE_SESSION_DELEGITIMATED,
        ServiceResult.SERVICE_SESSION_DELEGITIMATED_LEGACY,
    }
)


def _build_get_var_substreamed_payload(
    in_object_id: int,
    address: int | tuple[int, ...],
    key_qualifier: int = 0,
    sequence_field: int = 1,
    protocol_version: int = ProtocolVersion.V2,
) -> bytes:
    """Build the request set used by ``GetVarSubStreamedRequest``.

    The IntegrityId is inserted by :meth:`send_request` immediately before
    the final four-byte fill field. An ``address`` of several ids goes on
    below the variable, as TIA reads the values of a data block.
    """
    payload = struct.pack(">I", in_object_id)
    payload += _address_array(address)
    payload += encode_object_qualifier(key_qualifier=key_qualifier, protocol_version=protocol_version)
    payload += struct.pack(">H", sequence_field)
    payload += struct.pack(">I", 0)  # fill
    return payload


def _address_array(address: int | tuple[int, ...]) -> bytes:
    """The address of a substreamed request: a UDInt array of its ids."""
    ids = (address,) if isinstance(address, int) else address
    return bytes([0x20, DataType.UDINT]) + encode_uint32_vlq(len(ids)) + b"".join(encode_uint32_vlq(item) for item in ids)


def _build_set_var_substreamed_payload(in_object_id: int, address: int | tuple[int, ...], value: bytes) -> bytes:
    """Build a SetVarSubStreamed request set around an already encoded PValue.

    TIA Portal V21 writes the values of a data block this way: a zero key qualifier and a two-byte 1 before
    the value (capture of a CPU 1512SP F-1 PN FW V1.8.4, 2026-12-30). The IntegrityId goes before the fill.
    """
    payload = struct.pack(">I", in_object_id) + _address_array(address) + encode_object_qualifier()
    return payload + struct.pack(">H", 1) + value + struct.pack(">I", 0)


def _response_pvalue_offset(payload: bytes, offset: int, supported: Callable[[int, int], bool]) -> int:
    """Locate a PValue directly after ReturnValue or after a zero marker."""
    if offset + 2 <= len(payload) and supported(payload[offset], payload[offset + 1]):
        return offset
    if payload[offset : offset + 1] == b"\x00":
        offset += 1
    if offset + 2 > len(payload):
        raise ValueError("missing PValue header")
    return offset


def _parse_get_var_substreamed_response(payload: bytes) -> bytes:
    """Extract the typed value from a GetVarSubStreamed response payload."""
    try:
        return_value, consumed = decode_uint64_vlq(payload, 0)
        if return_value != 0:
            raise S7ConnectionError(f"GetVarSubStreamed failed: return_value=0x{return_value:X}")

        offset = _response_pvalue_offset(
            payload,
            consumed,
            lambda flags, datatype: datatype == DataType.BLOB or (datatype == DataType.USINT and bool(flags & 0x10)),
        )
        flags = payload[offset]
        datatype = payload[offset + 1]
        offset += 2

        if datatype == DataType.BLOB:
            _blob_root_id, consumed = decode_uint32_vlq(payload, offset)
            offset += consumed
        elif datatype != DataType.USINT or not (flags & 0x10):
            raise ValueError(f"unsupported PValue flags=0x{flags:02X} datatype=0x{datatype:02X}")

        length, consumed = decode_uint32_vlq(payload, offset)
        offset += consumed
        end = offset + length
        if end > len(payload):
            raise ValueError(f"declared value length {length} exceeds response payload")
        return bytes(payload[offset:end])
    except S7ConnectionError:
        raise
    except (IndexError, ValueError) as exc:
        raise S7ConnectionError(f"Malformed GetVarSubStreamed response: {exc}") from exc


def _parse_protection_level_response(payload: bytes) -> int:
    """Extract the scalar UDInt value from a GetVarSubStreamed response payload."""
    try:
        return_value, offset = decode_uint64_vlq(payload, 0)
        if return_value != 0:
            raise S7ConnectionError(f"GetVarSubStreamed for the protection level failed: return_value=0x{return_value:X}")

        offset = _response_pvalue_offset(
            payload,
            offset,
            lambda flags, datatype: datatype == DataType.UDINT and not flags & 0x10,
        )
        flags = payload[offset]
        datatype = payload[offset + 1]
        offset += 2

        if datatype != DataType.UDINT or flags & 0x10:
            raise ValueError(f"expected a scalar UDInt, got flags=0x{flags:02X} datatype=0x{datatype:02X}")

        value, _ = decode_uint32_vlq(payload, offset)
        return value
    except S7ConnectionError:
        raise
    except (IndexError, ValueError) as exc:
        raise S7ConnectionError(f"Malformed protection level response: {exc}") from exc


def _build_set_variable_payload(in_object_id: int, address: int, value: bytes) -> bytes:
    """Build a SetVariable request set around an already encoded PValue."""
    payload = struct.pack(">I", in_object_id)
    payload += encode_uint32_vlq(1)
    payload += encode_uint32_vlq(address)
    payload += value
    payload += encode_object_qualifier()
    # Byte after the ObjectQualifier in this plain SetVariable. Real PLCs
    # accept it (this legitimation path is field proven). Independent capture
    # analysis notes TIA's own SetMultiVariables carries no extra byte between
    # the KeyQualifier value and the 4 byte fill; the PLC parser tolerates
    # both shapes.
    payload += bytes([0x00])
    payload += struct.pack(">I", 0)  # fill; IntegrityId is inserted before it
    return payload


def _build_set_operating_state_payload(in_object_id: int, state: int) -> bytes:
    """Build the SetVariable body that writes CPUexecUnit.OperatingStateREQ (0x877).

    Reuses the plain SetVariable layout (:func:`_build_set_variable_payload`),
    targeting the CPUexecUnit object. The operating-state request value is
    carried as a DINT PValue, ``[flags][DINT][signed VLQ value]``.

    A CPU 1512C-1 PN (firmware V2.9, over TLS) accepted this request for STOP
    and RUN and changed state. It refuses the value as a USINT with
    ``INVALID_VALUE_TYPE``. Other CPUs, firmware versions and request values are
    untested; see https://github.com/gijzelaerr/s7commplus-python/issues/8.

    Args:
        in_object_id: RID of the CPUexecUnit object (``Ids.NATIVE_THE_CPU_EXEC_UNIT_RID``).
        state: Target operating state (an ``OperatingStateRequest`` value).

    Returns:
        Encoded SetVariable payload, ready for ``send_request(integrity_tail=4)``.
    """
    value = bytes([0x00, DataType.DINT]) + encode_int32_vlq(state)
    return _build_set_variable_payload(in_object_id, Ids.CPU_EXEC_UNIT_OPERATING_STATE_REQ, value)


def _check_set_variable_response(payload: bytes, function: Optional[int] = None) -> None:
    """Raise when a SetVariable response reports a refused write.

    ``function`` is the response's function code. A generic ERROR frame is
    always a refusal, whatever its payload decodes to: its first value is the
    error function code, which has no sign bit.

    Reference: thomas-v2/S7CommPlusDriver/Legitimation/Legitimation.cs
    """
    if function == FunctionCode.ERROR:
        raise S7ConnectionError("SetVariable answered with the generic error function")
    if not payload:
        raise S7ConnectionError("SetVariable response is empty")
    try:
        return_value, _ = decode_uint64_vlq(payload, 0)
    except ValueError as exc:
        raise S7ConnectionError(f"Malformed SetVariable response: {exc}") from exc
    # The low 16 bits of the status word are a signed error code; the reference
    # driver casts them with (Int16) and rejects negatives, i.e. the sign bit.
    if return_value & 0x8000:
        raise S7ConnectionError(f"Legitimation rejected by PLC: return_value=0x{return_value:X}")


def _check_legitimation_response(payload: bytes, function: Optional[int] = None) -> None:
    """Raise when the PLC refuses the legitimation response of a TLS session.

    A return value whose code is one of the delegitimated codes means the
    password was wrong and raises :class:`S7AuthenticationError`, as
    :func:`_check_v1_legitimation_response` does on the V1 path. So does an
    access-denied answer from the security subsystem (``0x80008318FFFFFF9C``),
    which is how a CPU 1211C FW V4.7 refuses a wrong access-level password and a
    CPU 1512SP F-1 PN FW V4.1 a wrong UMAC password. The rule also applies when a
    UMAC login is refused for another reason, so a wrong user name refused the
    same way reads as a wrong password too. Every other refusal is left to
    :func:`_check_set_variable_response`.
    """
    if function != FunctionCode.ERROR and payload:
        try:
            return_value, _ = decode_uint64_vlq(payload, 0)
        except ValueError:
            return_value = None
        decoded = ReturnValue.from_int(return_value) if return_value is not None else None
        if decoded is not None and (
            decoded.code in _LEGITIMATION_REJECTED
            or (decoded.source == ErrorSource.SECU and decoded.generic == GenericError.ACCESS_DENIED)
        ):
            raise S7AuthenticationError(f"Legitimation rejected by PLC (wrong password): return_value=0x{decoded.raw:X}")
    _check_set_variable_response(payload, function)


def _v1_integrity_tail(family: KeyFamily) -> int:
    """Trailing fill bytes of V1 SessionKey substreamed requests: 3 on the S7-1200, 4 on the S7-1500."""
    return 3 if family == KeyFamily.S7_1200 else 4


def _build_v1_get_var_substreamed_payload(
    family: KeyFamily, in_object_id: int, address: int, sequence_number: int, seq_field: int = 1
) -> bytes:
    """Build the family-specific GET_VAR_SUBSTREAMED layout captured on V1 SessionKey sessions.

    S7-1200 captures use the request's sequence number as a fixed-width
    ObjectQualifier, a VLQ request field, and a three-byte fill. S7-1500
    captures use a zero-valued VLQ qualifier, a two-byte request field, and a
    four-byte fill. The IntegrityId is inserted before that fill.
    """
    if family == KeyFamily.S7_1200:
        oq = encode_object_qualifier(key_qualifier=sequence_number, protocol_version=ProtocolVersion.V1)
        payload = struct.pack(">I", in_object_id)
        payload += bytes([0x20, DataType.UDINT])
        payload += encode_uint32_vlq(1)  # field count
        payload += encode_uint32_vlq(address)
        payload += oq
        payload += encode_uint32_vlq(seq_field)
        payload += bytes(3)  # fill
        return payload
    return _build_get_var_substreamed_payload(in_object_id, address, sequence_field=seq_field)


def _v1_legitimation_integrity_tail(family: KeyFamily) -> int:
    """Trailing fill bytes of the legitimation ``SET_VAR_SUBSTREAMED`` request.

    Every key family takes the IntegrityId before a four-byte fill; see
    :func:`_build_v1_legitimation_payload`. ``family`` is kept so callers need
    not change.
    """
    return 4


def _build_v1_legitimation_payload(session_id: int, sequence_number: int, legitimation_blob: bytes, family: KeyFamily) -> bytes:
    """SET_VAR_SUBSTREAMED writing the solved legitimation blob to address 1846.

    One layout for every key family: the item intro without an item-number
    byte, an object qualifier with key qualifier 1, the BLOB, and a four-byte
    trailing fill that the IntegrityId is spliced before. PLCSIM's (family 03,
    captured from HarpoS7) was the first seen. A client that legitimates without
    TLS on a CPU 1512C-1 PN FW V2.9 (key family 00) sends the same layout, and
    the CPU accepts the password with it (#34). So do a CPU 1211C FW V4.5.2
    configured as V4.2 (key family 01) and a CPU 1511-1 PN FW V2.9.9 (key family
    00, no password set). All three refused the layout sent before, which had an
    item-number byte, the sequence number as the key qualifier and a three-byte
    fill, with ReturnValue ``0x8318890001E1FFFE`` (low 16 bits -2).

    ``sequence_number`` and ``family`` no longer change the payload; they are
    kept so callers need not change.
    """
    oq = encode_object_qualifier(key_qualifier=1, protocol_version=ProtocolVersion.V1)
    payload = struct.pack(">I", session_id)
    payload += bytes([0x20, 0x04, 0x01])
    payload += encode_uint32_vlq(LegitimationId.LEGITIMATE)  # 1846
    payload += oq
    payload += bytes([0x00, DataType.BLOB, 0x00])
    payload += encode_uint32_vlq(len(legitimation_blob))
    payload += legitimation_blob
    payload += struct.pack(">I", 0)  # trailing fill (the IntegrityId is spliced before it)
    return payload


def _check_v1_legitimation_response(payload: bytes, raw_payload: Optional[bytes] = None) -> None:
    """Raise when the PLC rejects the legitimation blob.

    ``payload`` has had a leading IntegrityId stripped, but this PLC family may
    send the return value first, so the stripped bytes can start inside it.
    ``raw_payload`` is the response before stripping.

    A composite that names the wrong password (generic SESSION_DELEGITIMATED with
    the delegitimated code; the failure flag can be clear) raises from either position: an
    IntegrityId has 32 bits and the generic category sits above those, so the value
    can only be a return value. A CPU 1512C-1 PN FW V2.9 refuses a wrong password
    with ``0x2605990006A50016`` and accepts the right one with
    ``0x2605800006530019`` (#34).

    Otherwise two readings are checked, in two passes:

    1. Any reading decoding to a negative value is a rejection — an
       IntegrityId never decodes as negative, so a negative is always the
       return value. This is the check ``master`` performs.
    2. Positive codes are only trusted from ``payload``, the return-value
       position: ``raw_payload`` may start with an IntegrityId, which is a
       positive number that could masquerade as any code. In that position
       the delegitimated code means the wrong password, and the level
       outcomes (already legitimized, legitimated to a level) mean success.
       When ``payload`` is empty or does not decode, there is no
       return-value reading at all, so no positive code is interpreted.
    """
    payload_reading: Optional[tuple[int, int]] = None  # (signed_value, raw_value) from payload
    for candidate in (raw_payload, payload):
        if not candidate:
            continue
        try:
            return_value, _ = decode_uint64_vlq(candidate, 0)
        except ValueError:
            continue
        signed = return_value if return_value < (1 << 63) else return_value - (1 << 64)
        if candidate is payload:
            payload_reading = (signed, return_value)
        decoded = ReturnValue.from_int(return_value)
        if (
            decoded.source == ErrorSource.OMS
            and decoded.generic == GenericError.SESSION_DELEGITIMATED
            and decoded.code in _LEGITIMATION_REJECTED
        ):
            raise S7AuthenticationError(
                f"Post-auth legitimation rejected by PLC (wrong password): return_value=0x{return_value:X}"
            )
        if signed < 0:
            # Pass 1: a negative reading is always the return value, in either
            # reading position, and always a rejection.
            low = signed & 0xFFFF
            if (low - 0x10000 if low & 0x8000 else low) in _LEGITIMATION_REJECTED:
                raise S7AuthenticationError(
                    f"Post-auth legitimation rejected by PLC (wrong password): return_value=0x{return_value:X}"
                )
            raise S7ConnectionError(f"Post-auth legitimation rejected by PLC: return_value=0x{return_value:X}")

    if payload_reading is None:
        return

    # Pass 2: positive codes, only from the return-value reading of payload —
    # never from raw_payload, whose first value may be an IntegrityId.
    signed, return_value = payload_reading
    if signed in _LEGITIMATION_REJECTED:
        raise S7AuthenticationError(f"Post-auth legitimation rejected by PLC (wrong password): return_value=0x{return_value:X}")
    if signed in _LEGITIMATION_ACCEPTED:
        logger.debug("Legitimation response accepted (return_value=%d)", signed)


def _build_session_activate_payload(session_id: int, sequence_number: int) -> bytes:
    """SET_VARIABLE writing USINT(5) to address 323, which activates a V1 SessionKey session.

    TIA Portal sends this immediately after the SetupSession key exchange
    succeeds, before any data reads or legitimation. The payload matches frame
    17 of TIAPortalWatchDB7.pcapng from GH-710: the ObjectQualifier's
    KEY_QUALIFIER carries the request's sequence number as a 4-byte uint32, and
    the trailing section is 3 zero bytes (the IntegrityId is spliced before
    them).
    """
    oq = encode_object_qualifier(key_qualifier=sequence_number, protocol_version=ProtocolVersion.V1)

    payload = struct.pack(">I", session_id)
    payload += encode_uint32_vlq(1)  # AddressCount
    payload += encode_uint32_vlq(323)  # address
    payload += bytes([0x00, DataType.USINT])
    payload += encode_uint32_vlq(5)
    payload += oq
    payload += bytes(3)  # trailing zeros (IntegrityId spliced before these)
    return payload


def _renews_session_key(family: Optional[KeyFamily]) -> bool:
    """Whether a legacy session of this key family renews its SessionKey on a timer.

    A CPU 1214C FW V4.2 (key family 01) accepts the SecurityKey write to address
    1830 on an established session (#169). S7-1500 CPUs (key family 00) refused
    it with a fatal SystemEvent, request parsing error (1512C-1 PN FW V2.5,
    1517-3 PN/DP FW V2.9 and V3.0, #184), because its write IntegrityId did not
    follow the session activation's. With that fixed (#248), a CPU 1512SP F-1 PN
    FW V2.6 accepts the renewal, as it does TIA Portal's every 30 minutes. A
    family-00 PLC that still refuses one is not renewed again in this process
    (see ``SessionCore._renewal_refused``). PLCSIM Advanced FW V2.8 (key family
    03) resets the connection, with the SET_VARIABLE layout and with the
    session-setup SET_MULTI_VARIABLES one (#83), so it gets no renewal.
    """
    return family in (KeyFamily.S7_1200, KeyFamily.S7_1500)
