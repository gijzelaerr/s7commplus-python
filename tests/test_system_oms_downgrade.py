"""The legacy-SystemOMS echo that keeps a PLC in the regime the V1 legitimation answers.

Newer firmware reports a high SystemOMS (ServerSessionVersion element 315) and then
rejects the V1 SessionKey legitimation blob, demanding the TLS-only AES exchange. Echoing
a legacy SystemOMS in the session setup keeps it in the legacy regime (issue #353, reported
against a CPU 1214C FW V4.7). These tests pin the rewrite and that it fires only for a
non-TLS SessionKey session that carries a password.
"""

from __future__ import annotations

import pytest

from s7commplus._handshake import LEGACY_SYSTEM_OMS, _downgrade_system_oms_in_session_version
from s7commplus.connection import S7CommPlusConnection
from s7commplus.legitimation import SESSION_VERSION_SYSTEM_OMS_ID, iter_struct_elements
from s7commplus.protocol import DataType
from s7commplus.vlq import decode_uint32_vlq, encode_uint32_vlq

# Reuse the real CPU 1215C FW V4.0 CreateObject capture and its key id.
from .test_s7_1200_v40_session_key import CREATE_OBJECT_REPLY, KEY


def _udint(key: int, value: int) -> bytes:
    return encode_uint32_vlq(key) + bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(value)


def _wstring(key: int, text: bytes) -> bytes:
    return encode_uint32_vlq(key) + bytes([0x00, DataType.WSTRING]) + encode_uint32_vlq(len(text)) + text


def _make_ssv(system_oms: int = 897, *, omit_315: bool = False, nonscalar_315: bool = False) -> bytes:
    """A ServerSessionVersion struct: ``[flags][STRUCT][id][elements][terminator]``."""
    body = bytearray(bytes([0x00, DataType.STRUCT]) + b"\x00\x00\x00\x2a")
    if not omit_315:
        if nonscalar_315:
            # An array-flagged (0x10) element the struct walk cannot size: it must be
            # left verbatim, never rewritten.
            body += (
                encode_uint32_vlq(SESSION_VERSION_SYSTEM_OMS_ID)
                + bytes([0x10, DataType.UDINT, 0x02])
                + encode_uint32_vlq(system_oms)
                + encode_uint32_vlq(system_oms)
            )
        else:
            body += _udint(SESSION_VERSION_SYSTEM_OMS_ID, system_oms)
    body += _udint(316, 384)
    body += _wstring(319, b"1;6ES7 214-1AG40-0XB0 ;V4.7")  # PAOM string
    body += _udint(321, 5)
    body += bytes([0x00])  # struct terminator
    return bytes(body)


def _udints(ssv: bytes) -> dict[int, int]:
    out: dict[int, int] = {}
    for e in iter_struct_elements(ssv):
        if not e.flags & 0x10 and e.datatype == DataType.UDINT:
            out[e.key] = decode_uint32_vlq(ssv, e.value_start)[0]
    return out


def test_downgrades_a_high_system_oms_and_leaves_every_other_element() -> None:
    before = _make_ssv(897)
    after = _downgrade_system_oms_in_session_version(before)

    assert _udints(after)[SESSION_VERSION_SYSTEM_OMS_ID] == LEGACY_SYSTEM_OMS
    # Only element 315 changed; the neighbours and the PAOM string are untouched.
    assert _udints(before) | {SESSION_VERSION_SYSTEM_OMS_ID: LEGACY_SYSTEM_OMS} == _udints(after)
    assert _wstring(319, b"1;6ES7 214-1AG40-0XB0 ;V4.7") in after


@pytest.mark.parametrize("value", [LEGACY_SYSTEM_OMS, 384, 0])
def test_leaves_a_system_oms_already_at_or_below_the_legacy_value(value: int) -> None:
    ssv = _make_ssv(value)
    assert _downgrade_system_oms_in_session_version(ssv) == ssv


def test_is_a_no_op_when_element_315_is_absent() -> None:
    ssv = _make_ssv(omit_315=True)
    assert _downgrade_system_oms_in_session_version(ssv) == ssv


def test_leaves_a_non_scalar_element_315_verbatim() -> None:
    ssv = _make_ssv(897, nonscalar_315=True)
    assert _downgrade_system_oms_in_session_version(ssv) == ssv


def test_a_value_that_is_not_a_struct_is_returned_unchanged() -> None:
    assert _downgrade_system_oms_in_session_version(b"\x00\x04\x00\x00\x03\x81") == b"\x00\x04\x00\x00\x03\x81"


def _v40_sessionkey_connection() -> S7CommPlusConnection:
    conn = S7CommPlusConnection("plc")
    conn._apply_create_object_reply(CREATE_OBJECT_REPLY)
    conn._session_key_fingerprint_override = KEY
    return conn


def _element_315(ssv_value: int) -> bytes:
    return encode_uint32_vlq(SESSION_VERSION_SYSTEM_OMS_ID) + bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(ssv_value)


def _setup_frame(conn: S7CommPlusConnection, password: str) -> bytes:
    encoded = conn._encode_session_setup(password)
    assert encoded is not None
    return encoded[0].frame


def test_session_setup_downgrades_only_with_a_password_on_a_non_tls_sessionkey_session() -> None:
    high = _element_315(897)
    legacy = _element_315(LEGACY_SYSTEM_OMS)

    conn = _v40_sessionkey_connection()
    conn._server_session_version = _make_ssv(897)

    # With a password: the echoed SystemOMS is lowered to the legacy value.
    with_password = _setup_frame(conn, "secret")
    assert legacy in with_password and high not in with_password

    # Without a password: the PLC's value is echoed verbatim (no behavioural change).
    without_password = _setup_frame(conn, "")
    assert high in without_password and legacy not in without_password


def test_session_setup_does_not_downgrade_over_tls() -> None:
    conn = _v40_sessionkey_connection()
    conn._server_session_version = _make_ssv(897)
    conn._tls_active = True

    frame = _setup_frame(conn, "secret")
    assert _element_315(897) in frame and _element_315(LEGACY_SYSTEM_OMS) not in frame
