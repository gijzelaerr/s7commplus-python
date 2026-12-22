"""The SessionKey setup of a CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0, which advertises no key id (#299).

The CreateObject reply and the fixed parts of the SessionSetup come from a capture of TIA Portal V21
online with that CPU. The CPU answered this client's first V3 frame only when the key inside the
SecurityKey blob signed it.
"""

import hashlib
import hmac
from typing import Union
from unittest.mock import patch

import pytest

from s7commplus.async_connection import S7CommPlusAsyncConnection
from s7commplus.connection import S7CommPlusConnection
from s7commplus.protocol import FunctionCode, LegitimationId
from s7commplus.v1_session_key.keys import KeyFamily
from s7commplus.v1_session_key.key_derivation import derive_session_key
from s7commplus.v1_session_key.utils import derive_key_id
from s7commplus.vlq import decode_uint64_vlq

AnyConnection = Union[S7CommPlusConnection, S7CommPlusAsyncConnection]

KEY = "01:BD426B091F08731A"
CREATE_OBJECT_REPLY = bytes.fromhex(
    "720100b532000004ca0000000236000287518709a100000120821f0000a38169001500a3822b00048280808000a3822d0015104f4d53502e"
    "52454c2e363035382e3130a3822f1002140b44a835cbb2f75e26f8d6d4f7d85029e30c0a47a3823200170000013a823b00048300823c0004"
    "8300823d00048480c100823e00048480c100823f00151b313b36455337203231352d31484734302d30584230203b56342e30824000150632"
    "3b3130373382410003000300a20000000072010000"
)
# TIA Portal's SessionSetup up to the symmetric key id, without the sequence number, and its end
TIA_KEY_HEADER = bytes.fromhex(
    "000003d134000003d102028e268232010017000007088e090004008e0a0002008e0b0017000007218e220005ded0cdb0c8fc90f31a8e2300"
    "0482108e24000400008e0c0017000007218e220005"
)
TIA_END = bytes.fromhex("8241000300030000000004e88969001200000000896a001300896b000400000000000072020000")


@pytest.fixture(params=[lambda: S7CommPlusConnection("plc"), S7CommPlusAsyncConnection], ids=["sync", "async"])
def connection(request: pytest.FixtureRequest) -> AnyConnection:
    conn: AnyConnection = request.param()
    conn._apply_create_object_reply(CREATE_OBJECT_REPLY)
    conn._session_key_fingerprint_override = KEY
    return conn


def _setup(conn: AnyConnection) -> tuple[bytes, bytes, bytes, bytes]:
    """The SessionSetup frame, its symmetric key id, its blob and the session key."""
    encoded = conn._encode_session_setup()
    assert encoded is not None and encoded[1] is not None
    frame, (blob, session_key) = encoded[0].frame, encoded[1]
    start = frame.index(TIA_KEY_HEADER) + len(TIA_KEY_HEADER)
    return frame, decode_uint64_vlq(frame, start)[0].to_bytes(8, "little"), blob, session_key


def test_setup_matches_tia_portal(connection: AnyConnection) -> None:
    frame, announced_id, blob, _ = _setup(connection)

    assert announced_id == blob[16:24]
    assert frame.endswith(TIA_END)


def test_the_key_in_the_blob_signs_the_first_frame(connection: AnyConnection) -> None:
    _, _, blob, session_key = _setup(connection)
    assert derive_key_id(session_key) == blob[16:24]

    connection._session_key = session_key
    frame = connection._encode_request(FunctionCode.GET_VAR_SUBSTREAMED, bytes(8), 4).frame

    request = frame[4 + 33 : -4]
    assert frame[:2] == b"\x72\x03"
    assert frame[5 : 4 + 33] == hmac.new(session_key, request, hashlib.sha256).digest()


def test_an_advertised_key_still_signs_with_the_derived_key(connection: AnyConnection) -> None:
    """An S7-1200 on FW V4.2 advertises its key and keeps the request it was tested with."""
    connection._public_key_fingerprint = KEY
    key2 = bytes(range(24))

    with patch("s7commplus.v1_session_key.real_plc.authenticator.RealPlcAuthenticator.extract_key2", return_value=key2):
        frame, announced_id, blob, session_key = _setup(connection)

    assert connection._session_challenge is not None
    assert session_key == derive_session_key(key2, connection._session_challenge)
    assert announced_id == derive_key_id(session_key) != blob[16:24]
    assert not frame.endswith(TIA_END)


@pytest.mark.parametrize("advertised", [False, True])
def test_renewal_uses_the_same_rule(connection: AnyConnection, advertised: bool) -> None:
    _setup(connection)
    connection._public_key_fingerprint = KEY if advertised else None
    connection._session_key = bytes(24)
    assert connection._v1_session_key_family == KeyFamily.S7_1200
    reply = bytes.fromhex("00001002") + bytes([20]) + bytes(range(20)) + bytes(4)

    payload, new_key = connection._renewal_request(reply)

    assert LegitimationId.SESSION_SETUP_LEGITIMATION == 1830
    blob_start = payload.index(bytes.fromhex("addee1fe"))
    assert (derive_key_id(new_key) == payload[blob_start + 16 : blob_start + 24]) is not advertised
