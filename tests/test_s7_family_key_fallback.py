"""Fresh-session orchestration for legacy family-only key identifiers."""

from unittest.mock import MagicMock, patch

import pytest

from s7commplus.error import S7ConnectionError
from s7commplus.client import S7CommPlusClient, _LEGACY_KEY_CACHE
from s7commplus.connection import FamilyOnlyFingerprintError, S7CommPlusConnection, SessionKeyCandidateRejectedError
from s7commplus.protocol import DataType, ProtocolVersion
from s7commplus.v1_session_key import KeyFamily, get_public_key


@pytest.fixture(autouse=True)
def clear_key_cache() -> None:
    _LEGACY_KEY_CACHE.clear()


def _connection_factory(connect_effects):  # type: ignore[no-untyped-def]
    instances: list[MagicMock] = []

    def factory(*_args, **_kwargs):  # type: ignore[no-untyped-def]
        connection = MagicMock(tls_active=False)
        connection.connect.side_effect = connect_effects
        instances.append(connection)
        return connection

    return factory, instances


def test_complete_fingerprint_path_does_not_probe() -> None:
    factory, instances = _connection_factory(None)
    with patch("s7commplus.client.S7CommPlusConnection", side_effect=factory):
        S7CommPlusClient().connect("plc")

    assert len(instances) == 1
    assert instances[0].connect.call_args.kwargs["_session_key_fingerprint"] is None


def test_family_only_identifier_tries_same_family_candidates_on_fresh_sessions() -> None:
    attempts: list[str | None] = []

    def connect_effect(**kwargs):  # type: ignore[no-untyped-def]
        fingerprint = kwargs["_session_key_fingerprint"]
        attempts.append(fingerprint)
        if fingerprint is None:
            raise FamilyOnlyFingerprintError(KeyFamily.S7_1200)
        if fingerprint != "01:GOOD":
            raise SessionKeyCandidateRejectedError("rejected")

    factory, instances = _connection_factory(connect_effect)
    with (
        patch("s7commplus.client.S7CommPlusConnection", side_effect=factory),
        patch("s7commplus.v1_session_key.keys.fingerprints_for_family", return_value=("01:BAD", "01:GOOD")),
    ):
        S7CommPlusClient().connect("plc")

    assert attempts == [None, "01:BAD", "01:GOOD"]
    assert len(instances) == 3
    assert _LEGACY_KEY_CACHE[("plc", 102)] == "01:GOOD"


def test_cached_success_is_used_on_the_first_session() -> None:
    _LEGACY_KEY_CACHE[("plc", 102)] = "01:CACHED"
    attempts: list[str | None] = []

    def connect_effect(**kwargs):  # type: ignore[no-untyped-def]
        attempts.append(kwargs["_session_key_fingerprint"])

    factory, instances = _connection_factory(connect_effect)
    with patch("s7commplus.client.S7CommPlusConnection", side_effect=factory):
        S7CommPlusClient().connect("plc")

    assert attempts == ["01:CACHED"]
    assert len(instances) == 1


def test_disabled_fallback_fails_without_probing() -> None:
    def connect_effect(**_kwargs):  # type: ignore[no-untyped-def]
        raise FamilyOnlyFingerprintError(KeyFamily.S7_1500)

    factory, instances = _connection_factory(connect_effect)
    with (
        patch("s7commplus.client.S7CommPlusConnection", side_effect=factory),
        patch("s7commplus.v1_session_key.keys.fingerprints_for_family") as candidates,
        pytest.raises(S7ConnectionError, match="fallback is disabled"),
    ):
        S7CommPlusClient().connect("plc", allow_legacy_key_fallback=False)

    assert len(instances) == 1
    candidates.assert_not_called()


def test_exhausted_candidates_fail_clearly_and_each_uses_a_fresh_session() -> None:
    def connect_effect(**kwargs):  # type: ignore[no-untyped-def]
        if kwargs["_session_key_fingerprint"] is None:
            raise FamilyOnlyFingerprintError(KeyFamily.S7_1200)
        raise SessionKeyCandidateRejectedError("rejected")

    factory, instances = _connection_factory(connect_effect)
    with (
        patch("s7commplus.client.S7CommPlusConnection", side_effect=factory),
        patch("s7commplus.v1_session_key.keys.fingerprints_for_family", return_value=("01:A", "01:B")),
        pytest.raises(S7ConnectionError, match="rejected all 2"),
    ):
        S7CommPlusClient().connect("plc")

    assert len(instances) == 3
    assert all(connection.connect.call_count == 1 for connection in instances)


def test_low_level_connection_reports_family_before_setup() -> None:
    connection = S7CommPlusConnection("plc")
    connection._iso_conn.connect = MagicMock()
    connection._iso_conn.disconnect = MagicMock()
    connection._init_ssl = MagicMock()

    def create_session() -> None:
        connection._protocol_version = ProtocolVersion.V1
        connection._session_id = 7
        connection._server_session_version = bytes([0, DataType.UDINT, 1])
        connection._public_key_fingerprint = "01"

    connection._create_session = MagicMock(side_effect=create_session)
    connection._setup_session = MagicMock(return_value=True)

    with pytest.raises(FamilyOnlyFingerprintError) as error:
        connection.connect()

    assert error.value.family is KeyFamily.S7_1200
    connection._setup_session.assert_not_called()


def test_low_level_connection_rejects_unknown_family_clearly() -> None:
    connection = S7CommPlusConnection("plc")
    connection._iso_conn.connect = MagicMock()
    connection._iso_conn.disconnect = MagicMock()
    connection._init_ssl = MagicMock()

    def create_session() -> None:
        connection._protocol_version = ProtocolVersion.V1
        connection._session_id = 7
        connection._server_session_version = bytes([0, DataType.UDINT, 1])
        connection._public_key_fingerprint = "02"

    connection._create_session = MagicMock(side_effect=create_session)
    connection._setup_session = MagicMock(return_value=True)

    with pytest.raises(S7ConnectionError, match="Unsupported public-key family 0x02"):
        connection.connect()

    connection._setup_session.assert_not_called()


def test_explicit_candidate_selects_its_public_key() -> None:
    connection = S7CommPlusConnection("plc")
    connection._protocol_version = ProtocolVersion.V1
    connection._public_key_fingerprint = "01"
    connection._session_key_fingerprint_override = "01:BD426B091F08731A"
    connection._session_challenge = bytes(range(20))
    generated = (bytes(180), bytes(24))

    with patch("s7commplus.v1_session_key.handshake.authenticate_real_plc", return_value=generated) as authenticate:
        assert connection._try_session_key_auth() == generated

    assert authenticate.call_args.args[1] == get_public_key("01:BD426B091F08731A")
    assert authenticate.call_args.args[2] is KeyFamily.S7_1200


def test_setup_disconnect_rejects_candidate_and_cleans_session() -> None:
    connection = S7CommPlusConnection("plc")
    connection._iso_conn.connect = MagicMock()
    connection._iso_conn.disconnect = MagicMock()
    connection._init_ssl = MagicMock()

    def create_session() -> None:
        connection._protocol_version = ProtocolVersion.V1
        connection._session_id = 7
        connection._server_session_version = bytes([0, DataType.UDINT, 1])
        connection._public_key_fingerprint = "01"

    connection._create_session = MagicMock(side_effect=create_session)
    connection._setup_session = MagicMock(side_effect=OSError("reset by PLC"))

    with pytest.raises(SessionKeyCandidateRejectedError, match="BD426B091F08731A") as error:
        connection.connect(_session_key_fingerprint="01:BD426B091F08731A")

    assert isinstance(error.value.__cause__, OSError)
    assert not connection.connected
    assert connection.session_id == 0


def test_complete_fingerprint_ignores_fallback_override() -> None:
    connection = S7CommPlusConnection("plc")
    connection._iso_conn.connect = MagicMock()
    connection._iso_conn.disconnect = MagicMock()
    connection._init_ssl = MagicMock()

    def create_session() -> None:
        connection._protocol_version = ProtocolVersion.V1
        connection._session_id = 7
        connection._server_session_version = bytes([0, DataType.UDINT, 1])
        connection._public_key_fingerprint = "01:BD426B091F08731A"

    connection._create_session = MagicMock(side_effect=create_session)
    connection._setup_session = MagicMock(return_value=True)
    connection._get_effective_protection_level = MagicMock(return_value=None)

    connection.connect(_session_key_fingerprint="01:A95850575DF7B3DE")

    assert connection.connected
    assert connection._session_key_fingerprint_override is None


def _version(device: bytes) -> bytes:
    """A ServerSessionVersion struct whose device string is ``device``."""
    return bytes.fromhex("170000013a823f0015") + bytes([len(device)]) + device + b"\x00"


S7_1500_V18 = _version(b"1;6ES7 512-1SK01-0AB0;V1.8")
S7_1200_V40 = _version(b"1;6ES7 215-1HG40-0XB0 ;V4.0")


def _unadvertised_connection(version: bytes, challenge: bytes | None = bytes(20)) -> S7CommPlusConnection:
    connection = S7CommPlusConnection("plc")
    connection._iso_conn.connect = MagicMock()
    connection._iso_conn.disconnect = MagicMock()

    def create_session() -> None:
        connection._protocol_version = ProtocolVersion.V1
        connection._session_id = 0x3D7
        connection._server_session_version = version
        connection._session_challenge = challenge

    connection._create_session = MagicMock(side_effect=create_session)
    connection._setup_session = MagicMock(return_value=True)
    connection._get_effective_protection_level = MagicMock(return_value=None)
    return connection


def test_s7_1500_without_a_key_id_probes_family_00() -> None:
    """A CPU 1512SP F-1 PN on FW V1.8.4 sends a challenge but no key id; TIA uses the family-00 key."""
    connection = _unadvertised_connection(S7_1500_V18)

    with pytest.raises(FamilyOnlyFingerprintError) as error:
        connection.connect()

    assert error.value.family == KeyFamily.S7_1500
    connection._setup_session.assert_not_called()


@pytest.mark.parametrize(
    "version, challenge",
    [
        (S7_1200_V40, None),
        (S7_1500_V18, None),  # no challenge: a plain V1 session
    ],
)
def test_other_sessions_without_a_key_id_do_not_probe(version: bytes, challenge: bytes | None) -> None:
    connection = _unadvertised_connection(version, challenge)
    connection._session_activate = MagicMock()

    connection.connect()

    connection._setup_session.assert_called_once()


def test_s7_1200_without_a_key_id_probes_family_01() -> None:
    """A CPU 1215C on FW V4.0 sends a challenge but no key id; TIA uses a family-01 key (#299)."""
    connection = _unadvertised_connection(S7_1200_V40)

    with pytest.raises(FamilyOnlyFingerprintError) as error:
        connection.connect()

    assert error.value.family == KeyFamily.S7_1200
    connection._setup_session.assert_not_called()


def test_tls_session_without_a_key_id_does_not_probe() -> None:
    connection = S7CommPlusConnection("plc")
    connection._tls_active = True
    connection._server_session_version = S7_1500_V18
    connection._session_challenge = bytes(20)
    assert connection._unadvertised_key_family() is None


def test_async_connection_shares_the_unadvertised_key_rule() -> None:
    from s7commplus.async_connection import S7CommPlusAsyncConnection

    for connection in (S7CommPlusConnection("plc"), S7CommPlusAsyncConnection()):
        connection._server_session_version = S7_1500_V18
        connection._session_challenge = bytes(20)
        assert connection._unadvertised_key_family() == KeyFamily.S7_1500
        connection._public_key_fingerprint = "00:181B7B0847D11694"
        assert connection._unadvertised_key_family() is None


def test_candidate_is_used_when_the_plc_advertises_no_key() -> None:
    connection = S7CommPlusConnection("plc")
    connection._protocol_version = ProtocolVersion.V1
    connection._session_key_fingerprint_override = "00:181B7B0847D11694"
    connection._session_challenge = bytes(range(20))
    generated = (bytes(180), bytes(24))

    with patch("s7commplus.v1_session_key.handshake.authenticate_real_plc", return_value=generated) as authenticate:
        assert connection._try_session_key_auth() == generated

    assert authenticate.call_args.args[1] == get_public_key("00:181B7B0847D11694")
    assert authenticate.call_args.args[2] is KeyFamily.S7_1500
