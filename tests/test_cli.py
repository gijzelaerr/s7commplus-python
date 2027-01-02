"""Command-line interface tests."""

from __future__ import annotations

import argparse
import datetime
import io
import json
import logging
import os
import ssl
import struct
import subprocess
import sys
import time
from collections.abc import Generator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from s7commplus.catalog import SymbolCatalog, SymbolicTag, TagResult
from s7commplus.cpu_usage import CycleTime, MemoryArea, MemoryUsage
from s7commplus.error import S7ReturnValueError
from s7commplus.cli import COMMANDS, browse, build_parser, clock, db_read, db_write, info, main, read, state, write
from s7commplus.devices import parse_device_string
from s7commplus.identification import PlcIdentification
from s7commplus.cli._common import add_command, json_safe, parse_hex
from s7commplus.client import S7CommPlusClient
from s7commplus.protocol import ProtocolVersion
from s7commplus.server import S7CommPlusServer
from tests.conftest import get_free_tcp_port
from tests.test_s7_tls import _generate_self_signed_cert

_BROWSE_ITEM = {
    "name": "DB1.Motor.Speed",
    "access_sequence": "8A0E0001.A.2",
    "data_type": "REAL",
    "symbol_crc": 0,
    "array_dimensions": (),
    "string_length": 0,
    "opt_address": 0,
    "opt_bitoffset": 0,
    "nonopt_address": 0,
    "nonopt_bitoffset": 0,
}

_SECRET = "s3cret-Pa55"


class _FakeClient:
    """A Client stand-in covering the surface the CLI uses."""

    def __init__(self) -> None:
        self.writes: dict[str, bytes] = {}
        self.db_writes: list[tuple[int, int, bytes]] = []
        self.connected = False
        self.connect_kwargs: dict[str, Any] = {}
        self.real_value = 1.5
        self.plc_time = datetime.datetime(2026, 12, 1, 11, 0, tzinfo=datetime.timezone.utc)

    def connect(self, *args: Any, **kwargs: Any) -> None:
        self.connected = True
        self.connect_kwargs = kwargs

    def __enter__(self) -> "_FakeClient":
        return self

    def __exit__(self, *args: Any) -> bool:
        self.connected = False
        return False

    def browse(self) -> list[dict[str, Any]]:
        return [dict(_BROWSE_ITEM)]

    def read_tags(self, names: list[str]) -> list[TagResult]:
        tag = SymbolicTag.from_browse(dict(_BROWSE_ITEM))
        return [TagResult(tag=tag, value=struct.pack(">f", self.real_value)) for _ in names]

    def write_tag(self, name: str, data: bytes) -> None:
        self.writes[name] = data

    def db_read(self, db: int, start: int, size: int) -> bytes:
        return bytes.fromhex("0102030405060708")[:size]

    def db_write(self, db: int, start: int, data: bytes) -> None:
        self.db_writes.append((db, start, data))

    def get_cpu_state(self) -> str:
        return "RUN"

    def read_identification(self) -> PlcIdentification:
        return PlcIdentification(
            order_number="6ES7 512-1SK01-0AB0",
            serial_number="S C-ABC123456789",
            hardware_revision=3,
            firmware="V1.8.4",
            plant_designation="Line 1",
            location="Hall 2",
            installation_date="2026-11-26 12:31",
            additional_information="",
            module_name="PLC_1",
        )

    def get_cycle_time(self) -> CycleTime:
        return CycleTime(current=1.924, longest=6.545)

    def get_memory_usage(self) -> MemoryUsage:
        return MemoryUsage(work=MemoryArea(102400, 16923))

    def get_plc_time(self) -> datetime.datetime:
        return self.plc_time

    def set_plc_time(self, value: datetime.datetime) -> None:
        self.plc_time = value

    def peer_certificate_fingerprint(self) -> bytes:
        return bytes.fromhex("ab" * 32)

    device_info = parse_device_string("1;6ES7 512-1SK01-0AB0;V1.8")
    protocol_version = 1
    tls_active = False
    session_key_fingerprint = "00:181B7B0847D11694"
    protection_level = 1
    session_oms_version = (192, 2)


@pytest.fixture()
def fake_client(monkeypatch: pytest.MonkeyPatch) -> _FakeClient:
    client = _FakeClient()
    monkeypatch.setattr("s7commplus.cli._common.Client", lambda: client)
    monkeypatch.delenv("S7COMMPLUS_PASSWORD", raising=False)
    monkeypatch.delenv("S7COMMPLUS_USERNAME", raising=False)
    return client


@pytest.fixture()
def emulator() -> Generator[tuple[S7CommPlusServer, int], None, None]:
    srv = S7CommPlusServer()
    srv.register_raw_db(1, bytearray(16))
    srv.start(port=0)
    port = srv.port
    time.sleep(0.1)
    yield srv, port
    srv.stop()


@pytest.fixture()
def tls_emulator() -> Generator[tuple[int, str], None, None]:
    """A V2 TLS emulator on a free port, with its self-signed certificate."""
    cert_path, key_path = _generate_self_signed_cert()
    srv = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    srv.register_raw_db(1, bytearray(16))
    srv.start(port=0, use_tls=True, tls_cert=cert_path, tls_key=key_path)
    port = srv.port
    time.sleep(0.1)
    yield port, cert_path
    srv.stop()
    os.unlink(cert_path)
    os.unlink(key_path)


def _exit_code(argv: list[str]) -> Any:
    """Run main() where argparse is expected to reject argv; return its exit code."""
    with pytest.raises(SystemExit) as exc_info:
        main(argv)
    return exc_info.value.code


def _strict_json(text: str) -> Any:
    """json.loads that refuses the NaN/Infinity extensions Python accepts by default."""

    def refuse(constant: str) -> None:
        raise ValueError(f"not valid JSON: {constant}")

    return json.loads(text, parse_constant=refuse)


def test_parse_hex_accepts_common_separators() -> None:
    assert parse_hex("01 02 03") == b"\x01\x02\x03"
    assert parse_hex("010203") == b"\x01\x02\x03"
    assert parse_hex("0x01,0x02,0x03") == b"\x01\x02\x03"
    assert parse_hex("01:02-03") == b"\x01\x02\x03"


def test_parse_hex_rejects_garbage() -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        parse_hex("zz")


# Each command module with the shortest valid arguments for it, apart from --host.
_COMMAND_ARGV: list[tuple[Any, list[str]]] = [
    (browse, ["browse"]),
    (read, ["read", "DB1.x"]),
    (write, ["write", "DB1.x", "--int", "1"]),
    (db_read, ["db-read", "1", "0", "4"]),
    (db_write, ["db-write", "1", "0", "--hex", "00"]),
    (state, ["state"]),
    (info, ["info"]),
    (clock, ["time"]),
]


@pytest.mark.parametrize(("module", "argv"), _COMMAND_ARGV)
def test_every_command_that_connects_requires_a_host(module: Any, argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert _exit_code(argv) == 2
    assert "the following arguments are required: --host" in capsys.readouterr().err


def test_the_top_level_parser_has_no_connection_options() -> None:
    options = {option for action in build_parser()._actions for option in action.option_strings}
    assert not options & {"--host", "--port", "--tls", "--password", "--ask-password"}
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--host", "plc", "state"])  # it goes after the command


def _register_offline(subparsers: Any) -> None:
    """A throwaway command that talks to no PLC, as a server or discover command would."""
    parser = add_command(subparsers, "offline", "a command without a PLC")
    parser.add_argument("--count", type=int, default=1)
    parser.set_defaults(handler=lambda args: 0)


def test_a_command_can_leave_out_the_connection_options() -> None:
    parser = argparse.ArgumentParser(prog="test")
    subparsers = parser.add_subparsers(dest="command")
    _register_offline(subparsers)
    args = parser.parse_args(["offline"])
    for option in ("host", "port", "tls", "tls_ca", "password", "ask_password"):
        assert not hasattr(args, option)
    help_text = subparsers.choices["offline"].format_help()
    assert "--host" not in help_text
    assert "connection:" not in help_text
    assert "S7COMMPLUS_PASSWORD" not in help_text  # no password section either
    assert "exit status:" in help_text


def test_main_runs_a_command_without_connection_options(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[argparse.Namespace] = []

    def register(subparsers: Any) -> None:
        parser = add_command(subparsers, "offline", "a command without a PLC")

        def run(args: argparse.Namespace) -> int:
            seen.append(args)
            return 0

        parser.set_defaults(handler=run)

    def no_prompt(prompt: str = "Password: ", stream: Any = None) -> str:
        raise AssertionError("a command without connection options must not ask for a password")

    monkeypatch.setattr("s7commplus.cli.COMMANDS", (*COMMANDS, SimpleNamespace(register=register)))
    monkeypatch.setattr("s7commplus.cli._common.getpass.getpass", no_prompt)
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", _SECRET)
    assert main(["offline"]) == 0
    assert len(seen) == 1
    assert not hasattr(seen[0], "host")
    assert not hasattr(seen[0], "password")
    assert not fake_client.connected
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


def test_write_requires_a_value() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["write", "--host", "plc", "DB1.x"])


def test_parser_defaults() -> None:
    args = build_parser().parse_args(["browse", "--host", "plc"])
    assert args.command == "browse"
    assert args.host == "plc"
    assert args.port == 102
    assert args.tls is False
    assert args.password is None
    assert args.ask_password is False
    assert args.handler is browse.run


def test_commands_lists_the_command_modules_in_help_order() -> None:
    assert COMMANDS == (info, browse, read, write, db_read, db_write, state, clock)


@pytest.mark.parametrize(("module", "argv"), _COMMAND_ARGV)
def test_register_adds_the_command_and_its_handler(module: Any, argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="test")
    subparsers = parser.add_subparsers(dest="command")
    module.register(subparsers)
    assert list(subparsers.choices) == [argv[0]]
    args = parser.parse_args([*argv, "--host", "plc"])
    assert args.command == argv[0]
    assert args.handler is module.run


def test_runs_as_python_m_s7commplus_cli() -> None:
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "s7commplus.cli", "--help"], cwd=root, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("usage: s7commplus ")


def test_pin_is_an_alias_for_tls_cert_fingerprint() -> None:
    pin = "AB:" * 31 + "AB"  # passed on as given; the client ignores the separators
    args = build_parser().parse_args(["state", "--host", "plc", "--pin", pin])
    assert args.tls_cert_fingerprint == pin


@pytest.mark.parametrize("pin", ["aabb", "ab" * 31, "zz" * 32, "ab" * 33])
def test_cli_malformed_pin_is_a_usage_error(fake_client: _FakeClient, pin: str, capsys: pytest.CaptureFixture[str]) -> None:
    # The client refuses it too, with a ValueError; the CLI checks it before connecting.
    assert _exit_code(["state", "--host", "plc", "--pin", pin]) == 2
    assert "argument --tls-cert-fingerprint/--pin: certificate fingerprint" in capsys.readouterr().err
    assert not fake_client.connected


def test_cli_connects_as_hmi_by_default(fake_client: _FakeClient) -> None:
    assert main(["state", "--host", "plc"]) == 0
    assert fake_client.connect_kwargs["connection_type"] is None


@pytest.mark.parametrize("given, expected", [("es", "es"), ("ES", "es"), ("pg", "pg"), ("hmi", "hmi")])
def test_cli_passes_the_connection_type(fake_client: _FakeClient, given: str, expected: str) -> None:
    assert main(["state", "--host", "plc", "--connection-type", given]) == 0
    assert fake_client.connect_kwargs["connection_type"] == expected


def test_cli_unknown_connection_type_is_a_usage_error(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert _exit_code(["state", "--host", "plc", "--connection-type", "op"]) == 2
    assert "argument --connection-type: invalid choice: 'op'" in capsys.readouterr().err
    assert not fake_client.connected


def test_cli_connection_type_reaches_the_emulator(emulator: tuple[S7CommPlusServer, int]) -> None:
    _, port = emulator
    assert main(["db-read", "--host", "127.0.0.1", "--port", str(port), "--connection-type", "es", "1", "0", "4"]) == 0


def test_cli_prints_the_fingerprint_when_tls(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["state", "--host", "plc", "--tls-insecure"]) == 0
    assert "ab" * 32 in capsys.readouterr().err


def test_help_documents_exit_status_and_password_sources() -> None:
    top = build_parser().format_help()
    assert "exit status:" in top
    for code in ("0", "1", "2", "130"):
        assert f"\n  {code} " in top
    assert "S7COMMPLUS_PASSWORD" in top


def test_subcommand_help_carries_the_epilog(capsys: pytest.CaptureFixture[str]) -> None:
    assert _exit_code(["read", "--help"]) == 0
    out = capsys.readouterr().out
    assert "exit status:" in out
    assert "--ask-password" in out
    assert "implied by" in out


def test_help_warns_that_debug_output_holds_the_frames() -> None:
    top = " ".join(build_parser().format_help().split())
    assert "-v, --verbose" in top
    assert "-vv also logs every protocol frame in hex (DEBUG)" in top
    assert "review it before you share it" in top


def _connect_and_log(client: _FakeClient) -> Any:
    """A connect() for the fake client that logs like the library does."""

    def connect(*args: Any, **kwargs: Any) -> None:
        client.connected = True
        client.connect_kwargs = kwargs
        log = logging.getLogger("s7commplus.connection")
        log.info("session created")
        log.debug("frame 72 03 00")

    return connect


@pytest.mark.parametrize(
    ("flags", "info", "debug"),
    [
        ([], False, False),
        (["-v"], True, False),
        (["--verbose"], True, False),
        (["-vv"], True, True),
        (["-v", "--verbose"], True, True),
    ],
)
def test_verbose_turns_on_library_logging(
    fake_client: _FakeClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flags: list[str],
    info: bool,
    debug: bool,
) -> None:
    monkeypatch.setattr(fake_client, "connect", _connect_and_log(fake_client))
    assert main([*flags, "state", "--host", "plc"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "RUN\n"  # logging goes to stderr only
    assert ("INFO s7commplus.connection: session created" in captured.err) is info
    assert ("DEBUG s7commplus.connection: frame 72 03 00" in captured.err) is debug


def test_verbose_shows_no_debug_when_a_module_logger_is_set_to_debug(
    fake_client: _FakeClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    # tests/test_s7_e2e.py sets s7commplus.connection to DEBUG when it is
    # imported, and an application may do the same; -v must still mean INFO.
    caplog.set_level(logging.DEBUG, logger="s7commplus.connection")
    monkeypatch.setattr(fake_client, "connect", _connect_and_log(fake_client))
    assert main(["-v", "state", "--host", "plc"]) == 0
    err = capsys.readouterr().err
    assert "INFO s7commplus.connection: session created" in err
    assert "frame 72 03 00" not in err


@pytest.mark.parametrize("fails", [False, True])
def test_verbose_leaves_no_logging_configuration_behind(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(fake_client, "connect", refuse if fails else _connect_and_log(fake_client))
    logger = logging.getLogger("s7commplus")
    level, handlers = logger.level, list(logger.handlers)
    assert main(["-vv", "state", "--host", "plc"]) == (1 if fails else 0)
    assert logger.level == level
    assert logger.handlers == handlers


def test_cli_browse(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["browse", "--host", "plc"]) == 0
    out = capsys.readouterr().out
    assert "DB1.Motor.Speed" in out
    assert "REAL" in out


def test_cli_browse_survives_a_name_the_output_encoding_cannot_show(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # PLCSIM's test project has a DB name with U+009F, which cp1252 (redirected
    # output on Windows) cannot encode; browse used to stop there with exit code 2.
    item = dict(_BROWSE_ITEM, name="DB3 odd\x9fname.x")
    monkeypatch.setattr(fake_client, "browse", lambda: [item])
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252"))
    assert main(["browse", "--host", "plc"]) == 0
    sys.stdout.flush()
    assert raw.getvalue().decode("cp1252").startswith("DB3 odd\\x9fname.x\tREAL\t")


def test_cli_browse_json(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["browse", "--host", "plc", "--json"]) == 0
    payload = _strict_json(capsys.readouterr().out)
    assert payload[0]["name"] == "DB1.Motor.Speed"
    assert payload[0]["array_dimensions"] == []


def test_cli_browse_json_converts_entries_like_read(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    item = dict(_BROWSE_ITEM, raw=b"\x01\xff", scale=float("nan"))
    monkeypatch.setattr(fake_client, "browse", lambda: [item])
    assert main(["browse", "--host", "plc", "--json"]) == 0
    payload = _strict_json(capsys.readouterr().out)
    assert payload[0]["raw"] == "01ff"
    assert payload[0]["scale"] is None


def test_cli_read_decodes_a_scalar(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["read", "--host", "plc", "DB1.Motor.Speed"]) == 0
    assert "DB1.Motor.Speed = 1.5" in capsys.readouterr().out


def test_cli_read_json(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["read", "--host", "plc", "DB1.Motor.Speed", "--json"]) == 0
    payload = _strict_json(capsys.readouterr().out)
    assert payload == [{"name": "DB1.Motor.Speed", "value": 1.5, "error": None}]


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_cli_read_json_emits_null_for_a_real_json_cannot_hold(
    fake_client: _FakeClient, value: float, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_client.real_value = value
    assert main(["read", "--host", "plc", "DB1.Motor.Speed", "--json"]) == 0
    payload = _strict_json(capsys.readouterr().out)
    assert payload == [{"name": "DB1.Motor.Speed", "value": None, "error": None}]


@pytest.mark.parametrize(
    ("flag", "value", "expected"),
    [
        ("--hex", "0102", b"\x01\x02"),
        ("--bool", "1", b"\x01"),
        ("--int", "258", struct.pack(">h", 258)),
        ("--int", "-32768", struct.pack(">h", -32768)),
        ("--dint", "70000", struct.pack(">i", 70000)),
        ("--dint", "2147483647", struct.pack(">i", 2147483647)),
        ("--real", "1.5", struct.pack(">f", 1.5)),
        ("--real", "3.4e38", struct.pack(">f", 3.4e38)),
        ("--string", "hi", b"hi"),
    ],
)
def test_cli_write_encodes_the_value(
    fake_client: _FakeClient, flag: str, value: str, expected: bytes, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["write", "--host", "plc", "DB1.Motor.Speed", flag, value]) == 0
    assert fake_client.writes["DB1.Motor.Speed"] == expected


@pytest.mark.parametrize(
    "argv",
    [
        ["write", "DB1.x", "--int", "40000"],
        ["write", "DB1.x", "--int", "-32769"],
        ["write", "DB1.x", "--int", "1.5"],
        ["write", "DB1.x", "--dint", "2147483648"],
        ["write", "DB1.x", "--real", "1e39"],
        ["write", "DB1.x", "--real", "abc"],
        ["db-read", "70000", "0", "4"],
        ["db-read", "0", "0", "4"],
        ["db-read", "1", "-1", "4"],
        ["db-read", "1", "0", "0"],
        ["db-write", "1", "4294967296", "--hex", "00"],
        ["state", "--port", "70000"],
        ["state", "--timeout", "0"],
        ["state", "--timeout", "-1"],
        ["state", "--timeout", "soon"],
        ["state", "--timeout", "3601"],
        ["write", "DB1.x", "--string", "bad \udcff"],  # a lone surrogate, which UTF-8 cannot encode
    ],
)
def test_cli_rejects_an_out_of_range_value_as_a_usage_error(
    fake_client: _FakeClient, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _exit_code([*argv, "--host", "plc"]) == 2
    assert "error:" in capsys.readouterr().err
    assert not fake_client.connected
    assert fake_client.writes == {}
    assert fake_client.db_writes == []


@pytest.mark.parametrize(
    ("method", "argv", "message"),
    [
        ("connect", ["state"], "missing PValue header"),
        ("get_cpu_state", ["state"], "expected a scalar UDInt, got flags=0x10 datatype=0x02"),
        ("db_read", ["db-read", "1", "0", "4"], "Invalid protocol ID: 0x00, expected 0x72"),
        ("write_tag", ["write", "DB1.Motor.Speed", "--int", "1"], "REAL requires 4 encoded bytes, got 2"),
    ],
)
def test_cli_value_error_from_the_library_once_connected_exits_1(
    fake_client: _FakeClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    method: str,
    argv: list[str],
    message: str,
) -> None:
    # Messages of ValueErrors the library raises while it talks to the PLC.
    # main() used to report any ValueError as a usage error, exit 2.
    def fail(*args: Any, **kwargs: Any) -> None:
        raise ValueError(message)

    monkeypatch.setattr(fake_client, method, fail)
    assert main([*argv, "--host", "plc"]) == 1
    assert capsys.readouterr().err.strip() == f"error: {message}"


def test_cli_write_rejected_by_the_plc_exits_1(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def reject(name: str, data: bytes) -> None:
        raise RuntimeError(f"Symbolic write failed for {name!r}: PLC error 0x1234")

    monkeypatch.setattr(fake_client, "write_tag", reject)
    assert main(["write", "--host", "plc", "DB1.Motor.Speed", "--real", "1.5"]) == 1
    assert "error: Symbolic write failed" in capsys.readouterr().err


@pytest.mark.parametrize(
    "error",
    [
        ssl.SSLError(1, "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure"),
        ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"),
        PermissionError(13, "Permission denied", "plc.key"),
        ConnectionResetError(104, "Connection reset by peer"),
    ],
)
def test_cli_connect_os_and_tls_errors_exit_1(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, error: OSError, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise error

    monkeypatch.setattr(fake_client, "connect", fail)
    assert main(["state", "--host", "plc", "--tls-insecure"]) == 1
    assert "error:" in capsys.readouterr().err


def test_cli_read_reports_unknown_tag(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    class _Unknown(_FakeClient):
        def read_tags(self, names: list[str]) -> list[TagResult]:
            raise KeyError(f"Unknown symbolic tag: {names[0]!r}")

    monkeypatch.setattr("s7commplus.cli._common.Client", lambda: _Unknown())
    assert main(["read", "--host", "plc", "DB1.nope"]) == 2
    assert capsys.readouterr().err.strip() == "error: Unknown symbolic tag: 'DB1.nope'"


def test_cli_db_read_bytes(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["db-read", "--host", "plc", "1", "0", "4"]) == 0
    assert capsys.readouterr().out.strip() == "01020304"


def test_cli_db_write_bytes(fake_client: _FakeClient) -> None:
    assert main(["db-write", "--host", "plc", "1", "2", "--hex", "aabb"]) == 0
    assert fake_client.db_writes == [(1, 2, b"\xaa\xbb")]


def test_cli_state(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["state", "--host", "plc"]) == 0
    assert capsys.readouterr().out.strip() == "RUN"
    assert fake_client.connect_kwargs["use_tls"] is False
    assert fake_client.connect_kwargs["password"] is None
    assert fake_client.connect_kwargs["timeout"] == 5.0


def test_cli_timeout_is_passed_through(fake_client: _FakeClient) -> None:
    assert main(["state", "--host", "plc", "--timeout", "30"]) == 0
    assert fake_client.connect_kwargs["timeout"] == 30.0


def test_cli_password_option_is_passed_through(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["state", "--host", "plc", "--password", _SECRET]) == 0
    assert fake_client.connect_kwargs["password"] == _SECRET
    captured = capsys.readouterr()
    assert _SECRET not in captured.out + captured.err


def test_cli_password_from_the_environment(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", _SECRET)
    assert main(["state", "--host", "plc"]) == 0
    assert fake_client.connect_kwargs["password"] == _SECRET
    captured = capsys.readouterr()
    assert _SECRET not in captured.out + captured.err


def test_cli_empty_password_variable_means_no_password(fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", "")
    assert main(["state", "--host", "plc"]) == 0
    assert fake_client.connect_kwargs["password"] is None


def test_cli_password_option_overrides_the_environment(fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", "from-env")
    assert main(["state", "--host", "plc", "--password", _SECRET]) == 0
    assert fake_client.connect_kwargs["password"] == _SECRET


def test_cli_ask_password_prompts_without_echo(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    prompts: list[str] = []

    def fake_getpass(prompt: str = "Password: ", stream: Any = None) -> str:
        prompts.append(prompt)
        return _SECRET

    monkeypatch.setenv("S7COMMPLUS_PASSWORD", "from-env")
    monkeypatch.setattr("s7commplus.cli._common.getpass.getpass", fake_getpass)
    assert main(["state", "--host", "plc", "--ask-password"]) == 0
    assert prompts == ["PLC password: "]
    assert fake_client.connect_kwargs["password"] == _SECRET
    captured = capsys.readouterr()
    assert _SECRET not in captured.out + captured.err


def test_cli_ask_password_without_input_is_a_usage_error(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_input(prompt: str = "Password: ", stream: Any = None) -> str:
        raise EOFError

    monkeypatch.setattr("s7commplus.cli._common.getpass.getpass", no_input)
    assert main(["state", "--host", "plc", "--ask-password"]) == 2
    assert "error:" in capsys.readouterr().err
    assert not fake_client.connected


def test_cli_password_and_ask_password_are_exclusive(fake_client: _FakeClient) -> None:
    assert _exit_code(["state", "--host", "plc", "--password", "x", "--ask-password"]) == 2


def test_cli_pin_implies_tls(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["state", "--host", "plc", "--pin", "ab" * 32]) == 0
    assert fake_client.connect_kwargs["use_tls"] is True
    assert fake_client.connect_kwargs["tls_cert_fingerprint"] == "ab" * 32
    assert "ab" * 32 in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--tls-ca", "--tls-cert-fingerprint"])
def test_cli_tls_options_imply_tls(fake_client: _FakeClient, tmp_path: Path, option: str) -> None:
    value = "ab" * 32
    if option == "--tls-ca":
        value = str(tmp_path / "ca.pem")
        Path(value).write_bytes(b"")
    assert main(["state", "--host", "plc", option, value]) == 0
    assert fake_client.connect_kwargs["use_tls"] is True


def test_cli_client_certificate_and_key_imply_tls(fake_client: _FakeClient, tmp_path: Path) -> None:
    cert, key = tmp_path / "client.pem", tmp_path / "client.key"
    cert.write_bytes(b"")
    key.write_bytes(b"")
    assert main(["state", "--host", "plc", "--tls-cert", str(cert), "--tls-key", str(key), "--pin", "ab" * 32]) == 0
    assert fake_client.connect_kwargs["use_tls"] is True
    assert fake_client.connect_kwargs["tls_cert"] == str(cert)
    assert fake_client.connect_kwargs["tls_key"] == str(key)


def test_cli_tls_without_a_certificate_check_is_a_usage_error(
    fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _exit_code(["state", "--host", "plc", "--tls"]) == 2
    assert "--tls-insecure to accept any" in capsys.readouterr().err
    assert not fake_client.connected


def test_cli_tls_insecure_accepts_any_certificate(fake_client: _FakeClient) -> None:
    assert main(["state", "--host", "plc", "--tls-insecure"]) == 0
    assert fake_client.connect_kwargs["use_tls"] is True
    assert fake_client.connect_kwargs["tls_allow_untrusted"] is True
    assert main(["state", "--host", "plc", "--pin", "ab" * 32]) == 0
    assert fake_client.connect_kwargs["tls_allow_untrusted"] is False


@pytest.mark.parametrize("option", ["--tls-cert", "--tls-key"])
def test_cli_client_certificate_needs_its_key(
    fake_client: _FakeClient, tmp_path: Path, option: str, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "client.pem"
    path.write_bytes(b"")
    assert _exit_code(["state", "--host", "plc", option, str(path)]) == 2
    assert "--tls-cert and --tls-key" in capsys.readouterr().err
    assert not fake_client.connected


@pytest.mark.parametrize("option", ["--tls-ca", "--tls-cert", "--tls-key"])
def test_cli_missing_certificate_file_is_a_usage_error(
    fake_client: _FakeClient, tmp_path: Path, option: str, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = str(tmp_path / "missing.pem")
    assert _exit_code(["state", "--host", "plc", option, missing]) == 2
    assert "file not found" in capsys.readouterr().err
    assert not fake_client.connected


def test_cli_db_read_end_to_end(emulator: tuple[S7CommPlusServer, int], capsys: pytest.CaptureFixture[str]) -> None:
    _srv, port = emulator
    assert main(["db-read", "--host", "127.0.0.1", "--port", str(port), "1", "0", "4"]) == 0
    assert len(capsys.readouterr().out.strip()) == 8


def test_cli_db_write_end_to_end(emulator: tuple[S7CommPlusServer, int], capsys: pytest.CaptureFixture[str]) -> None:
    _srv, port = emulator
    assert main(["db-write", "--host", "127.0.0.1", "--port", str(port), "1", "0", "--hex", "deadbeef"]) == 0
    capsys.readouterr()
    assert main(["db-read", "--host", "127.0.0.1", "--port", str(port), "1", "0", "4"]) == 0
    assert capsys.readouterr().out.strip() == "deadbeef"


def test_cli_write_the_library_cannot_encode_exits_1(
    emulator: tuple[S7CommPlusServer, int], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # --int gives 2 bytes for a REAL tag. The client raises ValueError while it
    # builds the write request, with the connection open: not a usage error.
    _srv, port = emulator
    monkeypatch.setattr(S7CommPlusClient, "refresh_tag_catalog", lambda self: SymbolCatalog.from_browse([dict(_BROWSE_ITEM)]))
    assert main(["write", "--host", "127.0.0.1", "--port", str(port), "DB1.Motor.Speed", "--int", "1"]) == 1
    assert capsys.readouterr().err.strip() == "error: REAL requires 4 encoded bytes, got 2"


def test_cli_debug_logging_end_to_end(emulator: tuple[S7CommPlusServer, int], capsys: pytest.CaptureFixture[str]) -> None:
    _srv, port = emulator
    argv = ["-vv", "db-read", "--host", "127.0.0.1", "--port", str(port), "--password", _SECRET, "1", "0", "4"]
    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.out == "00000000\n"  # stdout keeps only the data
    assert "DEBUG s7commplus.connection: === SEND REQUEST ===" in captured.err
    assert _SECRET not in captured.err


def test_cli_tls_end_to_end_with_the_plc_ca(tls_emulator: tuple[int, str], capsys: pytest.CaptureFixture[str]) -> None:
    port, cert_path = tls_emulator
    # --tls-ca alone switches TLS on.
    assert main(["db-read", "--host", "127.0.0.1", "--port", str(port), "--tls-ca", cert_path, "1", "0", "4"]) == 0
    assert capsys.readouterr().out.strip() == "00000000"


def test_cli_tls_certificate_verification_failure_exits_1(
    tls_emulator: tuple[int, str], capsys: pytest.CaptureFixture[str]
) -> None:
    port, _cert_path = tls_emulator
    other_ca, other_key = _generate_self_signed_cert()
    try:
        assert main(["state", "--host", "127.0.0.1", "--port", str(port), "--tls", "--tls-ca", other_ca]) == 1
    finally:
        os.unlink(other_ca)
        os.unlink(other_key)
    # The raw ssl error, or S7CertificateError once the client maps it: both name the reason,
    # which OpenSSL 1.1 spells "self signed certificate" and OpenSSL 3 "self-signed certificate".
    assert "self signed certificate" in capsys.readouterr().err.replace("-", " ")


def test_cli_unloadable_ca_file_exits_1(
    tls_emulator: tuple[int, str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    port, _cert_path = tls_emulator
    garbage = tmp_path / "not-a-certificate.pem"
    garbage.write_bytes(b"not a certificate\n")
    assert main(["state", "--host", "127.0.0.1", "--port", str(port), "--tls", "--tls-ca", str(garbage)]) == 1
    assert "error:" in capsys.readouterr().err


def test_json_safe_converts_bytes_non_finite_floats_and_containers() -> None:
    value = {
        "raw": b"\x01\xff",
        "nan": float("nan"),
        "inf": float("-inf"),
        "real": 1.5,
        "flag": True,
        "arr": (1, [float("inf"), "x"]),
    }
    assert _strict_json(json.dumps(json_safe(value), allow_nan=False)) == {
        "raw": "01ff",
        "nan": None,
        "inf": None,
        "real": 1.5,
        "flag": True,
        "arr": [1, [None, "x"]],
    }


def test_json_safe_converts_dates_times_and_durations() -> None:
    # decode_value() does not return these types yet; built directly here.
    value = {
        "d": datetime.date(2026, 10, 2),
        "t": datetime.time(12, 34, 56),
        "dt": datetime.datetime(2026, 10, 8, 7, 48, 1, 250000),
        "span": datetime.timedelta(milliseconds=1500),
        "arr": (1, [datetime.date(1990, 1, 1)]),
    }
    assert json.loads(json.dumps(json_safe(value))) == {
        "d": "2026-10-02",
        "t": "12:34:56",
        "dt": "2026-10-08T07:48:01.250000",
        "span": 1.5,
        "arr": [1, ["1990-01-01"]],
    }


def test_cli_connection_error_exits_nonzero(capsys: pytest.CaptureFixture[str]) -> None:
    port = get_free_tcp_port()  # nothing listens here
    assert main(["db-read", "--host", "127.0.0.1", "--port", str(port), "1", "0", "4"]) == 1
    assert "error:" in capsys.readouterr().err


def _info_line(label: str, value: str) -> str:
    """A line of ``info``'s text output; labels are padded to the longest, "Additional information:"."""
    return f"{label + ':':<23} {value}"


def test_cli_info(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["info", "--host", "plc"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert _info_line("Module", "CPU 1512SP F-1 PN") in out
    assert _info_line("Name", "PLC_1") in out
    assert _info_line("Article number", "6ES7 512-1SK01-0AB0") in out
    assert _info_line("Firmware", "V1.8.4") in out
    assert _info_line("Hardware revision", "3") in out
    assert _info_line("Serial number", "S C-ABC123456789") in out
    assert _info_line("Plant designation", "Line 1") in out
    assert _info_line("Location", "Hall 2") in out
    assert _info_line("Installation date", "2026-11-26 12:31") in out
    assert _info_line("Additional information", "") in out
    assert _info_line("CPU state", "RUN") in out
    assert _info_line("Cycle time", "current 1.924 ms, longest 6.545 ms") in out
    assert _info_line("Memory in use", "work 16923 of 102400 bytes") in out
    assert _info_line("SessionKey", "00:181B7B0847D11694") in out
    assert _info_line("Protection level", "FULL_ACCESS (1)") in out
    assert _info_line("TLS", "no") in out


def test_cli_info_falls_back_to_the_device_string(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    fake_client.read_identification = PlcIdentification  # type: ignore[method-assign]  # a PLC that refuses every read
    assert main(["info", "--host", "plc", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["firmware"] == "V1.8" and data["order_number"] == "6ES7 512-1SK01-0AB0"
    assert data["serial_number"] is None and data["module_name"] is None


def test_cli_info_of_a_plc_that_refuses_the_cycle_time_and_memory(
    fake_client: _FakeClient, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse() -> None:
        raise S7ReturnValueError("Read", 0xAFF483000269FF9C, b"")

    monkeypatch.setattr(fake_client, "get_cycle_time", refuse)
    monkeypatch.setattr(fake_client, "get_memory_usage", refuse)
    assert main(["info", "--host", "plc"]) == 0
    out = capsys.readouterr().out
    assert "Cycle time" not in out and "Memory in use" not in out


def test_cli_info_json(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["info", "--host", "plc", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["order_number"] == "6ES7 512-1SK01-0AB0"
    assert data["firmware"] == "V1.8.4"
    assert data["serial_number"] == "S C-ABC123456789"
    assert data["plant_designation"] == "Line 1" and data["location"] == "Hall 2"
    assert data["family"] == "s7-1500-sp"
    assert data["cycle_time_ms"]["current"] == 1.924
    assert data["memory_bytes"]["work"] == {"total": 102400, "used": 16923} and data["memory_bytes"]["code"] is None
    assert data["tls_certificate_sha256"] == "ab" * 32
    assert data["oms_session_version"] == 192 and data["project_oms_version"] == 2


def test_cli_info_against_the_emulator(emulator: tuple[S7CommPlusServer, int], capsys: pytest.CaptureFixture[str]) -> None:
    _, port = emulator
    assert main(["info", "--host", "127.0.0.1", "--port", str(port), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["cpu_state"] in ("RUN", "STOP", "UNKNOWN")
    assert data["tls"] is False and data["session_key"] is None
    assert data["serial_number"] == "S C-EMULATOR0001" and data["firmware"] == "V4.2.0"
    assert data["module_name"] == "PLC_1" and data["plant_designation"] == "Plant"


def test_cli_time(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["time", "--host", "plc"]) == 0
    assert capsys.readouterr().out.strip() == "2026-12-01T11:00:00+00:00"


def test_cli_time_set(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["time", "--host", "plc", "--set", "2026-12-01T12:00:00+01:00"]) == 0
    assert fake_client.plc_time == datetime.datetime(2026, 12, 1, 11, 0, tzinfo=datetime.timezone.utc)
    assert capsys.readouterr().out.strip() == "2026-12-01T12:00:00+01:00"


def test_cli_time_set_now(fake_client: _FakeClient) -> None:
    before = datetime.datetime.now(datetime.timezone.utc)
    assert main(["time", "--host", "plc", "--set", "now"]) == 0
    assert before <= fake_client.plc_time <= datetime.datetime.now(datetime.timezone.utc)


@pytest.mark.parametrize("value", ["2026-12-01T12:00:00", "tomorrow"])
def test_cli_time_set_refuses_a_time_without_offset(
    value: str, fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _exit_code(["time", "--host", "plc", "--set", value]) == 2
    assert not fake_client.connected


def test_cli_time_against_the_emulator(emulator: tuple[S7CommPlusServer, int], capsys: pytest.CaptureFixture[str]) -> None:
    server, port = emulator
    assert main(["time", "--host", "127.0.0.1", "--port", str(port), "--set", "2030-01-02T03:04:05+00:00"]) == 0
    assert capsys.readouterr().out.strip() == "2030-01-02T03:04:05+00:00"
    assert server.plc_time_ns == 1_893_553_445 * 1_000_000_000


# --- --username: a login of the PLC's local user management (UMAC) ---

_USER = "op-user"


def _tty(monkeypatch: pytest.MonkeyPatch, is_tty: bool) -> None:
    monkeypatch.setattr("s7commplus.cli._common.sys.stdin", SimpleNamespace(isatty=lambda: is_tty))


@pytest.mark.parametrize(("module", "argv"), _COMMAND_ARGV)
def test_every_command_that_connects_takes_a_username(module: Any, argv: list[str]) -> None:
    args = build_parser().parse_args([argv[0], "--host", "plc", "--username", _USER, *argv[1:]])
    assert args.username == _USER


def test_parser_has_no_username_by_default(fake_client: _FakeClient) -> None:
    assert build_parser().parse_args(["state", "--host", "plc"]).username is None
    assert main(["state", "--host", "plc"]) == 0
    assert fake_client.connect_kwargs["username"] == ""


def test_cli_username_option_is_passed_through(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", _USER, "--password", _SECRET]) == 0
    assert fake_client.connect_kwargs["username"] == _USER
    assert fake_client.connect_kwargs["password"] == _SECRET
    captured = capsys.readouterr()
    assert _SECRET not in captured.out + captured.err


def test_cli_username_from_the_environment(fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("S7COMMPLUS_USERNAME", _USER)
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", _SECRET)
    assert main(["state", "--host", "plc", "--tls-insecure"]) == 0
    assert fake_client.connect_kwargs["username"] == _USER
    assert fake_client.connect_kwargs["password"] == _SECRET


def test_cli_username_option_overrides_the_environment(fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("S7COMMPLUS_USERNAME", "from-env")
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", _SECRET)
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", _USER]) == 0
    assert fake_client.connect_kwargs["username"] == _USER
    # An empty --username clears the variable: the access-level password alone.
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", ""]) == 0
    assert fake_client.connect_kwargs["username"] == ""


def test_cli_username_without_a_password_prompts_on_a_terminal(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    prompts: list[str] = []

    def fake_getpass(prompt: str = "Password: ", stream: Any = None) -> str:
        prompts.append(prompt)
        return _SECRET

    _tty(monkeypatch, True)
    monkeypatch.setattr("s7commplus.cli._common.getpass.getpass", fake_getpass)
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", _USER]) == 0
    assert prompts == ["PLC password: "]
    assert fake_client.connect_kwargs["password"] == _SECRET
    captured = capsys.readouterr()
    assert _SECRET not in captured.out + captured.err


def test_cli_username_with_a_password_does_not_prompt(fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_prompt(prompt: str = "Password: ", stream: Any = None) -> str:
        raise AssertionError("a password was given, so there is nothing to ask")

    _tty(monkeypatch, True)
    monkeypatch.setattr("s7commplus.cli._common.getpass.getpass", no_prompt)
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", _SECRET)
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", _USER]) == 0


@pytest.mark.parametrize("prompt_answer", [None, ""])
def test_cli_username_without_a_password_is_a_usage_error(
    fake_client: _FakeClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], prompt_answer: str | None
) -> None:
    if prompt_answer is None:
        _tty(monkeypatch, False)  # no terminal: nothing to prompt on
    else:
        _tty(monkeypatch, True)
        monkeypatch.setattr("s7commplus.cli._common.getpass.getpass", lambda prompt="", stream=None: prompt_answer)
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", _USER]) == 2
    assert "password" in capsys.readouterr().err
    assert not fake_client.connected


def test_cli_username_with_an_empty_password_option_is_a_usage_error(
    fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["state", "--host", "plc", "--tls-insecure", "--username", _USER, "--password", ""]) == 2
    assert not fake_client.connected


def test_cli_username_needs_tls(fake_client: _FakeClient, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["state", "--host", "plc", "--username", _USER, "--password", _SECRET]) == 2
    assert "needs TLS" in capsys.readouterr().err
    assert not fake_client.connected


@pytest.fixture()
def umac_emulator() -> Generator[tuple[int, str], None, None]:
    """A TLS emulator of a PLC with local user management: user ``op-user``, protection level 3."""
    cert_path, key_path = _generate_self_signed_cert()
    srv = S7CommPlusServer(
        protocol_version=ProtocolVersion.V2,
        device_string="1;6ES7 512-1DK01-0AB0 ;V3.1",
        protection_level=3,
        password=_SECRET,
        username=_USER,
    )
    srv.register_raw_db(1, bytearray(range(16)))
    srv.start(port=0, use_tls=True, tls_cert=cert_path, tls_key=key_path)
    time.sleep(0.1)
    yield srv.port, cert_path
    srv.stop()
    os.unlink(cert_path)
    os.unlink(key_path)


@pytest.mark.parametrize(
    ("username", "password", "code"), [(_USER, _SECRET, 0), ("other", _SECRET, 1), (_USER, "not-the-Pa55", 1)]
)
def test_cli_username_end_to_end(
    umac_emulator: tuple[int, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    username: str,
    password: str,
    code: int,
) -> None:
    port, cert_path = umac_emulator
    monkeypatch.setenv("S7COMMPLUS_PASSWORD", password)
    monkeypatch.delenv("S7COMMPLUS_USERNAME", raising=False)
    argv = ["db-read", "--host", "127.0.0.1", "--port", str(port), "--tls-ca", cert_path, "--username", username, "1", "2", "4"]
    assert main(argv) == code
    captured = capsys.readouterr()
    if code == 0:
        assert captured.out.strip() == "02030405"
    else:
        assert "error:" in captured.err
    assert password not in captured.out + captured.err
