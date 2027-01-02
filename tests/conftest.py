"""Pytest configuration for s7commplus tests."""

import dataclasses
import os
import socket
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest

from s7commplus import typeinfo as ti
from tests.symbol_tree_check import assert_tree_matches_flat_list

from tests.real_plc.reporting import RealPLCReport, report_metadata
from tests.real_plc.support import PASSWORD_ENV, USERNAME_ENV

_REAL_PLC_REPORT = RealPLCReport()


def get_free_tcp_port() -> int:
    """Return a TCP port that ``S7CommPlusServer.start()`` can bind *right now*.

    Bind a throwaway socket to port 0, let the OS pick an ephemeral port,
    read it back, then close the socket.

    To run an emulator, prefer ``start(port=0)`` and ``S7CommPlusServer.port``:
    the OS then picks the port at bind time and no other socket can take it
    in between. Ports from here come from the ephemeral range that outgoing
    connections also use, and a port picked long before it is bound has been
    seen taken (#132). Use this helper for a port that nothing should listen
    on, or for a non-emulator listener.

    The probe binds the way the emulator does: the wildcard address with
    ``SO_REUSEADDR``. A port that is free on 127.0.0.1 alone can still be
    taken on another interface, and the emulator's wildcard bind then fails
    with "Address already in use" (seen on a macOS CI runner).

    There is a TOCTOU race between closing this socket and binding the port
    again, which grows with the time in between. Servers that set
    ``SO_REUSEADDR`` tolerate lingering TIME_WAIT sockets.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 0))
        port: int = s.getsockname()[1]
        return port


def get_free_tcp_ports(count: int) -> list[int]:
    """Return ``count`` distinct ports, each free like `get_free_tcp_port`.

    The probes stay bound until all ports are picked, so the OS cannot hand
    out the same port twice.
    """
    probes = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(count)]
    try:
        for probe in probes:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("0.0.0.0", 0))
        return [probe.getsockname()[1] for probe in probes]
    finally:
        for probe in probes:
            probe.close()


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add command line options for e2e and real-PLC tests."""
    parser.addoption(
        "--e2e",
        action="store_true",
        default=False,
        help="Run end-to-end tests against a real PLC",
    )
    parser.addoption(
        "--plc-ip",
        action="store",
        default="10.10.10.100",
        help="PLC IP address for e2e tests (default: 10.10.10.100)",
    )
    parser.addoption(
        "--plc-rack",
        action="store",
        type=int,
        default=0,
        help="PLC rack number for e2e tests (default: 0)",
    )
    parser.addoption(
        "--plc-slot",
        action="store",
        type=int,
        default=1,
        help="PLC slot number for e2e tests (default: 1)",
    )
    parser.addoption(
        "--plc-port",
        action="store",
        type=int,
        default=102,
        help="PLC TCP port for e2e tests (default: 102)",
    )
    parser.addoption(
        "--plc-db-read",
        action="store",
        type=int,
        default=1,
        help="Read-only DB number for e2e tests (default: 1)",
    )
    parser.addoption(
        "--plc-db-write",
        action="store",
        type=int,
        default=2,
        help="Read-write DB number for e2e tests (default: 2)",
    )
    parser.addoption("--plc-use-tls", action="store_true", default=False, help="Enable TLS for S7CommPlus V2/V3")
    parser.addoption("--plc-tls-cert", default="", help="PEM client certificate path")
    parser.addoption("--plc-tls-key", default="", help="PEM client private key path")
    parser.addoption("--plc-tls-ca", default="", help="PEM CA certificate path")
    parser.addoption(
        "--plc-client",
        choices=("sync", "async", "both"),
        default="sync",
        help="Client the real-PLC scenarios use; 'both' runs each scenario with each (default: sync)",
    )
    parser.addoption(
        "--plc-expected-cpu-state",
        choices=("", "RUN", "STOP"),
        default="",
        help="CPU state the real-PLC scenarios expect; by default the state is only recorded",
    )
    parser.addoption(
        "--allow-plc-write",
        action="store_true",
        default=False,
        help="Allow tests that modify and restore the dedicated scratch DB",
    )
    parser.addoption(
        "--allow-plc-admin",
        action="store_true",
        default=False,
        help="Allow disruptive administrative tests on a dedicated non-production PLC",
    )
    parser.addoption("--plc-report-json", default="", help="Write a sanitized real-PLC JSON report")
    parser.addoption("--tester", default="", help="GitHub handle of the volunteer running the test")
    parser.addoption("--plc-family", default="", help="Reportable PLC family, such as S7-1500")
    parser.addoption("--plc-model", default="", help="Reportable PLC model")
    parser.addoption("--plc-order-code", default="", help="Reportable PLC order code")
    parser.addoption("--plc-firmware", default="", help="Reportable PLC firmware version")
    parser.addoption("--plc-security-mode", default="", help="Reportable security mode; never enter credentials")
    parser.addoption("--plc-tia-configuration", default="", help="Reportable TIA settings, without site details")


def pytest_configure(config: pytest.Config) -> None:
    """Configure pytest markers."""
    config.addinivalue_line(
        "markers",
        "e2e: mark test as end-to-end test requiring real PLC connection",
    )
    if os.environ.get(USERNAME_ENV) and not os.environ.get(PASSWORD_ENV):
        # Without a password the user name is never used, and every scenario would run unauthenticated.
        raise pytest.UsageError(f"{USERNAME_ENV} is set but {PASSWORD_ENV} is not; set both for a UMAC login")
    global _REAL_PLC_REPORT
    _REAL_PLC_REPORT = RealPLCReport(
        sensitive_values=tuple(
            value
            for value in (
                config.getoption("--plc-ip"),
                config.getoption("--plc-tls-cert"),
                config.getoption("--plc-tls-key"),
                config.getoption("--plc-tls-ca"),
                os.environ.get(PASSWORD_ENV, ""),
            )
            if value
        ),
        sensitive_words=tuple(value for value in (os.environ.get(USERNAME_ENV, ""),) if value),
    )
    config._real_plc_report = _REAL_PLC_REPORT


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Propagate CLI options and skip e2e tests unless --e2e flag is provided."""
    # Propagate CLI options to e2e test module globals
    for mod_name in [
        "tests.test_client_e2e",
        "test_client_e2e",
        "tests.test_s7_e2e",
        "test_s7_e2e",
    ]:
        e2e = sys.modules.get(mod_name)
        if e2e is not None:
            e2e.PLC_IP = str(config.getoption("--plc-ip"))
            e2e.PLC_RACK = int(config.getoption("--plc-rack"))
            e2e.PLC_SLOT = int(config.getoption("--plc-slot"))
            e2e.PLC_PORT = int(config.getoption("--plc-port"))
            e2e.DB_READ_ONLY = int(config.getoption("--plc-db-read"))
            e2e.DB_READ_WRITE = int(config.getoption("--plc-db-write"))
            e2e.PLC_USE_TLS = bool(config.getoption("--plc-use-tls"))
            e2e.PLC_TLS_CERT = str(config.getoption("--plc-tls-cert")) or None
            e2e.PLC_TLS_KEY = str(config.getoption("--plc-tls-key")) or None
            e2e.PLC_TLS_CA = str(config.getoption("--plc-tls-ca")) or None

    for item in items:
        if "e2e" in item.keywords and not config.getoption("--e2e"):
            item.add_marker(pytest.mark.skip(reason="Need --e2e option to run end-to-end tests"))
        if ("write" in item.keywords or "plc_write" in item.keywords) and not config.getoption("--allow-plc-write"):
            item.add_marker(pytest.mark.skip(reason="WRITE_OPT_IN_REQUIRED: pass --allow-plc-write"))
        if "administrative" in item.keywords and not config.getoption("--allow-plc-admin"):
            item.add_marker(pytest.mark.skip(reason="ADMIN_OPT_IN_REQUIRED: pass --allow-plc-admin"))


def pytest_runtest_logreport(report: Any) -> None:
    """Capture final BDD outcomes without recording connection secrets."""
    _REAL_PLC_REPORT.record(report)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Write the optional structured report after all scenario outcomes are known."""
    del exitstatus
    report_path = session.config.getoption("--plc-report-json")
    if report_path:
        session.config._real_plc_report.write(Path(report_path), report_metadata(session.config))


@pytest.fixture(autouse=True)
def _forget_refused_renewals() -> Any:
    """Start every test with no PLC remembered as refusing a SessionKey renewal."""
    from s7commplus import _session_core

    _session_core._REFUSED_RENEWALS.clear()
    yield
    _session_core._REFUSED_RENEWALS.clear()


@pytest.fixture(scope="session")
def plc_ip(request: pytest.FixtureRequest) -> str:
    """Get PLC IP address from command line."""
    return str(request.config.getoption("--plc-ip"))


@pytest.fixture(scope="session")
def plc_rack(request: pytest.FixtureRequest) -> int:
    """Get PLC rack number from command line."""
    return int(request.config.getoption("--plc-rack"))


@pytest.fixture(scope="session")
def plc_slot(request: pytest.FixtureRequest) -> int:
    """Get PLC slot number from command line."""
    return int(request.config.getoption("--plc-slot"))


@pytest.fixture(scope="session")
def plc_port(request: pytest.FixtureRequest) -> int:
    """Get PLC TCP port from command line."""
    return int(request.config.getoption("--plc-port"))


@pytest.fixture(scope="session")
def plc_db_read(request: pytest.FixtureRequest) -> int:
    """Get read-only DB number from command line."""
    return int(request.config.getoption("--plc-db-read"))


@pytest.fixture(scope="session")
def plc_db_write(request: pytest.FixtureRequest) -> int:
    """Get read-write DB number from command line."""
    return int(request.config.getoption("--plc-db-write"))


# SymbolTree and its catalog must agree with build_flat_list on every program that any test builds a
# tree of: the type-info tests, the register tests and the emulator browse and catalog tests alike.
# A program of more than _CHECKED_TAGS tags is left to its own test: its flat list holds one entry per element.
_CHECKED_TAGS = 20_000


@pytest.fixture(autouse=True)
def every_built_tree_resolves_by_name(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """After each test, check every program the test passed to build_tree() or SymbolTree()."""
    built: list[tuple[list[ti.Node], list[ti.PObject]]] = []
    build_tree, symbol_tree_init = ti.build_tree, ti.SymbolTree.__init__

    def recording_build_tree(root_nodes: list[ti.Node], type_objects: list[ti.PObject]) -> None:
        built.append((root_nodes, type_objects))
        build_tree(root_nodes, type_objects)

    def recording_init(tree: ti.SymbolTree, roots: Iterable[ti.Node], type_objects: Iterable[ti.PObject]) -> None:
        roots, type_objects = list(roots), list(type_objects)
        built.append((roots, type_objects))
        symbol_tree_init(tree, roots, type_objects)

    monkeypatch.setattr(ti, "build_tree", recording_build_tree)
    monkeypatch.setattr(ti.SymbolTree, "__init__", recording_init)
    yield
    monkeypatch.setattr(ti.SymbolTree, "__init__", symbol_tree_init)  # the checks build trees of their own
    programs = {(tuple(map(id, roots)), tuple(map(id, objects))): (roots, list(objects)) for roots, objects in built}
    for roots, type_objects in programs.values():
        if ti.SymbolTree(roots, type_objects).count() > _CHECKED_TAGS:
            continue
        fresh = [dataclasses.replace(root, children=[]) for root in roots]  # build_tree() appends to children
        build_tree(fresh, type_objects)
        assert_tree_matches_flat_list(fresh, type_objects)


def answer_batches_one_by_one(connection: Any) -> None:
    """Make a mocked sync connection answer ``send_requests`` with one ``send_request`` per payload."""

    def send_requests(function_code: int, payloads: list[bytes], parallel: int) -> list[bytes]:
        return [connection.send_request(function_code, payload) for payload in payloads]

    connection.send_requests.side_effect = send_requests
