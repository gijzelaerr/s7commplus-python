# s7commplus-python

[![PyPI](https://img.shields.io/pypi/v/s7commplus.svg)](https://pypi.org/project/s7commplus/)
[![Documentation](https://readthedocs.org/projects/s7commplus/badge/)](https://s7commplus.readthedocs.io/)

Pure-Python S7CommPlus communication for Siemens S7-1200 and S7-1500 PLCs.
It supports S7CommPlus V1, V2 (TLS), and V3; synchronous and asyncio clients;
and a server emulator for testing. Both clients support legacy V1 SessionKey
authentication, validated on a real S7-1200 (sync and async clients), an
S7-1500 (sync client), and S7-PLCSIM Advanced (sync and async clients). The
async runs used the connect frames the async client sent before
[#200](https://github.com/gijzelaerr/s7commplus-python/pull/200); it now
sends the sync client's CreateObject and SessionSetup frames, which have not yet
been retested with `AsyncClient` on hardware.

> [!WARNING]
> This is an unofficial implementation and is not affiliated with, endorsed by, or
> supported by Siemens AG. Test against an isolated, non-safety-critical controller
> before using it in production or safety-relevant environments.

## Install

Install the latest stable release from
[PyPI](https://pypi.org/project/s7commplus/):

```bash
python -m pip install --upgrade s7commplus
```

The package and its import are named `s7commplus`.

## Quick start

```python
from s7commplus import Client

with Client() as client:
    client.connect("192.168.1.10", rack=0, slot=1)
    data = client.db_read(1, 0, 4)
```

Optimized blocks are read and written by tag name, as Python values; a struct,
UDT or array name gives a `dict` or `list`:

```python
with Client() as client:
    client.connect("192.168.1.10", use_tls=True, tls_ca="plc-ca.pem")  # verify the PLC certificate
    temperature = client.read_value("Data_block_1.temperature")
    client.write_value("Data_block_1.recipe", {"speed": 120, "name": "batch 7"})
```

The comments written in TIA Portal can be read by the same names
(experimental):

```python
comments = client.get_comments()
comments.find("Data_block_1.temperature")           # in comments.languages_present[0] when it has a text in it
comments.find("Data_block_1.temperature", "de-DE")  # in one language
```

So can a block's properties, as TIA Portal's "Properties" dialog shows
them, and what kind of data block it is (experimental):

```python
props = client.block_properties("Data_block_1")
props.load_memory, props.work_memory, props.last_loaded, props.title.get("en-US")
props.db_kind, props.db_type_name  # e.g. "instance" and "Motor": global, instance or UDT-typed
client.block_properties("Motor", block_type="FB")  # FBs, FCs, OBs, SFBs and SFCs too
props.is_failsafe  # whether it belongs to the safety program
```

Some older PLCs advertise only their SessionKey family, or no key at all,
instead of a complete public-key fingerprint. `Client` and `AsyncClient` try the bounded set of
bundled keys from that family on fresh sessions and cache the confirmed key
for the PLC. Set `allow_legacy_key_fallback=False` on `connect()` when key
probing must be disabled.

The order number a PLC reports during connect can be turned into a readable
module name and family:

```python
from s7commplus import device_family, device_name

device_name("6ES7 512-1DK01-0AB0")   # 'CPU 1512SP-1 PN'
device_family("6ES7 512-1DK01-0AB0")  # 's7-1500-sp'
```

`DEVICE_NAMES` holds the full table (S7-1200/1500 controllers, SIPLUS
variants, software controllers and PLCSIM; classic S7-300/400 is out of
scope). `python tools/check_devices_table.py` validates its shape.

Installing the package also installs a `s7commplus` command-line tool:

```console
s7commplus browse --host 192.168.1.10
s7commplus read --host 192.168.1.10 DB1.Motor.Speed
s7commplus read --host 192.168.1.10 --pin 3f1a...c09e --username operator DB1.Motor.Speed  # prompts for the password
```

A PLC with local user management (UMAC) takes a user login:
`connect(..., use_tls=True, tls_cert_fingerprint=..., password=..., username="operator")` on both
clients, or `--username`/`S7COMMPLUS_USERNAME` on the command line.

Errors derive from `S7Error`, importable from the package root together
with its subclasses. A request the PLC refuses, or a reply that does not
answer every item, raises `S7RequestError`, which is also a `RuntimeError`:

```python
from s7commplus import Client, S7RequestError

with Client() as client:
    client.connect("192.168.1.10", port=102)
    try:
        data = client.db_read(1, 0, 4)
    except S7RequestError as exc:
        print(f"The PLC refused the read: {exc}")
```

## Documentation

The [s7commplus documentation](https://s7commplus.readthedocs.io/) has the complete
user guide, the command-line interface guide and the API reference.

## Development

Cloning the repository is only necessary for developing or testing
`s7commplus`. To use the stable library in an application, install it from PyPI
as shown above.

```bash
git clone https://github.com/gijzelaerr/s7commplus-python.git
cd s7commplus-python
python -m pip install -e '.[test,docs]'
pytest
mypy s7commplus
ruff check s7commplus tests
ruff format --check s7commplus tests
```

The published documentation is hosted on
[Read the Docs](https://s7commplus.readthedocs.io/) and validated in CI. To
build it locally from a development checkout:

```bash
sphinx-build -W --keep-going -b html docs docs/_build/html
```

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7-c](https://github.com/gijzelaerr/s7-c): C11 client, server and tools with a header-only C++17 wrapper.
- [s7-go](https://github.com/gijzelaerr/s7-go): Go client, server and tools.
- [s7-rust](https://github.com/gijzelaerr/s7-rust): Rust client, server and tools.
- [s7-java](https://github.com/gijzelaerr/s7-java): Java client, server and tools.
- [s7-dotnet](https://github.com/gijzelaerr/s7-dotnet): C# client, server and tools for .NET.
- [s7-node](https://github.com/gijzelaerr/s7-node): TypeScript client, server and tools for Node.js.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.
- [s7commplus-dotnet](https://github.com/gijzelaerr/s7commplus-dotnet): C# client for .NET.
- [s7commplus-node](https://github.com/gijzelaerr/s7commplus-node): TypeScript client for Node.js.

**Other S7CommPlus libraries**

- [S7CommPlusDriver](https://github.com/thomas-v2/S7CommPlusDriver) (C#, LGPL-3.0) by Thomas Wiens: much of the public knowledge of the protocol comes from it and from his Wireshark dissector, including ids and the zlib preset dictionaries that the libraries above use.
- [dotnetprojects/S7CommPlusDriver](https://github.com/dotnetprojects/S7CommPlusDriver) (C#, LGPL-3.0): a further developed version of it, with text lists, trace jobs and an online block view among its additions.
- [node-projects/s7commplus](https://github.com/node-projects/s7commplus) (TypeScript, LGPL-3.0): a port of that version to Node.js.
- [S7CommRust](https://github.com/sullibar/S7CommRust) (Rust, LGPL-3.0): a port of S7CommPlusDriver to Rust.
- [HarpoS7](https://github.com/bonk-dev/HarpoS7) (C#, MIT): the authentication of PLCs without TLS; the V1 SessionKey code of the libraries above derives from it.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey implementation derives from
[HarpoS7](https://github.com/bonk-dev/HarpoS7) (MIT, see
[LICENSE-HarpoS7](s7commplus/v1_session_key/LICENSE-HarpoS7)). The zlib preset
dictionaries in `s7commplus/zlib_dicts/` come from S7CommPlusDriver (LGPL-3.0); see
[NOTICE-S7CommPlusDriver](s7commplus/zlib_dicts/NOTICE-S7CommPlusDriver).
