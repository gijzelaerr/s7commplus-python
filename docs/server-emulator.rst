Server emulator
===============

The in-memory server is intended for automated tests and protocol development.
It is not a PLC simulator and does not execute a controller program.

Basic example
-------------

.. code-block:: python

   import struct

   from s7commplus import Client, Server

   server = Server()
   server.register_db(
       1,
       {
           "temperature": ("Real", 0),
           "running": ("Bool", 4),
       },
       size=32,
   )
   db = server.get_db(1)
   assert db is not None
   struct.pack_into(">f", db.data, 0, 23.5)

   server.start(host="127.0.0.1", port=11020)
   try:
       with Client() as client:
           client.connect("127.0.0.1", port=11020)
           assert struct.unpack(">f", client.db_read(1, 0, 4))[0] == 23.5
   finally:
       server.stop()

Use an unprivileged, test-specific port and always stop the server in cleanup.
The test suite contains examples covering TLS, protocol versions, session
authentication, subscriptions, and concurrent clients.

Classic S7 on the same port
---------------------------

A real S7-1200/1500 answers classic S7 (PUT/GET) and S7CommPlus on the same
port, 102. The emulator can do the same: pass ``classic_handler`` and every
connection whose COTP Connection Request asks for a two-byte (rack/slot) called
TSAP goes to that handler instead. S7CommPlus clients ask for
``SIMATIC-ROOT-HMI``, ``-ES`` or ``-PG`` and are served as before.

The handler gets the client socket before anything has been read from it, so
another server sees the connection from its first byte.
``s7commplus.server.forward_to`` relays such connections to a server on another
port, for example python-snap7's classic S7 server:

.. code-block:: python

   import snap7
   from snap7.type import SrvArea

   from s7commplus import Server
   from s7commplus.server import forward_to

   db1 = bytearray(16)  # one buffer for both servers

   classic = snap7.server.Server()
   classic.register_area(SrvArea.DB, 1, db1)
   classic.start(tcp_port=11102)

   server = Server(classic_handler=forward_to("127.0.0.1", 11102))
   server.register_raw_db(1, db1)
   server.start(host="127.0.0.1", port=11020)

   # snap7.client.Client().connect("127.0.0.1", 0, 1, 11020) now reaches the
   # classic server, and s7commplus.Client().connect("127.0.0.1", port=11020)
   # this emulator.

Both servers are given the same ``bytearray``, so they share DB1 as one real PLC
would: a classic write is what an S7CommPlus read returns, and the other way
round. Pass the ``bytearray`` itself to ``register_area``: a ctypes array is
copied, and the two servers would then each have their own DB1. Without
``classic_handler`` the emulator serves every connection as S7CommPlus.

Addresses the emulator serves
-----------------------------

The emulator holds each data block as bytes. It serves a ClassicBlob byte range of
any block: that is what ``db_read`` and ``db_write`` send, and what
``read_symbolic`` and ``write_symbolic`` send for the LIDs
``[Ids.LID_OMS_STB_CLASSIC_BLOB, offset, size]``. It also serves the symbols of
blocks with variables (``register_db``) or symbols (``register_symbolic_db``),
which is what reads and writes by name send; see `Browsing and access by name`_.

Everything else is answered with an item error, never with a value:

- an LID path that is neither such a range nor a symbol of the block,
- a data block that is not registered,
- a range that is not wholly inside the block,
- a write whose value is not the size its address names.

``DataBlock.read`` and ``DataBlock.write`` raise ``IndexError`` for a range outside
the block. A read is never padded, and a refused write changes nothing.

Pass ``read_only=True`` to ``register_db``, ``register_raw_db`` or
``register_symbolic_db`` for a block that is write-protected in the device:
every client write to it is answered with an item error and changes nothing,
while ``DataBlock.write`` on the server side still works.

Browsing and access by name
---------------------------

``browse()`` lists the variables of every block registered with ``register_db``,
and ``read_value``, ``write_value``, ``read_tag``, ``write_tag`` and the catalog
methods reach them by name, in plain, TLS and SessionKey sessions alike:

.. code-block:: python

   server.register_db(
       1,
       {
           "temperature": ("Real", 0),
           "running": ("Bool", 4),
           "alarm": ("Bool", 4, 3),  # a Bool's third element is its bit, 0 to 7
           "label": ("String", 6),
       },
       size=262,
   )
   # client.browse() lists DB1.temperature, DB1.running, DB1.alarm and DB1.label;
   # client.write_value("DB1.alarm", True) sets bit 4.3 only.

The emulator builds the block's type info from its variables, in the layout an
S7-1500 (CPU 1512C-1 PN, FW V2.9) sends for a standard-access DB, and answers the
EXPLORE of the type-info container with it. The variables are the members in the
order they were given (or added with ``DataBlock.add_variable``), at the offsets
given: nothing checks that they do not overlap. An EXPLORE of one type's RID is
answered with that type, which ``browse(datablocks=...)`` uses. The types are Bool, Byte, Char,
Word, Int, DWord, DInt, Real, LReal, USInt, UInt, UDInt, SInt, ULInt, LInt, LWord,
String (a String[254], 256 bytes) and WString (a WString[254], 512 bytes); any
other type name is refused with ``ValueError``. Arrays, structs, UDTs, DTL and
the time types cannot be declared this way.

A real S7-1500 sends a SymbolCRC per member; how it computes it is not known, so
the emulator sends 0 unless ``DataBlock.variables[name].symbol_crc`` is set. The
clients send SymbolCRC 0 with their named reads and writes anyway. No capture
shows a Bool member at a bit other than 0. The bit goes in bits 4 to 6 of the
member's BitoffsetinfoFlags, where the type-info parser reads a standard-access
bit offset (its offsets for the Bools at 36.0 to 36.7 of the acceptance DB were
confirmed against real PLCs), and, without a source, also in the low bits of its
AttributeFlags. ``tests/test_register_db_type_info.py`` rebuilds a captured
type-info reply from these pieces byte for byte.

For any other layout, ``register_symbolic_db`` serves a type-info reply captured
from a real PLC as it is, with the LID path and offset of each symbol. The type
objects generated for ``register_db`` blocks are added to its container. A
``register_db`` block whose type object the captured reply already holds is
refused when it is registered after that reply; registered before it, or given
its first variable later, the captured type object is the one served. A block
without variables (``register_raw_db``, or ``register_db`` with none) has no type
info, and ``browse()`` skips it. A ``read_only`` block refuses writes by name as
it refuses writes by address.

Block properties
----------------

An EXPLORE of a registered data block's RID returns the block with the attributes
``block_properties`` reads, only those the request asks for. Set them on the
``DataBlock``: ``name`` (``"DB<number>"`` by default, also used in the program
listing), ``load_memory`` (``None``: the data size plus 4096), the times
``code_modified_ns``, ``interface_modified_ns``, ``data_modified_ns`` and
``last_loaded_ns`` (nanoseconds since 1970 UTC), ``titles`` and ``comments`` (texts
by Windows LCID, e.g. ``{1033: "Recipe data"}``) and ``ident_es`` (the IdentES
document, or ``None`` to leave it out). The work memory is the data size, and the
type-info RID (attribute 7833) that of a global DB, ``0x92000000 | number``, or the
``type_info_rid`` of a block registered with ``register_symbolic_db``.

``register_program_object`` takes a ``number``, sent as the object's block number,
so that ``block_properties`` finds an FB, FC or OB by number too; an EXPLORE of
such an object returns only its name and number.

.. code-block:: python

   db = server.register_raw_db(3, bytearray(64))
   db.name = "Recipe"
   db.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}

Data subscriptions
------------------

The emulator serves data subscriptions on plain V1 sessions, V2 sessions over
TLS and V1 SessionKey sessions with an S7-1500 or S7-1200 key (families 00 and
01; not PLCSIM's family 03). ``create_subscription``, receiving notifications,
the credit the clients grant, and ``delete_subscription`` work against it as
against a PLC:

.. code-block:: python

   import struct

   db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
   # ... connect a client ...
   subscription_id = client.create_subscription(["8A0E0001.2", "8A0E0001.3.4.2"], cycle_ms=50)
   client.receive_subscription_notification(subscription_id)  # the initial values
   db.write(0, struct.pack(">h", 42))  # on the server side
   client.receive_subscription_notification(subscription_id)  # 8A0E0001.2: b"\x00\x2a"

What the emulator does:

- The session's CreateObject reply carries a second object id, the session's
  subscription container, as a real PLC's does. Subscriptions are created in it.
- An item is any address a read serves (see above): a ClassicBlob range or a symbol
  of ``register_symbolic_db``. An item the emulator cannot serve is sent once as an
  item error (status ``0x13``) and never with a value. Symbol CRCs are not checked.
- Every ``cycle_ms`` (at least 10 ms) the emulator samples the items. The first
  notification carries every item, later ones only the items whose value changed
  since the last notification, and a sample in which nothing changed sends nothing.
  Sampling reads the data block, so ``DataBlock.write`` and a change to
  ``DataBlock.data`` are both noticed.
- With a finite credit limit (the clients' default is 10) the emulator stops
  sending when the credit tick reaches the limit and continues when the client
  raises it; the clients do that on their own. The credit SetVariable gets no reply.
- ``delete_subscription`` stops one subscription; deleting the container stops all
  of them. A disconnect or ``Server.stop()`` ends the session and its subscriptions,
  and a client waiting for a notification then gets a connection error.
- Alarm subscriptions are refused with a non-zero return value.

The notification layout is that of a TIA Portal capture (GH-710), and the container
id that of a CPU 1215C capture. No capture shows the reply to a subscription
CreateObject beyond its return value and object id, the credit tick under a finite
limit, the item error record, whether a PLC sends unchanged items, or whether it
answers the credit SetVariable; there the emulator does what the clients expect.
Its notifications are not a timing model of a PLC.

TLS emulator
------------

Pass ``use_tls=True`` plus a PEM certificate and key to ``Server.start``. A
client connecting to that server must enable TLS and trust the test CA. Keep
test keys separate from credentials used by real controllers.

Reply IntegrityIds
------------------

In a V2 (TLS) session and in a SessionKey session the emulator answers a request
that carries an IntegrityId as a real PLC does: with the request's id plus the
request's sequence number, modulo 2\ :sup:`32`. The session activation is answered
with twice its sequence number and the S7-1200 challenge read with one plus it,
as captured on real controllers. Where the id goes in the reply does not change.
A request without an IntegrityId (the session setup write, the DeleteObject that
closes a session) and every reply in a SessionKey session with a PLCSIM key
(family 03) still carry the emulator's own per-function counter.

Password protection over TLS
----------------------------

A TLS emulator can report a protection level and check legitimation answers as a
password-protected S7-1500 or S7-1200 does. All of it is opt-in; without these
arguments the emulator answers as before.

.. code-block:: python

   from s7commplus import Client, Server
   from s7commplus.protocol import AccessLevel, ProtocolVersion

   server = Server(
       protocol_version=ProtocolVersion.V2,
       device_string="1;6ES7 512-1DK01-0AB0 ;V3.1",
       protection_level=AccessLevel.HMI_ACCESS,
       password="secret",
   )
   server.start(host="127.0.0.1", port=11020, use_tls=True, tls_cert="cert.pem", tls_key="key.pem")
   with Client() as client:
       client.connect("127.0.0.1", port=11020, use_tls=True, tls_ca="cert.pem")
       client.authenticate("secret")
       assert client.protection_level == AccessLevel.NONE

- ``device_string`` is sent as element 319 of a Struct ServerSessionVersion, as a
  real PLC sends it. The client picks the legacy (SHA-1 XOR) or the new
  (AES-256-CBC) exchange from its firmware version.
- ``protection_level`` is what each new session reports for
  ``Ids.EFFECTIVE_PROTECTION_LEVEL``.
- ``password`` (and ``username`` for the new exchange with a user) is what an
  answer must match. The emulator serves a fresh 20-byte challenge (or
  ``session_challenge``), and builds the expected answer with
  ``build_legacy_response`` or ``build_new_response`` and the session's TLS OMS
  exporter secret.
- A right answer lowers the session's level to ``legitimated_level`` (``0`` by
  default: a CPU 1512SP F-1 PN went from 3 to 0). A wrong one is refused with
  the return value a real PLC sends: ``0x2605990007CD0016`` for the legacy
  exchange, ``0x80008318FFFFFF9C`` (access denied) for the new one.

The emulator does not refuse reads or writes at a high protection level.
