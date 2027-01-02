Reading, writing, and browsing
==============================

Raw data blocks
---------------

Read and write non-optimized DB regions by byte offset:

.. code-block:: python

   import struct

   from s7commplus import Client
   from s7commplus.protocol import DataType

   with Client() as client:
       client.connect("192.168.1.10")

       temperature = struct.unpack(">f", client.db_read(1, 0, 4))[0]
       client.db_write(
           db_number=1,
           start=4,
           data=struct.pack(">f", 21.5),
           datatype=DataType.REAL,
       )

The write datatype must match the PLC target. ``BLOB`` preserves raw-byte
compatibility but is not a generic replacement for scalar datatypes.

Batch operations
----------------

Batching reduces request overhead and preserves item order:

.. code-block:: python

   from s7commplus.protocol import DataType

   values = client.db_read_multi(
       [
           (1, 0, 4),
           (1, 4, 4),
           (2, 0, 1),
       ]
   )

   client.db_write_multi(
       [
           (1, 0, b"\x00\x00\x00\x2a", DataType.DINT),
           (2, 0, b"\x01", DataType.BOOL),
       ]
   )

``db_read_multi``, ``db_write_multi``, ``read_symbolic_multi``, ``read_tags``
and ``write_tags`` split a large batch over several requests of at most
``client.max_items_per_request`` items (default 50; ``0`` sends a batch in one
request). A CPU 1215C FW V4.2 refuses a read of more than 50 items, whatever its
size. The requests go out in order and the results come back in item
order. A split read has up to ``client.max_parallel`` requests (default 8) on
their way at once, which saves most of the waiting on a slow link; ``1`` waits
for each reply before the next request, as writes always do. Other requests of
the same client, from other threads or tasks, wait until such a read is done. If
a reply fails or times out while others are due, the client closes the session. ``db_read_multi`` returns ``b""`` for an item the PLC could not read,
including each item of a request the PLC refused as a whole.

They also keep each request frame within ``client.max_request_bytes`` (default
900; ``0`` disables the check). The frame is counted from the S7CommPlus frame
header to its trailer: the 14-byte request header, the payload, the IntegrityId
at its 5-byte maximum and, on a V1 SessionKey session, the 33-byte HMAC. The TLS
record, COTP and TPKT around it are not counted. A larger request makes the PLC
drop the connection: on PLCSIM Advanced V8 (CPU 1511, FW V2.9) a read with a
1034-byte payload (a frame of about 1060 bytes) did, while one with an 834-byte
payload (about 860 bytes) was answered. Real hardware has not been measured. An
item too large for one request on its own, such as a long string or byte block,
raises ``ValueError`` before anything is sent; write it in parts, or raise the
limit for a PLC that accepts larger requests.

A write split over several requests is not atomic. The PLC writes every item it
does not refuse, and a refused item does not stop the batch: ``db_write_multi``
raises :class:`~s7commplus.error.S7WriteError` after the last request, whose
``item_errors`` maps the 1-based position of each refused item in the whole
batch to its PLC error. A connection, timeout or protocol failure after the
first request stops the batch: ``db_write_multi`` raises ``S7WriteError`` from
that failure, and ``write_tags`` returns its results with that error on every
tag it could not confirm. The error's ``unknown`` positions may or may not have
been written; its ``not_sent`` positions were never sent. A failure of the first
request propagates unchanged, as for a single request.

Controller areas
----------------

``read_area`` and ``write_area`` accept an S7CommPlus area relation ID rather
than a DB number. These lower-level methods are useful when the area ID is
known from browsing or a protocol trace.

Optimized blocks and symbolic access
------------------------------------

Byte offsets are not stable for optimized data blocks. ``browse`` discovers
the symbol tree and returns a flat list containing each variable's name,
datatype, offsets, and ``access_sequence``:

.. code-block:: python

   variables = client.browse()
   for variable in variables:
       print(
           variable["name"],
           variable["data_type"],
           variable["access_sequence"],
       )

Each entry also has the settings TIA Portal's block editor shows for the tag, as
``True`` or ``False``: ``retain``, ``accessible`` and ``writable`` (from HMI, OPC UA and
the Web API) and ``visible`` (in HMI engineering). A :class:`~s7commplus.SymbolicTag`
from ``resolve_tag`` has them as attributes. A tag inside a struct, UDT, array or DTL has the
settings of the block's own member that holds it. ``attribute_flags`` and
``bitoffsetinfo_flags`` are the raw flags of that member. The settings only inform:
the client reads and writes a tag whatever they say.

.. code-block:: python

   retained = [variable["name"] for variable in variables if variable["retain"]]

In a large program, name the data blocks that you need, by name or number:

.. code-block:: python

   variables = client.browse(datablocks=["Data_block_1", 12])

It gives the same entries as a browse of the whole program, for those blocks only,
without the I, Q, M, timer and counter areas. The client then asks for the type info
of those blocks one type at a time, so no reply grows with the size of the program. A
PLC that does not answer for one type is asked for the type info of the whole program.
A name or number that no data block has raises ``KeyError``, and a block with no type
info, such as one in load memory only, raises ``S7RequestError``.

An access sequence contains a hexadecimal access-area ID followed by the LID
path. Convert it for ``read_symbolic`` as follows:

.. code-block:: python

   target = next(item for item in variables if item["name"] == "Data_block_1.temperature")
   area_hex, *lid_hex = target["access_sequence"].split(".")

   raw = client.read_symbolic(
       access_area=int(area_hex, 16),
       lids=[int(value, 16) for value in lid_hex],
   )

For application code, the name-based catalog API keeps that address and type
metadata together and uses the PLC datatype when encoding writes:

.. code-block:: python

   import struct

   tag = client.resolve_tag("Data_block_1.temperature")
   print(tag.softdatatype, tag.array_dimensions, tag.symbol_crc)

   raw = client.read_tag(tag.name)
   temperature = struct.unpack(">f", raw)[0]
   client.write_tag(tag.name, struct.pack(">f", 21.5))

``read_tags`` and ``write_tags`` batch multiple names and return one
:class:`~s7commplus.TagResult` per requested item. Inspect ``result.success``,
``result.value``, and ``result.error`` instead of losing successful items when
the PLC rejects another item in the same request:

.. code-block:: python

   results = client.read_tags(
       ["Data_block_1.temperature", "Data_block_1.pressure"]
   )
   for result in results:
       if result.success:
           print(result.tag.name, result.value)
       else:
           print(result.tag.name, result.error)

The catalog is cached for the connection. Call ``refresh_tag_catalog`` to
browse immediately or ``invalidate_tag_catalog`` to force a browse on the next
name lookup. Named reads and writes send SymbolCRC 0, which disables the PLC's
layout check: the ``symbol_crc`` reported by a browse is per-entry type
metadata, not the access-path CRC the PLC validates, and real CPUs reject it.
Failed items are reported per tag and not retried automatically unless
``auto_refresh_tags`` is set (see below); after a download that changes the PLC
layout, call ``refresh_tag_catalog``. Unknown
names and unsupported PLC datatypes raise before a request is sent.

Raw values use the layout a read returns. A STRING is written as the bytes
``[max length, length, characters...]`` and a WSTRING the same as big-endian
UINTs, both padded with zeros to the declared length (``tag.string_length``),
and a DATE_AND_TIME as its eight BCD bytes. ``write_tags`` sends a CHAR as a
USINT, a STRING and a WSTRING as USINT and UINT arrays of that layout, and a
DATE_AND_TIME as an array of its eight bytes. An S7-1500 (CPU 1512SP-1 PN,
FW V2.9 with TLS) and PLCSIM Advanced V8 (CPU 1511, FW V2.9 with TLS and FW
V2.8 without) accept these forms and read the values back. Both refuse the
scalar forms 0.3.0 and earlier sent (a CHAR as a BYTE, a STRING or WSTRING as an S7STRING
or WSTRING PValue, a DATE_AND_TIME as a TIMESTAMP), which are no longer
available. An S7-1200 has not been checked.

``refresh_caches_if_program_changed()`` checks before rebuilding: it compares the
PLC's data-block list with the one the catalog was built from and, if that is
unchanged, each cached data block's type-info modification time (one small
EXPLORE per block), and rebuilds the catalog only when something changed. A
recorded time that no longer answers counts as a change, since a download may
have replaced the type-info object. The check narrows the window in which a
stale address is used; it does not close it:

- a change confined to a nested UDT or the PLC tag table may not show in the
  block's own modification time;
- an instance DB moved to another FB keeps its name, number and RID, and only
  its old type-info object is checked;
- a block whose time the PLC does not report is checked by block list only (the
  time was seen on PLCSIM Advanced V8.0, CPU 1511, FW V2.9, and on a CPU 1215C,
  FW V4.2, where 12 of 54 data blocks did not report it).

So call ``refresh_tag_catalog()`` after a known download, and
``refresh_caches_if_program_changed()`` before writing after a possible one: a
write to a stale address can succeed on whatever variable is there now.

Set ``client.auto_refresh_tags = True`` to run that check automatically when a
tag read reports a failed item or a name is not in the catalog. If the program
changed, the client rebuilds the catalog and resolves and reads the names again,
once. The check runs at most once per call, not when the call has just browsed
the catalog, and not within 10 seconds of the previous automatic check, so a tag
that keeps failing or a misspelt name does not add 1 + N requests (N data
blocks) to every poll. A failed read carries no PLC error code, so any failure
triggers it. A write that reached the PLC is never resent, because a stale
address may already have written another variable; only an unknown name, before
anything is sent, is re-resolved.

The async client provides the same methods as coroutines, except
``invalidate_tag_catalog``, which is immediate:

.. code-block:: python

   raw = await client.read_tag("Data_block_1.temperature")
   results = await client.write_tags(
       {"Data_block_1.temperature": struct.pack(">f", 21.5)}
   )

Typed values
~~~~~~~~~~~~

``read_value`` and ``write_value`` work with Python values instead of raw
bytes. A name can be a single tag, or a struct, UDT instance, DTL or array:
those are read as one batch of all their leaves (split over several requests
like ``read_tags`` when it is large) and returned as a ``dict`` or ``list`` (a
DTL as a ``datetime``), and written back the same way:

.. code-block:: python

   import datetime

   temperature = client.read_value("Data_block_1.temperature")   # float
   recipe = client.read_value("Data_block_1.recipe")             # dict
   client.write_value("Data_block_1.temperature", 21.5)
   client.write_value("Data_block_1.recipe", {"speed": 120})     # only this member
   client.write_value("Data_block_1.stamp", datetime.datetime.now())  # a DTL

   speed, setpoints = client.read_values(["Data_block_1.recipe.speed", "Data_block_1.setpoints"])
   client.write_values({"Data_block_1.setpoints": [1.0, 2.0, 3.0], "Data_block_1.on": True})

The values map as follows:

==================================================  ==========================================
PLC type                                            Python value
==================================================  ==========================================
BOOL                                                ``bool``
integers, BYTE, WORD, DWORD, LWORD                  ``int``
HW_*, OB_*, EVENT_*, CONN_*, DB_ANY/WWW/DYN         ``int``
PORT, RTM, PIP, AOM_IDENT, OPC_UA_*                 ``int``
REAL, LREAL                                         ``float``
CHAR, WCHAR, STRING, WSTRING                        ``str`` (CHAR and STRING as Latin-1)
DATE                                                ``datetime.date``
TIME, LTIME, S5TIME                                 ``datetime.timedelta``
TIME_OF_DAY, LTOD                                   ``datetime.time`` (naive)
DATE_AND_TIME, LDT, DTL                             ``datetime.datetime`` (naive)
struct, UDT                                         ``dict`` of members
ARRAY                                               ``list`` (nested lists per dimension)
==================================================  ==========================================

A list's first element is the array's declared lower bound, so ``[-2..2]``
reads as five elements. When writing, a ``dict`` may give only some members and
an array may be given as a ``dict`` of index to value; a ``list`` must hold every
element. Nanosecond types (LTIME, LTOD, LDT, DTL) are truncated to the
microseconds Python's types hold; write an ``int`` of nanoseconds (milliseconds
for TIME, TIME_OF_DAY and S5TIME) to set an exact value.

No PLC date or time type stores a time zone. Values are read as naive
``datetime`` and ``time`` objects, and writing an aware one raises
``ValueError`` instead of silently shifting or dropping its offset; convert it
first, for example with ``value.astimezone(datetime.timezone.utc).replace(tzinfo=None)``.
The accepted ranges follow the TIA Portal data type documentation: DATE
1990-01-01 to 2168-12-31, DATE_AND_TIME 1990 to 2089, LDT and DTL 1970-01-01
to 2262-04-11 23:47:16.854775807, STRING up to 254 and WSTRING up to 16382
characters. REAL and LREAL also take infinities and NaN. DATE, DATE_AND_TIME
and LDT were written and read back at both ends of their ranges, and REAL and
LREAL with infinities and NaN, on an S7-1200 (FW V4.7) and two S7-1500s (FW
V2.9 and V4.1); the STRING and WSTRING maximums were not.

A value the PLC type cannot hold (the wrong type, out of range, carrying a time
zone, or a string longer than its declared length) raises ``TypeError`` or
``ValueError`` naming the leaf before anything is sent, and a PLC rejection
raises ``RuntimeError`` naming the failed tags. A STRING or WSTRING whose
declared length the catalog does not give also raises ``ValueError`` before
anything is sent, since its header and padding follow that length. Writes are
never retried, and a write batch split over several requests is not atomic, as
for ``write_tags``.

TIA Portal's "Accessible from HMI/OPC UA/Web API" and "Writable from
HMI/OPC UA/Web API" settings (``ExternalAccessible`` and ``ExternalWritable``
in an exported block) do not restrict this client. On an S7-1200 (FW V4.7) and
two S7-1500s (FW V2.9 and V4.1), variables with either setting cleared were
browsed, read and written like any other, a whole struct marked not writable
included. Do not rely on them to protect a variable; use the CPU's protection
level or user management instead.
With ``auto_refresh_tags`` set, a name not in the catalog runs the program-change
check described above once (with the same 10-second limit) and is looked up
again before anything is encoded or sent; a failed read item does too, through
``read_tags``. A struct or array is read with the members known when the call
started: if a refresh during the read changes them, a member that is gone
raises ``KeyError`` and a new one is left out until the next call.
Member names that themselves contain ``.`` or ``[`` nest one level deeper than
declared. ``TagResult.tag.decode_value`` and ``SymbolicTag.encode_value``
convert single raw values the same way.

Symbolic browsing and access remain experimental because observable behavior
varies across firmware versions. In particular, physical I/Q/M reads and
symbolic BOOL values can behave differently on some S7-1200 firmware.

Comments
--------

``get_comments`` reads the comments typed in TIA Portal for every data block
and process area, keyed by the names ``browse`` returns. It sends one EXPLORE
of the program and resolves the comments a block takes from elsewhere: a member
typed with a UDT or an FB gets that block's comments, and a DB declared of a UDT
gets the UDT's, with the DB's own comments taking precedence per language.

.. code-block:: python

   comments = client.get_comments()
   for variable in client.browse():
       print(variable["name"], comments.find(variable["name"]))

   comments.find("Motors.speed", "de-DE")   # one language
   comments.languages("Motors.speed")       # {"en-US": ..., "de-DE": ...}

``find`` falls back to the comment written on an array for each of its
elements (``"DB.values[3]"`` to ``"DB.values"``) and to the comment on a field
of a Struct or UDT array for that field in every element
(``"DB.motors[1].speed"`` to ``"DB.motors.speed"``). It returns ``None`` when
there is no comment, and a structure's members do not inherit its comment.

Without a language, ``find`` and ``comments[name]`` use the first language of
``comments.languages_present`` that the name has a text in. That tuple lists every
language in the order the comments first use it, so every name defaults to the same
language wherever it has a text in it. Pass a language to pick another one.

If a project language is missing from ``languages_present``, check the CPU
properties in TIA Portal under "General" > "Multilingual support". Activating a
language in the project is not enough: the PLC only holds the texts of the
languages assigned in that table. Assign the language there, then compile and
download the project again, which puts the CPU in STOP. TIA Portal limits how many
languages a CPU takes (2 on a CPU 1214C and 3 on a CPU 1511-1 PN in TIA Portal
V21.1). This was seen on a CPU 1214C with firmware V4.7 and on a CPU 1511-1 PN
simulated in PLCSIM Advanced; other CPUs and firmware versions may differ. The
titles and comments of ``block_properties`` depend on the same setting.

The method is experimental and verified on S7-1200 and S7-1500 V2 TLS sessions only.
Comments on the fields of a system type such as ``CREF`` are not resolved, and
V1 SessionKey sessions raise ``NotImplementedError``.

Block properties
----------------

``block_properties`` reads what TIA Portal shows in a block's "Properties"
dialog, by the block's name or number, and returns a
:class:`~s7commplus.BlockProperties`: name, number, programming language, load
and work memory in bytes, when the block, its interface and its data were last
changed and when it was last loaded (aware UTC ``datetime`` objects, with the
PLC's nanoseconds in the ``*_ns`` fields), the title and comment in every
language the PLC holds, and the header's author, family, user-defined ID and version.

.. code-block:: python

   props = client.block_properties("Data_block_1")   # or client.block_properties(1)
   print(props.number, props.load_memory, props.work_memory)
   print(props.last_loaded, props.title.get("en-US"), props.comment)

   fb = client.block_properties("Motor", block_type="FB")  # or block_type="FC" / "OB", by name or number

A number means a data block unless ``block_type`` says otherwise. ``block_type``
on the result is ``"DB"``, ``"FB"``, ``"FC"``, ``"OB"``, or ``"SFB"`` or ``"SFC"`` for a
system block, such as Program_Alarm or the blocks of the F-runtime. ``block_type="FB"``
and ``"FC"`` find a system block too when no other block has the name or number.
Only program-cycle, cyclic-interrupt, MC_Servo and MC_Interpolator OBs have been seen
on a PLC; another OB is not found (``KeyError``).

``is_failsafe`` says whether the block belongs to the safety program, and
``class_flags`` holds the PLC's flags it comes from. The objects that
``list_datablocks`` and ``program_objects`` return have ``block_type``,
``is_failsafe`` and ``class_flags`` too, without another request:

.. code-block:: python

   for block in client.program_objects():
       if block.is_failsafe and block.block_type:
           print(block.block_type, block.number, block.name)

For a data block, ``db_kind`` says what kind it is, a
:class:`~s7commplus.DataBlockKind`: ``"global"``, ``"instance"`` (the instance DB of
an FB, including the F-runtime DBs of a system FB), ``"udt"`` (a DB typed with a PLC
data type) or ``"technology_object"`` (the DB of a technology object such as a
SpeedAxis). ``db_type_name`` and ``db_type_number`` name the FB or UDT. They come
from the ``DatablockType`` element of the block's IdentES document; a document
without one falls back to the type-info RID in ``type_info_rid``. A technology
object is a block of its own class (4600), which ``list_datablocks`` and
``program_objects`` list as a data block. The technology object seen was one
SpeedAxis on a CPU 1512SP F-1 PN FW V4.1.6. Other system DBs have not been seen
on a PLC yet, so they read as ``"unknown"``, with the PLC's own name for the kind
in ``datablock_type``.

``knowhow_protected`` on a listed block comes from the ``KnowhowProtected``
attribute, which S7-1200 and S7-1500 CPUs send for every block as a WORD that is 0
when the block is not protected.

.. code-block:: python

   db = client.block_properties("Motor_DB")
   if db.db_kind == "instance":
       print(f"instance DB of FB{db.db_type_number} {db.db_type_name}")

Titles and comments are keyed by language tag (``"en-US"``, ``"de-DE"``); a
language not in the built-in table is keyed by its Windows LCID as a string. A
field is ``None`` when the PLC does not send it. TIA's "Created on" date is not
among the attributes the PLC sends, so it is not available.

It sends one EXPLORE of the block. A data block's name is first looked up with
``list_datablocks``, and an FB, FC or OB, by name or number, with
``program_objects``. The method is experimental: it was checked against S7-1500
only, data blocks on FW V1.8 without TLS, FW V2.9 and FW V3.0 over TLS, and FBs,
FCs and a program-cycle OB on FW V1.8 and FW V2.9. On a V1 SessionKey
session without the S7-1500 profile (``legacy_s7_1500``) it raises
``NotImplementedError``.

Identification and clock
------------------------

``read_identification`` returns a :class:`~s7commplus.PlcIdentification` with
what TIA Portal shows on the CPU's "General" diagnostics page: the article
number, serial number, hardware revision, full firmware version (``"V4.5.2"``),
plant designation, location identifier, installation date, additional
information and the CPU's name in the TIA project. It reads the CPU's PROFINET
I&M0 to I&M3 records and its name with one request each. A read the PLC refuses
leaves its fields ``None``: a password-protected CPU may answer only I&M0 before
a login. So does an empty I&M1 to I&M3 record, which a CPU 1214C (firmware
V4.7.3) with no project loaded returns.

``get_plc_time`` returns the PLC clock as an aware UTC ``datetime``, and
``set_plc_time`` sets it from an aware ``datetime``:

.. code-block:: python

    import datetime

    ident = client.read_identification()
    print(ident.serial_number, ident.firmware, ident.plant_designation)
    client.set_plc_time(datetime.datetime.now(datetime.timezone.utc))
    print(client.get_plc_time())

The identification read and the clock write follow TIA Portal V21 captures of a
CPU 1211C FW V4.5.2 and a CPU 1512SP F-1 PN FW V1.8.4; TIA follows the clock with a
subscription, so the clock read has no capture. The identification and the clock
read are tested on a CPU 1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 (with and
without TLS) and a CPU 1512SP F-1 PN FW V3.0.3 (TLS), and on a CPU 1211C FW V4.5.2.
The sync client set the clock on all four; the CPU 1211C and the V3.0.3 CPU refuse
it before a login.

Communication limits
--------------------

``get_communication_limits`` returns a :class:`~s7commplus.CommunicationLimits`: how many tags one read or
write request may hold, and how many subscriptions, subscribed tags and bytes of subscription memory the
CPU has and has left for all clients together:

.. code-block:: python

    limits = client.get_communication_limits()
    print(limits.tags_per_read, limits.subscriptions_free)

A CPU 1211C FW V4.7 allows 50 tags in a request, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6
allow 100, all with TLS. The method is experimental.

Blocks in their folders
-----------------------

``get_program_structure`` returns a :class:`~s7commplus.ProgramStructure` with the blocks, PLC data types and tag
tables of the program, each with the folders TIA Portal shows it in, its language and when it was last changed:

.. code-block:: python

    structure = client.get_program_structure()
    for block in structure.blocks:
        print("/".join(block.folder), block.name, block.block_type, block.language, block.modified)

    recipes = structure.in_folder("Data", "Recipes")

It is experimental, and tested on the same three CPUs. An S7-1200 lists no tag tables.

Traces and watching a block
---------------------------

A trace records tags in the PLC when its trigger comes. ``get_traces`` lists the trace jobs in the PLC and
``get_stored_traces`` the measurements saved on its memory card, those made by TIA Portal too:

.. code-block:: python

    for trace in client.get_traces(with_results=True):
        print(trace.name, trace.enabled, trace.completed, len(trace.samples))

``create_trace`` installs a trace job, ``set_trace_enabled`` starts it again or stops it, and ``delete_trace`` and
``delete_stored_trace`` remove one. ``create_block_watch`` has the PLC report the values inside a running block,
as TIA Portal's block editor shows them online:

.. code-block:: python

    watch = client.create_block_watch("FB10", request, trigger)
    try:
        result = client.receive_block_watch_result(watch, timeout=10)
        print(result.rlo(0), result.executions(0))
    finally:
        client.delete_block_watch(watch)

What a job records is in byte strings of an unpublished format, which this library sends and returns as they are.
Take them from a trace that TIA Portal made, e.g. ``Trace.request``, or from a recording of TIA Portal.

.. warning::

    All of this is experimental. On PLCs (a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN
    FW V4.1.6) only the read of the trace jobs was tested, and none had any. Creating, enabling and deleting
    jobs change the PLC and were never run on one.

Cycle time and memory usage
---------------------------

``get_cycle_time`` returns a :class:`~s7commplus.CycleTime` with the current, shortest
and longest cycle time in milliseconds, and the configured minimum cycle time and cycle
monitoring time. ``get_memory_usage`` returns a :class:`~s7commplus.MemoryUsage` with the
size of the load, work and retain memory and how much of it is in use, in bytes. An
S7-1500 also reports its work memory for code and for data apart; on an S7-1200 ``code``
and ``data`` are ``None``:

.. code-block:: python

    cycle = client.get_cycle_time()
    print(f"{cycle.current} ms, at most {cycle.longest} ms")

    usage = client.get_memory_usage()
    if usage.work is not None:
        print(usage.work.used, usage.work.free, usage.work.total)

TIA Portal follows these values with a subscription; the values follow its "Cycle time"
and "Memory" pages for a CPU 1512SP F-1 PN FW V1.8.4 and a CPU 1215C FW V4.0. A CPU 1211C
FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6, all with TLS, answer
the same reads.

Data block snapshots and start values
-------------------------------------

``take_snapshot`` reads all values of a data block at once, and ``load_snapshot`` writes them back
later, as TIA Portal's "Snapshot of the actual values" and "Load snapshots as actual values" do.
``reset_to_start_values`` sets the block to the start values in the PLC, those of its last download:

.. code-block:: python

    client.connect("192.0.2.1", use_tls=True, tls_ca="plc-ca.pem", session_role=1)
    snapshot = client.take_snapshot("Recipe")   # or client.take_snapshot(8)
    ...
    client.load_snapshot(snapshot)
    client.reset_to_start_values("Recipe")

.. warning::

   Loading and resetting overwrite every value of the block, the retentive ones too, also while the
   program runs, and are experimental. Try them on a controller where that is safe.

Loading and resetting need ``session_role=1`` (see :ref:`session-role`); taking a snapshot does not. They
were tested with one block of 268 bytes, which got its old values back:

- CPU 1511-1 PN FW V2.9.9 and CPU 1512SP F-1 PN FW V4.1.6, both with TLS: they work with role 1. The first
  one refuses them without a role; the second was not tried without one.
- CPU 1211C FW V4.7, with TLS: it refuses them, with and without role 1, before anything is written. No other
  S7-1200 was tried.

The :class:`~s7commplus.DataBlockSnapshot` holds the PLC's own bytes. Your program keeps it: the PLC
stores no copy and TIA's snapshot column does not show it. It loads only into the block it was taken
from, and only as long as the layout of that block is the same; otherwise ``load_snapshot`` raises
``ValueError`` and writes nothing.

The values go out in up to three requests: the classic, the retentive and the other values. A part
that does not fit in one request, about 850 bytes with the default ``max_request_bytes``, raises
``ValueError`` before anything is sent, because no PLC has been seen taking a larger one. Taking a
snapshot has no such limit.

Snapshots and start values were read from a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP
F-1 PN FW V4.1.6, all with TLS.

Station name and network parameters
-----------------------------------

``get_station_name`` returns the name of the CPU in the TIA project (the
station, attribute 233 of the CPU object), or ``None`` when the CPU sends none.
``get_network_parameters`` returns a :class:`~s7commplus.NetworkParameters` with
the IP address, subnet mask and router of the CPU's first PROFINET interface and
its PROFINET device name:

.. code-block:: python

    print(client.get_station_name())
    net = client.get_network_parameters()
    print(net.ip_address, net.subnet_mask, net.router, net.device_name)

Both read the CPU with one EXPLORE each. The network parameters are object
0x4D (class 3589), attribute 3586: records of key 4097 (address, mask and
router) and 4100 (device name). A router of ``"0.0.0.0"`` means none is set.
No MAC address is sent anywhere in these objects. The layout was read from a
CPU 1211C FW V4.7, a CPU 1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 and a
CPU 1512SP F-1 PN FW V4.1.6, which all send it the same way.

CPU state and blocks
--------------------

The clients expose ``get_cpu_state``, which returns ``"RUN"``, ``"STOP"`` or
``"UNKNOWN"``.

``upload_block`` and ``download_block`` raise ``NotImplementedError`` and send
nothing. Their requests were guesses that follow no captured exchange and were
never checked against a PLC.

``set_plc_operating_state`` stops or starts the CPU and waits until it reports
the new state:

.. code-block:: python

    from s7commplus.protocol import OperatingStateRequest

    client.set_plc_operating_state(OperatingStateRequest.STOP)  # waits up to 20 s
    client.set_plc_operating_state(OperatingStateRequest.RUN, timeout=60)

It raises ``S7ReturnValueError`` when the PLC refuses the request and
``S7TimeoutError`` when the CPU does not report the state within ``timeout``
(``None`` does not wait). A PLC that does not report its state (``"UNKNOWN"``)
is not waited for. STOP and RUN are confirmed on five CPUs: a CPU 1211C FW
V4.7, a CPU 1511-1 PN FW V2.9, a CPU 1512C-1 PN FW V2.9, and two CPU 1512SP F-1
PN at FW V2.6 (without TLS) and V4.1 (`issue #8
<https://github.com/gijzelaerr/s7commplus-python/issues/8>`_). ``RESET_RETENTIVE`` and
``RUN_REDUNDANT`` are untested and refused without sending anything. A STOP
request halts the PLC program, so use it only where that is safe.

``request_operating_state`` sends the same request without checking the answer
or waiting, and returns an :class:`~s7commplus.OperatingStateChange` with the
request bytes, response bytes and ReturnValue, for recording the exchange. See
:doc:`real-plc-testing` for the gated acceptance scenario that drives and
records it.
