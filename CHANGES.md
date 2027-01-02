CHANGES
=======

0.12.0 (2027-01-02)
-------------------

A TLS connection now checks the PLC's certificate by default, so TLS connections
without a CA or a fingerprint need a change. Large reads are 3 to 7 times faster
over a slow network. New functions read CPU usage, text lists, alarm classes and
the block folders, save and restore data blocks, and manage traces.

### Upgrading from 0.11.0

* **Breaking:** `connect()` with `use_tls=True` or `"auto"` needs `tls_ca` or
  `tls_cert_fingerprint`, and raises `ValueError` without one. It used to accept
  any certificate. Connect once on a network you trust with
  `s7commplus state --host HOST --tls-insecure`, which prints the certificate's
  fingerprint, and pass that as `tls_cert_fingerprint`. To keep the old
  behaviour, pass `tls_allow_untrusted=True`; someone on the network can then
  pose as the PLC and read the password (#366).
* On the command line `--tls` needs `--tls-ca`, `--pin` or the new
  `--tls-insecure` (#366).
* Home Assistant users of ha-s7 must update that integration to 0.7.0 first:
  0.6.0 and older cannot connect over TLS with this release.
* The clients no longer ask the PLC for `ServerSession.Role` 1, the role TIA
  Portal uses, so that an S7-1200 need not refuse one of the two while the other
  is connected. Pass `connect(session_role=1)` for the old behaviour (#348).
* `BlockProperties.block_type` of a system block such as `Program_Alarm` is now
  `"SFB"` or `"SFC"`, not `"FB"` or `"FC"` (#358).

### New features

All of these are experimental.

* `browse()` entries and `SymbolicTag` have `retain`, `accessible`, `writable`
  and `visible`, the settings TIA Portal shows for the tag, and the raw
  `attribute_flags` and `bitoffsetinfo_flags` (#357).
* `ProgramObject` and `BlockProperties` have `is_failsafe` and the raw
  `class_flags`, and `ProgramObject` has `block_type`. `block_properties()` finds
  system blocks with `block_type="SFB"` and `"SFC"`, and the OBs MC_Servo and
  MC_Interpolator (#358).
* `get_cycle_time()` and `get_memory_usage()` read the CPU's cycle time and its
  use of load, work and retain memory. `s7commplus info` shows them (#359).
* `take_snapshot()`, `load_snapshot()` and `reset_to_start_values()` save a data
  block's values, put them back, and set a block to its start values. Loading and
  resetting need `connect(session_role=1)`. They work on a CPU 1511-1 PN FW V2.9.9
  and a CPU 1512SP F-1 PN FW V4.1.6; a CPU 1211C FW V4.7 refuses them (#360, #361).
* `get_text_lists()`, `get_languages()` and `get_alarm_texts()` read the PLC's
  text lists, languages and configured alarm texts. `read_alarms()` and
  `receive_alarm_notification()` accept `text_lists` to fill in texts that name a
  text list (#364).
* `get_alarm_classes()` reads the alarm classes, and `Alarm.hmi` has the priority,
  class and producer of an alarm (#364).
* `get_communication_limits()` reads how many tags a request may hold and how many
  subscriptions are free (#364).
* `get_program_structure()` reads blocks, data types and tag tables with their
  TIA Portal folders (#364).
* `get_traces()` and `get_stored_traces()` read trace jobs and saved measurements,
  and `create_trace()`, `set_trace_enabled()`, `delete_trace()` and
  `delete_stored_trace()` manage them. The managing calls are **untested on a real
  PLC**; they have run on the emulator only (#365).
* `create_block_watch()` and `receive_block_watch_result()` report the values
  inside a running block. They are **untested on a real PLC** too (#365).

### Improvements

* A large `db_read_multi()`, `read_symbolic_multi()` or `read_tags()` sends up to
  `client.max_parallel` (default 8) requests before the first reply, which made
  reading 3000 tags over a VPN 3 to 7 times faster. Set it to `1` for the old
  behaviour (#368).

### Bug fixes

* `db_read`, `db_write`, `db_read_multi` and `db_write_multi` raise `ValueError`
  for a data block number that is not 1 to 65535, before anything is sent. They
  cut the number to 16 bits, so a write to DB65537 changed DB1 (#367).
* A password login without TLS works on firmware that advertises a newer
  SystemOMS version, as reported for a CPU 1214C FW V4.7 (#363).
* `read_identification()` and `s7commplus info` work on a CPU without a project,
  which returns empty I&M1 to I&M3 records (#355).
* `get_station_name()` reads names with letters outside ASCII correctly (#350).
* Alarm texts understand tokens with a type, such as `@3W%d@`, and `%X` and `%u`
  show a negative value as the unsigned number of its bytes (#364).
* An alarm whose text shows an infinite value as a whole number no longer makes
  reading alarms fail (#351).

0.11.0 (2026-12-25)
-------------------

`browse()` can read only the data blocks that you name, and browsing a program
takes fewer requests. No application changes are needed.

### New features

* `browse(datablocks=...)` browses only the data blocks that you name, by name
  or number, given as a list, tuple or set. It reads the types of those blocks
  one by one, so no reply grows with the size of the program (#345, #346).

### Improvements

* `browse()` and `refresh_tag_catalog()` read the type information ids of the
  data blocks in batches, not with one read for each block (#345).

### Bug fixes

* `db_read()`, `db_read_multi()` and `read_area()` raise `S7RequestError` when
  the answer is not the size that was asked for, instead of returning it (#344).
* A split SessionKey reply whose later fragments each carry only an HMAC of
  their own is accepted from an S7-1200 only (#343).

### Server emulator

* It answers an EXPLORE of one type of its type information (#345).
* It answers a TLS client that sends its Finished and its first request in one
  COTP data unit; it waited for another unit, and the client timed out (#342).

0.10.1 (2026-12-24)
-------------------

`refresh_tag_catalog()` handles programs with large arrays without using memory
for every array element. No application changes are needed.

* `refresh_tag_catalog()` builds a catalog that looks names up in the program's
  type graph, so a large array costs no catalog entry per element. `resolve()`,
  `members()`, `len()` and iteration give the same tags as before. A program
  where two paths can give one tag name, such as a member `a.b` beside a struct
  `a`, is still indexed tag by tag (#338).
* The `docs` extra now needs Python 3.13 or newer; on older versions it installs
  nothing. The library itself still supports the same Python versions (#339).

0.10.0 (2026-12-23)
-------------------

An S7-1200 on FW V4.0 connects, and so do password logins on every S7-1200 G2.
Both clients take a user name for the PLC's local users (UMAC), read the station
name and network parameters, and tell instance, UDT and technology object data
blocks apart. Block names with letters such as ß are read correctly, and the
offsets of Bools in data blocks are fixed. The emulator behaves much more like a
real PLC.

### Upgrading from 0.9.0

Most applications need no changes. Check the following if you use them:

* `browse()` reports other bit offsets for Bools that are top-level members of a
  data block; the old ones could point at the wrong bit. Code that stored them
  should browse again (#310).
* `list_datablocks()`, `program_objects()` and `browse()` include technology
  object data blocks, such as a SpeedAxis (#324).
* `knowhow_protected` in `program_objects()` was `True` for every block. It is
  now `True` only for blocks that are protected (#324).
* The emulator's `register_db()` and `DataBlock.add_variable()` raise
  `ValueError` for a bit offset on a type other than Bool, a byte offset over
  65535, a name over 255 bytes in UTF-8, or a block whose type info clashes with
  one registered with `register_symbolic_db()` (#301).
* The VLQ decoders raise `TypeError` instead of `ValueError` for a float
  `offset` with an empty buffer (#282).

### New features

* `connect()` on both clients takes a keyword-only `username` for a login of the
  PLC's local user management (UMAC). It needs `password` and TLS, and
  `reconnect()` and `auto_reconnect` use it again. A PLC that supports only the
  legacy exchange raises `S7ConnectionError` instead of logging in with the
  password alone; `authenticate(password, username)` does the same (#302).
* `get_station_name()` and `get_network_parameters()` on both clients return the
  CPU's station name and a `NetworkParameters` with the IP address, subnet mask,
  router and PROFINET device name of the first interface (#298, #323).
* `block_properties()` reads FBs, FCs and OBs with `block_type="FB"`, `"FC"` or
  `"OB"`. `BlockProperties` gains `block_type`, `db_kind`, `db_type_name`,
  `db_type_number`, `datablock_type` and `type_info_rid`, and the new
  `DataBlockKind` tells global, instance, UDT-typed and technology object data
  blocks apart (#303, #324).
* `list_datablocks()` and `program_objects()` entries carry `type_info_rid` and
  `db_kind` (#297, #316).
* Command line: `--username` and `S7COMMPLUS_USERNAME` log in as a user, with a
  password prompt when none is given (#302). `--timeout` sets the time for the
  connection setup (#304), and `--connection-type` the client role to connect as,
  `hmi`, `es` or `pg` (#312).
* `devices.device_name()` and `device_family()` know every CPU in TIA Portal
  V21.1's catalog (#327).
* Encoding and decoding are faster: polling 20 tags with `read_tags()` takes
  about 60% less client CPU for building and parsing (#282). `browse()` and
  `refresh_tag_catalog()` look up each type once instead of once per array
  element, and `typeinfo.SymbolTree` resolves, lists and counts names without
  expanding arrays (#331, #332).

### Bug fixes and hardening

* An S7-1200 on FW V4.0 that advertises no public key connects. Checked read-only
  on a CPU 1215C (6ES7 215-1HG40-0XB0) (#299, #335).
* Password legitimation works for the S7-1200 G2 CPUs whose order numbers do not
  end in `50-0XB0` (CPU 1216C and 1217C G2 and every SIPLUS G2) and for SIPLUS
  RAIL CPUs (`6AG2`). They connected without the password being sent (#327).
* Password legitimation also picks a mode for SINUMERIK ONE order numbers
  starting with `6FC5 317`, treated as an S7-1500. Not yet confirmed on a device
  (#266, #281).
* `connect(password=...)` without TLS no longer fails on an S7-1500 that reports
  the session as already legitimized, such as a CPU 1517-3 PN/DP FW V3.1 without
  access protection. The password is then not sent, and a warning says so if the
  PLC still restricts access (#34, #277).
* `authenticate()` with the right password works after a refused one on the same
  connection, on firmware with the new legitimation (#308).
* A PLC that advertises only its key family (`"00"` or `"01"`) is probed with
  that family's bundled keys when `allow_legacy_key_fallback` is set, instead of
  failing (#321).
* Block names that a PLC sends in UTF-8, such as `Fußbodenheizung1_DB` from an
  S7-1200, are no longer read as Latin-1 in `list_datablocks()`,
  `program_objects()`, `browse()` and `get_comments()`. `block_properties()`
  falls back to Latin-1 for names that are not UTF-8 (#325, #326).
* `browse()` reports the right bit offsets for a Bool that is a top-level member
  of a data block (#310).
* On a V1 SessionKey session the protection level of a CPU 1214C FW V4.2 is
  reported, and a refused protection-level, legitimation, renewal,
  identification or clock read reports the PLC's return value instead of an
  IntegrityId (#293).
* A notification that arrives during a SessionKey renewal no longer closes the
  session with an integrity error (#317).
* `resubscribe()` no longer forgets a subscription it could not restore, and
  `resubscribe()` and `delete_subscription()` no longer mix up subscriptions when
  a PLC reuses an id after a reconnect. `SubscriptionRegistry.mark_restored()`
  also accepts the `SubscriptionSpec` (#317, #318).
* `refresh_caches_if_program_changed()` no longer browses again on every call
  when the PLC leaves out the modification time of more than one block's type
  information (#309).
* `server_session_roles` reports the roles when the PLC sends them without the
  Role attribute (#309).
* `get_cpu_state()` reads the operating state of S7-1500 CPUs with FW V1.8, which
  set flag 0x80 on their values. Subscription notifications decode arrays of
  BLOBs, and `block_properties()` steps over relations inside a block (#307).
* `parse_alarm_notification()` reports the change counter that follows a
  timestamp, not 0 (#306).
* Type-safe BLOBs with flags 0 are read, so a full EXPLORE of the CPU object
  works on an S7-1200 FW V4.7 and S7-1500s on FW V2.9 and V4.1 (#322).

### Server emulator

* Data subscriptions work against the emulator: `create_subscription()`,
  notifications on changes, credits and `delete_subscription()`. Alarm
  subscriptions are refused (#294).
* `browse()` and reads and writes by name work on blocks registered with
  `register_db()`, which also takes `(type_name, byte_offset, bit_offset)` for a
  Bool (#291, #301). A STRING or WSTRING read by name comes back as an array, as
  a PLC sends it (#301).
* It can act as a password-protected PLC over TLS, with the new `Server`
  arguments `device_string`, `protection_level`, `password`, `username` and
  `legitimated_level` (#285).
* `classic_handler` hands classic S7 connections on the same port to another
  server, for example python-snap7's, with `s7commplus.server.forward_to()`
  (#283).
* Data blocks can be registered with `read_only=True` (#290), and
  `register_program_object()` takes a block `number` (#303).
* Replies end with the IntegrityId and fill bytes a real PLC sends, on TLS and
  SessionKey sessions (#284, #286, #288, #289, #292).

0.9.0 (2026-12-09)
------------------

New ways to read what a PLC holds: the CPU's identification and clock, a data
block's properties, and the TIA Portal comments of every variable. `browse()`
gives the right offsets for arrays of WSTRING and for arrays of structs in
optimized DBs, S7-1500 CPUs that advertise no SessionKey connect without TLS,
and a wrong password without TLS is refused. Python 3.11 is now the minimum.

### Upgrading from 0.8.1

Most applications need no changes. Check the following if you use them:

* s7commplus now needs Python 3.11 or newer. Python 3.10 stopped receiving
  security fixes in October 2026. On Python 3.10, pip keeps installing 0.8.1
  (#280).
* `BlockInterface.kind` is typed `str | None` instead of `SourceKind | None`.
  Its values are unchanged, and `SourceKind` still lists the kinds recognized.
  Code that passes `kind` where a `SourceKind` is expected needs a check against
  `get_args(SourceKind)` or a `cast` (#237).
* In a standard-access DB, the `opt_address` of the elements of an array of
  structs changes (`GT_Array_Std.FlagArr[1].Flag` goes from 180 to 179). Use
  `nonopt_address` for standard-access DBs: `opt_address` does not describe
  their bytes (#271).
* `connect()` raises `S7ProtocolError` instead of `ValueError` when the PLC's
  CreateObject reply is malformed (#273).

### New features

* `s7commplus info` prints the PLC's module, article number, firmware, CPU
  state, protocol, TLS, SessionKey, protection level and OMS versions, also as
  `--json`. `Client.device_info` and `Client.session_key_fingerprint` (also on
  `AsyncClient`), `DeviceInfo` and `parse_device_string` are new. A
  CreateObject status such as `SESSION_PRE_LEGITIMIZED` is logged at INFO, not
  as a warning (#260).
* `read_identification()` on both clients returns a `PlcIdentification`: the
  CPU's serial number, full firmware version, hardware revision, plant
  designation, location, installation date, additional information and module
  name. `get_plc_time()` and `set_plc_time()` read and set the PLC clock.
  `s7commplus info` shows the identification, and the new `s7commplus time`
  command reads the clock or sets it with `--set`. `auto_reconnect` retries
  `read_identification` and `get_plc_time` too (#262).
* `block_properties()` on both clients returns a `BlockProperties`
  (experimental): a data block's name, number, language, load and work memory,
  modification and last-load times, multi-language title and comment, and
  header author, family, user-defined ID and version (#275).
* `get_comments()` on both clients (experimental) returns the TIA Portal
  comments of every data block and process area as a `Comments` mapping, keyed
  by the names `browse()` returns. `Comments.find()` falls back to the comment
  of the array or field a variable belongs to, and `Comments.languages()` gives
  the text `find()` would for each language. It runs on TLS sessions and on
  `legacy_s7_1500` SessionKey sessions (#237, #274). Comments resolve in linear
  time, so large data blocks with many comments are fast (#263).
* Password legitimation over TLS picks a mode for SINUMERIK ONE order numbers
  (`6FC5 5xx`), treated as an S7-1500. Not yet confirmed on a device (#266,
  #268).
* For the emulator and lower-level work: `blob_decompressor.compress_blob()`
  compresses a document against a preset dictionary and ends it with the
  Adler-32 trailer a PLC sends (#237, #273). `BlockInterface.from_streams()`,
  `BlockInterface.from_tag_xml()`, `Member.typed_block`,
  `Server.add_explore_document()`, `typeinfo.PROCESS_AREAS`,
  `codec.encode_pvalue_sparse_blobs()` and `codec.encode_pvalue_sparse_wstrings()`
  are new. The emulator answers an EXPLORE of a data block's RID with the
  block's properties (#237, #275).

### Bug fixes and hardening

* On a V1 SessionKey session without TLS, `connect(password=...)` raises
  `S7AuthenticationError` for a wrong password that the PLC refuses with the
  failure flag clear, as a CPU 1512C-1 PN FW V2.9 does. It used to connect
  without the access the password should give (#34, #267).
* S7-1500 CPUs that advertise no SessionKey, seen on FW V1.8.4, connect
  without TLS: the client probes the bundled S7-1500 keys, as TIA Portal uses
  that key (#258).
* `read_alarms()` works on S7-1500 CPUs with FW V1.8, which send alarm
  associated values as type-safe BLOBs with flags 0x83 (#259).
* `set_plc_time()` on an S7-1200 without TLS no longer raises
  `S7ReturnValueError` after the PLC set its clock: the client now reads the
  ReturnValue first in an S7-1200's SetVariable reply (#265).
* `explore()` keeps its attribute list on a `legacy_s7_1500` session. A CPU
  1512SP F-1 PN FW V1.8 reset the connection on the V1 layout (#274).
* `browse()` reports the right offsets for the elements of an array of WSTRING,
  which were spaced as if it were an array of STRING (#269).
* `browse()` gives the right `opt_address` for the elements of an array of
  structs in an optimized DB when the struct is smaller there than in a
  standard-access DB, such as a struct of one Bool. The elements could overlap
  the members after the array (#271).
* Negative signed VLQs are encoded in the shortest form, as the PLC sends them.
  The most negative value of each length, such as -64 or -8192, got one byte
  more than it needs (#272).

### Documentation

* A "Comments" section in the data access guide shows `get_comments()` and how
  `Comments.find()` falls back (#237).
* The API reference documents `iter_preset_streams`, `iter_preset_headers`,
  `decompress_blob`, `find_and_decompress`, `PresetStream` and `PresetIdentity`
  (#273).

0.8.1 (2026-11-30)
------------------

A patch release for password legitimation on V1 SessionKey sessions without
TLS.

### Bug fixes

* Password legitimation works on S7-1200 and S7-1500 V1 SessionKey sessions
  without TLS. The client wrote the legitimation answer to address 1846 in a
  layout these PLCs refuse, so every password failed with
  `0x8318890001E1FFFE`. It now sends the layout a recorded client uses: key
  qualifier 1, no item-number byte, and the IntegrityId before a four-byte fill.
  After a password legitimation an S7-1200 skips only the read IntegrityId.
  Checked on a CPU 1512C-1 PN FW V2.9, a CPU 1511-1 PN FW V2.9.9 and a CPU 1211C
  FW V4.5.2 configured as V4.2 (#34, #256).
* On an S7-1500 that has no password configured, `connect(password=...)` without
  TLS no longer fails. The PLC accepts the legitimation at full access (#256).

0.8.0 (2026-11-30)
------------------

The first release tested on a lab of real PLCs: an S7-1200 and three S7-1500s,
with and without TLS, one with UMAC users. S7-1500s on a V1 SessionKey session
without TLS now connect on firmware V2.9 and later, and write, subscribe and
renew their key. `set_plc_operating_state()` stops and starts the CPU. Alarm
notifications work without TLS, and a wrong password raises
`S7AuthenticationError` on every PLC tested.

### Upgrading from 0.7.0

Most applications need no changes. Check the following if you use them:

* `delete_subscription()` and `delete_alarm_subscription()` delete only the
  subscription named. Code that relied on one delete removing all of the
  session's subscriptions must now delete each one it created. Both raise
  `KeyError` for an ID that isn't a live subscription of the session (#239).
* A wrong password raises `S7AuthenticationError` on a TLS session (S7-1500,
  #223) and on an S7-1200 over TLS (#242), as it already did without TLS.
  `S7AuthenticationError` isn't an `S7ConnectionError`, so code that catches
  only `S7ConnectionError` around `connect(password=...)` or `authenticate()`
  must catch it too.
* `BlockInterface.source` now also names the UDT of a DB declared of a UDT, which
  is no longer in `references`. To detect an instance DB, check
  `interface.kind == "BlockSource"` instead of `interface.source is not None`
  (#219).
* On an S7-1200 over TLS, passing `language_ids` or `domains` to
  `create_alarm_subscription()` raises `ValueError`, as it already did without
  TLS. The PLC refused such requests before (#240).
* Alarm associated values with BLOB root id 1 raise `ValueError` instead of
  being read as plain BLOBs (#227).

### New features

* `set_plc_operating_state()` stops and starts the CPU
  (`OperatingStateRequest.STOP` and `RUN`) and waits until it reports the new
  state. STOP and RUN are validated on five S7-1200/1500 CPUs, with and without
  TLS. `RESET_RETENTIVE` and `RUN_REDUNDANT` still raise
  `NotImplementedError` (#8, #222, #252, #253).
* `BlockInterface.kind` says what `source` is: `"BlockSource"` for the FB of an
  instance DB, `"DataTypeSource"` for the UDT of a DB declared of a UDT (#219).
* Sparse, dynamic and type-safe BLOB arrays are decoded
  (`s7commplus.codec.decode_pvalue_sparse_array`) (#227).
* `device_name()` and `device_family()` know the CPU 1512SP F-1 PN
  6ES7 512-1SM03-0AB0 (#243).
* The real-PLC acceptance suite can log in with a UMAC user
  (`S7COMMPLUS_TEST_USERNAME` next to `S7COMMPLUS_TEST_PASSWORD`) (#247).

### Bug fixes and hardening

* Without TLS, the client no longer sends InitSSL. A CPU 1511-1 PN FW V2.9.9
  ended every session that sent InitSSL and then didn't start TLS, which showed
  as a connection reset after SetupSession or the first request. Without
  InitSSL it serves the session in the clear, as for WinCC Advanced Runtime
  V15.1. `use_tls="auto"` retries without InitSSL after a failed TLS handshake
  (#34, #254).
* Writes, subscriptions, subscription deletes and alarm subscriptions work on
  S7-1500 CPUs on a V1 SessionKey session without TLS (key family 00). The PLC
  refused them with a fatal `SERVICE_REQUEST_PARSING_ERROR` and reset the
  connection (#184, #248).
* Those S7-1500 sessions renew their SessionKey on the
  `legacy_session_key_refresh_interval` timer again. An S7-1500 that refuses a
  renewal is not renewed again in that process (#184, #250).
* `receive_alarm_notification()` works on V1 SessionKey sessions; it raised
  `ValueError` for every alarm (#251).
* A non-fatal SystemEvent received while waiting for a notification no longer
  fails the session (#248).
* Alarm subscriptions work on an S7-1200 over TLS (#240).
* Deleting one subscription no longer breaks the session's others, and an ID
  the PLC reuses for a new data subscription is no longer skipped as a late
  alarm frame (#239).
* Writing a STRING or WSTRING member of a struct or UDT works; its declared
  length was two too large, so the PLC refused every write (#238).
* `connect()` fails when the PLC drops the connection on its first request after
  SessionSetup, instead of returning a dead session (#220).
* A refused session names the PLC's reason, for example
  `SERVICE_TLS_ONLY` with a hint to use TLS (#221), or
  `SERVICE_TOO_MANY_SESSIONS` (#244). `SERVICE_ACCESS_DENIED` errors suggest
  logging in (#245).
* `set_plc_operating_state()` waits through a transient `UNKNOWN` state while
  the CPU starts up (#253).

### Documentation and tests

* TIA's external-access flags don't restrict S7CommPlus clients; the docs say so
  and list the value ranges checked on hardware (#249).
* Four lab PLCs in the hardware reports table (#241).
* The research code and the retired HarpoS7 code moved to a separate repository
  (#218).
* Test fixes: #224, #226, #246. Dependency bumps: #225.

0.7.0 (2026-11-19)
------------------

The sync and async clients now share their session code and behave the same,
`browse()` gives Bool array elements their packed bit, failed requests raise
their own exception type, and the S7-1500 system datatypes can be read and
written. Nothing in this release was run on a PLC except where an entry says so.

### Upgrading from 0.6.0

Most applications need no changes. Check the following if you use them:

* Saved `browse()` results for data blocks with Bool arrays must be refreshed:
  their elements now report other offsets and, for multi-dimensional arrays,
  other access ids (see the first bug fix below) (#195).
* `AsyncClient` checks for a connection before doing anything else, as `Client`
  does. On a client that is not connected, `db_read_multi([])` and
  `read_symbolic_multi([])` now raise `S7NotConnectedError` where they returned
  `[]`, and `db_write_multi` with an item too large for one request raises it
  where it raised `ValueError`. `S7NotConnectedError` is an `S7ConnectionError`
  and a `RuntimeError`, so existing handlers keep working (#213).
* The calls that raised a bare `RuntimeError` when the PLC refused a request, or
  when its reply did not answer every item, now raise `S7RequestError` with the
  same messages. `except RuntimeError` still catches it (#198).
* A write the PLC answers with a partial error now fails per item: `write_tag`
  and the other single writes raise `RuntimeError("Write failed: item 1: error
  <item error>")` where they raised `RuntimeError("Write failed with return
  value <ReturnValue>")` (#194).
* On a session without a SessionKey, the sync client refuses a V3 reply with
  `S7ConnectionError("V3 response received without a session key")`, as the
  async client did. It used to raise `S7ProtocolError` (#201).
* Log records of the async client's transport, TLS, handshake and SessionKey
  renewal now come from the `s7commplus.async_connection` logger instead of
  `s7commplus.async_client` (#211).
* The `analysis` extra is gone; the SessionKey research it served moved to a
  separate repository (#207). The `docs` extra now installs nothing on Python
  below 3.11.5; the library itself still supports Python 3.10 (#214).

### New features

* DB members of the S7-1500 system types (`HW_*`, `OB_*`, `EVENT_*`, `CONN_*`,
  `DB_ANY`, `DB_WWW`, `DB_DYN`, `PORT`, `RTM`, `PIP`, `AOM_IDENT`,
  `OPC_UA_LocalizedTextEncodingMask` and `OPC_UA_ByteStringActualLength`) are
  browsed as tags and read and written as `int`; `OB_*` values are signed
  (#192).
* `S7RequestError`, a subclass of both `S7Error` and `RuntimeError`, is raised
  when the PLC refuses a request or its reply does not answer every item.
  `S7Error` and its subclasses are importable from `s7commplus`, except
  `S7StalePacketError` and `S7PacketLostError` (#198).
* Experimental: `Client.request_operating_state()` and
  `AsyncClient.request_operating_state()`, with the `OperatingStateChange`
  result type, send CPU RUN/STOP requests. They are unvalidated and meant for a
  dedicated test PLC; `set_plc_operating_state()` still raises
  `NotImplementedError`. The server emulator accepts the request and reflects
  it in `get_cpu_state()`, and a gated real-PLC acceptance scenario records a
  RUN/STOP cycle (#8, #124).
* `S7CommPlusServer.register_symbolic_db()` serves an emulator data block with
  caller-supplied type info and symbol layout, for `browse()` and symbolic
  reads and writes (#212, #216).
* The wheel and sdist carry an attribution notice for the zlib preset
  dictionaries, which come from S7CommPlusDriver (LGPL-3.0) (#197).

### Bug fixes and hardening

* `browse()`: Bool array elements in standard-access data blocks report their
  packed `nonopt_address` and `nonopt_bitoffset`, for example `aBool[7]` at
  926.7 where it was 933.0, and multi-dimensional `BOOL` arrays pad each row of
  their `access_sequence` to a byte (`aBool2d[2,2]` is `….2C.12`, was
  `….2C.C`). The layout was confirmed on one S7-1500 (6ES7 512-1CK01, FW V2.9)
  by reading and writing every element; `BBOOL` arrays keep their offsets
  (#195).
* A write the PLC answers with a partial error reports the PLC's error for each
  refused item, instead of failing every item with the request's ReturnValue
  (#193, #194).
* A sync notification wait no longer takes the reply of a request sent from
  another thread meanwhile, such as the automatic SessionKey renewal. On an
  `AsyncClient`, other requests no longer wait for a running notification wait
  to end (#196).
* `AsyncClient` connects with the same CreateObject and SessionSetup frames as
  `Client`, and refuses a CreateObject reply without a session ObjectId with
  `S7ConnectionError` where it failed with a `struct.error` or took the session
  id from the reply header. This was not retested on a PLC with `AsyncClient`
  (#200).
* `S7CommPlusConnection.peer_certificate_fingerprint()` returns `None` after a
  disconnect instead of the previous PLC's fingerprint (#209).
* `AsyncClient.create_subscription()` advances the subscription change counter
  and relation id once the PLC has accepted the subscription, before
  registering it, as `Client` does (#215).

### Internal

* The two clients share one session core: the request path, CreateObject and
  SessionSetup, the reply dispatcher, password legitimation, reply reassembly,
  SessionKey renewal, session activation, DeleteObject and the session reset
  (#199-#203, #205, #209). `AsyncClient` holds its own
  `S7CommPlusAsyncConnection`, as `Client` holds an `S7CommPlusConnection`
  (#211), and the methods the clients do not share are checked to stay
  identical apart from `await` (#208, #213, #215).
* The sync client's substreamed data-access path, which never ran, is gone
  (#213).

### Documentation

* The async hardware validation is described as predating the shared connect
  frames (#206).

0.6.0 (2026-11-14)
------------------

An S7-1500 session without TLS no longer loses its connection every 25 minutes,
return values are decoded in full, block interfaces have their own module that
also reads OBs, FCs and library FBs, and 51 more member types have a name.
Nothing in this release was run on a PLC except where an entry says so.

### Upgrading from 0.5.0

Most applications need no changes. Check the following if you use them:

* `S7ReturnValueError.error_code` now holds the subsystem's own 32-bit code when
  the ReturnValue names a source other than the object management system (bits
  39..32 non-zero). It used to hold the sign-extended low 16 bits, which for
  those sources is not a `ServiceResult` value. Check `exc.result.source` before
  comparing `error_code` against `ServiceResult`. Values from the object
  management system (source 0) are unchanged (#154).
* `service_result_code()` is deprecated in favour of
  `ReturnValue.from_int(value).code`. It is unchanged, but the replacement does
  not always return the same value: when the return value names another
  subsystem as its source, `ReturnValue.code` is that subsystem's own 32-bit
  code, while `service_result_code()` keeps returning the sign-extended low 16
  bits. `0x800000200000FFF4` gives -12 from `service_result_code()` and 65524
  from `ReturnValue.code` (#154).
* Constructing `S7ReturnValueError` directly with a `return_value` outside the
  signed or unsigned 64-bit range now raises `ValueError` (#154).
* `legacy_session_key_refresh_interval` has no effect on an S7-1500 session
  without TLS (key family 00); see the first bug fix below (#186).
* `parse_block_interface()` raises `BlockInterfaceError` for malformed XML. It
  is both an `xml.etree.ElementTree.ParseError` and a `ValueError`, so existing
  handlers keep working (#153).
* `Member.data_type` and `SOFTDATATYPE` now spell `IEC_Counter` and `IEC_Timer`
  as `IEC_COUNTER` and `IEC_TIMER`, the spelling of the PLC's `Type` attribute.
  The 51 newly named types (see the new features below) no longer come back as
  `SoftType#<id>`. Update code that compares against the old spelling or against
  `SoftType#<id>` for one of those types (#189).

### New features

* `ReturnValue` decodes a full S7CommPlus return value into its failure,
  extension and from-responder flags, generic category, error source and code.
  `GenericError` lists the generic categories, `ServiceResult` covers the full
  OMS code table, and `ErrorSource` names every subsystem.
  `S7ReturnValueError.result` holds the decoded value, and the error message
  names the code, category and source (#154).
* `BlockInterface`, `BlockInterfaceError`, `resolve_id_path()`,
  `Member.element_type` and `Member.referenced_type` were added.
  `block_interface_from_explore()` and `parse_block_interface()` keep working
  and now delegate to `BlockInterface` (#153).
* `find_preset_stream()` returns the offset of the preferred preset-dictionary
  stream in an EXPLORE payload. Callers that need a specific stream can pass the
  offset to `decompress_blob()`. It takes a tuple of kinds, most preferred
  first, or a single kind (#153).
* `BlockInterface`, `BlockInterfaceError`, `resolve_id_path()` and
  `find_preset_stream()` are exported from `s7commplus` (#153).
* `SOFTDATATYPE` names 51 more SoftDataType ids: the IEC timer and counter
  variants, `Remote`, `ErrorStruct`, `NREF`, `CREF`, and the hardware, OB,
  event, connection, DB and OPC UA system types. `Member.data_type` returns
  these names instead of `SoftType#<id>`. The ids and names were confirmed by
  browsing test blocks on an S7-1500 (6ES7 512-1CK01, FW V2.9). Their values
  are not decoded yet (#170, #189).

### Bug fixes and hardening

* An S7-1500 session without TLS (key family 00) no longer loses its connection
  every 25 minutes. The CPU refuses the legacy SessionKey renewal with a fatal
  SystemEvent, so the client no longer sends it; only an S7-1200 (key family 01)
  renews. Such a session now lasts until the CPU ends it, after one hour on a
  CPU 1517-3. The refusal was seen on a CPU 1512C-1 PN FW V2.5 and on two CPU
  1517-3 PN/DP (FW V2.9 and V3.0); the change itself was not run on a PLC
  (#184, #186).
* `parse_block_interface()` and `block_interface_from_explore()` now return the
  variables of OBs, FCs and library FBs, named constants included. Their
  interfaces keep a section's variables inside the section header, which the
  parser skipped, so these blocks came back with no members or with Temp only
  (#153).

### Documentation

* The hardware table lists the CPU 1512C-1 PN FW V2.5 (V1 SessionKey session
  without TLS, validated read-only) (#185, #187).

0.5.0 (2026-11-11)
------------------

A maintenance release: the alarm subscription delete on an S7-1200 without TLS no
longer ends the session, `AsyncClient` signs the subscription credit update as
`Client` does, and code that never worked or was never used is gone. Nothing in
this release was run on a PLC except where an entry says so.

### Upgrading from 0.4.0

Most applications need no changes. Check the following if you use them:

* `upload_block()` and `download_block()` on both clients raise
  `NotImplementedError` and send nothing. They never implemented a real block
  transfer: they sent an invented request and ignored the reply. Code that calls
  them must stop doing so or catch `NotImplementedError` (#182).
* The classic S7 error tables and helpers were removed from `s7commplus.error`
  (`check_error`, `error_wrap`, `error_text`, `get_error_message`,
  `get_protocol_error_message` and the code tables), together with
  `ISOTCPConnection.set_routing` and `check_connection`. None was used by the
  library or documented, and this package has no replacement for them; the
  originals are in `python-snap7` (#182).

### Bug fixes and hardening

* `delete_alarm_subscription()` no longer makes an S7-1200 without TLS (key
  family 01) end the session with a fatal SystemEvent. It sends the V2
  ObjectQualifier, like `delete_subscription()` since #172 (#136, #179).
* `AsyncClient` now sends the subscription credit update of a V1 SessionKey
  session with V3 framing and the session-key HMAC, as `Client` does.
  Emulator-tested only (#182).
* The first README example passed rack and slot positionally, which set the TCP
  port to 0; it now uses keywords (#182).
* The zlib preset dictionaries load through `importlib.resources`, so they are
  found when the package is imported from a zip archive (#182).
* Requests no longer build hex dumps of every frame for debug logging when DEBUG
  logging is off (#182).

0.4.0 (2026-11-08)
------------------

The S7-1200 without TLS (V1 SessionKey, key family 01) now works for writes,
subscriptions, subscription deletes, SessionKey renewal and alarm subscriptions,
validated on a CPU 1214C and a CPU 1215C (both FW V4.2). Tags read and write as
Python values by name, structs and arrays included. Both clients gain
`reconnect()`, an opt-in automatic reconnect for reads, and configurable connect,
request and notification timeouts. Where an entry was verified only on PLCSIM or
on a single CPU, it says so.

### Upgrading from 0.3.0

Most applications need no changes. Check the following if you use them:

* Every reply now has a deadline: 5 s by default (`request_timeout`), 30 s for
  an EXPLORE (`explore_timeout`). A missed deadline raises `S7TimeoutError` and
  closes the session, so call `connect()` again before the next request. For a
  slower PLC pass larger timeouts to `connect()`. An async notification wait
  without a `timeout` used to wait forever; it now ends after
  `notification_timeout` (default: the request timeout) and raises
  `S7TimeoutError` instead of `asyncio.TimeoutError` (#123).
* `AsyncClient` raises `S7ConnectionError` when the PLC closes or resets the
  connection during a request, instead of `asyncio.IncompleteReadError` or an
  `OSError` such as `ConnectionResetError` (#122).
* `list_datablocks()` returns `ProgramObject` instead of `dict`. `db["number"]`,
  `db["name"]`, `db.get(...)` and `"key" in db` still work but emit a
  `DeprecationWarning`; use the attributes (`db.number`, `db.name`, `db.rid`,
  `db.language`, `db.knowhow_protected`, `db.unlinked`). Comparing the result
  to a list of dicts no longer holds, and `json.dumps(list_datablocks())` now
  raises `TypeError` (#135).
* `Ids.BLOCK_BLOCKNUMBER` was removed. It duplicated `Ids.BLOCK_BLOCK_NUMBER`
  (same value, 2521); use that instead (#137).
* A raw STRING or WSTRING value passed to `write_tags()` or `write_tag()` must be
  in the layout a read returns, `[max length, length, characters]` padded with
  zeros to the declared length (a WSTRING as big-endian UINTs). Bytes in another
  form, such as the characters alone, are no longer wrapped in a string PValue
  (#105).
* `tags_from_explore()` and `block_interface_from_explore()` raise `ValueError`
  instead of `zlib.error` for a stream that does not inflate, with the
  `zlib.error` as its cause (#120).
* On an S7-1200 without TLS, `create_alarm_subscription()` requires
  `language_ids` and `domains` to be `None` and raises `ValueError` otherwise
  (#175).
* A client call without a connection raises `S7NotConnectedError`. It is both an
  `S7ConnectionError` and a `RuntimeError`, so existing handlers keep working
  (#165).

### New features

* Typed values: `read_value()`, `read_values()`, `write_value()` and
  `write_values()` (both clients) read and write Python values by tag name
  instead of raw bytes, for every elementary type including strings, dates and
  times. The name of a struct, UDT, DTL or array reads or writes all its leaves
  as one batch, as a `dict`, `list` or `datetime`. A value the PLC type cannot
  hold raises `TypeError` or `ValueError` naming the leaf before anything is
  sent. With `auto_refresh_tags` set, a name not in the catalog runs the
  rate-limited program-change check once and is looked up again, as in
  `read_tags`. `read_value()` and `read_values()` are retried by
  `auto_reconnect` like the other reads; writes never are. CHAR, STRING,
  WSTRING and DATE_AND_TIME leaves were written and read back on an S7-1500
  (CPU 1512SP-1 PN, FW V2.9, TLS) with both clients. Structs, UDTs, DTL and
  arrays were validated on PLCSIM Advanced (V8.0, CPU 1511, FW V2.9) only
  (#102).
* `Client.reconnect()` and `AsyncClient.reconnect()` build a new session with the
  parameters of the last `connect()` and legitimate it with the same password; a
  successful `authenticate()` replaces that password and adds its username,
  while a refused one changes nothing. `connection_generation` counts the
  reconnects. A failed attempt keeps the parameters, so it can be repeated once
  the PLC is back. Data subscriptions lost with the old session stay restorable
  with `resubscribe()`; alarm subscriptions must be created again. Reconnects
  are serialized, and while one runs, other `AsyncClient` tasks' requests fail
  with "Not connected" instead of interleaving with its handshake (#122).
* Opt-in automatic reconnect for reads: with `connect(..., auto_reconnect=True)`
  (keyword-only) or the `auto_reconnect` property, a read that finds the
  connection dropped reconnects and runs once more on the new session. Only
  `db_read`, `db_read_multi`, `read_area`, `read_symbolic`,
  `read_symbolic_multi`, `read_tag`, `read_tags`, `read_value`, `read_values`,
  `browse` and `get_cpu_state` are retried; writes never are, because it is
  unknown whether the PLC applied a lost write. A read that timed out is not
  retried either; when the timeout ended the session, the next call reconnects.
  It stands down, raising `S7ConnectionError`, while data or alarm subscriptions
  are live or lost data subscriptions await `resubscribe()`. After an automatic
  attempt the next one waits at least one second, and `AsyncClient` tasks that
  find the same connection dropped share one reconnect. Off by default (#122).
* `connect()` on both clients takes the keyword-only `timeout` (the TCP connect
  and the COTP, InitSSL, TLS and CreateObject handshake together; 5 s by
  default, as before), `request_timeout` (the wait for each reply, and for each
  further part of a multi-part reply; default `timeout`), `explore_timeout` (the
  same for the reply to an EXPLORE; default 30 s, `None` for the request
  timeout) and `notification_timeout` (the default wait of the notification
  receivers; default the request timeout). `S7CommPlusConnection.connect()`
  takes the last three by keyword. A timeout that is zero, negative or not
  finite raises `ValueError`. The async client now bounds the connect, the
  handshake, every reply and every send, and tunes TCP keepalive like the sync
  client. The sync `receive_subscription_notification()` and
  `receive_alarm_notification()` gain the per-call `timeout` the async ones
  have, and `S7CommPlusConnection.receive_notification()` takes one too (#123).
* `Client.authenticate(password, username="")`, matching
  `AsyncClient.authenticate()`. After a confirmed legitimation, `reconnect()`
  uses the new password and username (#164).
* `Client.program_objects()` and `AsyncClient.program_objects()` list every
  object of the PLC program (blocks, UDTs and their containers) as
  `ProgramObject`, exported from `s7commplus`. Experimental. `list_datablocks()`
  sends the same EXPLORE and now also reads each block's number from the PLC
  (#135).
* The tag browser's `Member` has an `id` field (`0` when the interface does not
  provide one), and inline Struct members are reported as `Struct` with their
  sub-members in `Member.fields` (#121).
* `Ids.BLOCK_AUTO_NUMBERING` (0x9DA), which `describe_attribute()` names
  `Block.AutoNumbering` (#137).

### Behaviour changes

* S7-1200 V1 SessionKey sessions (no TLS, key family 01) no longer send the
  address-323 session activation after connecting, in `Client` and
  `AsyncClient`, and they read the replies to `CreateObject` and
  `SetMultiVariables` whole: on a CPU 1215C and a CPU 1214C (FW V4.2) these
  start with the return value, not with an IntegrityId. S7-1500 sessions (key
  family 00) still send the activation and are otherwise unchanged; the 0.3.0
  note that families other than PLCSIM send the same requests as in 0.2.0 no
  longer holds for the S7-1200 (#104).
* `write_tags()` and `write_tag()` send CHAR as a USINT, STRING and WSTRING as
  USINT and UINT arrays of `[max length, length, characters]` padded to the
  declared length, and DATE_AND_TIME as an array of its eight BCD bytes. An
  S7-1500 (CPU 1512SP-1 PN, FW V2.9, TLS) and PLCSIM Advanced V8 (CPU 1511,
  FW V2.9 with TLS and FW V2.8 without) accept these forms and read the values
  back. Both refuse the scalar forms that 0.3.0 and earlier sent, so named
  writes of these four types failed before. Not checked on an S7-1200 (#105).
* Every reply now has a deadline, and missing it closes the session. Before,
  the async client waited for a reply without limit, and the sync client gave
  every socket read the connect timeout, EXPLORE replies included. EXPLORE gets
  the longer default because its replies can be large: on a CPU 1215C (FW V4.2,
  54 data blocks, 6802 variables) the type-info EXPLORE that `browse()` sends,
  about 111 KB in 111 parts, took 5.9 to 7.0 s. In both clients a notification
  wait now bounds the whole call rather than each frame, so notifications for
  other subscriptions no longer extend it (#123).
* `AsyncClient` ends the session when the PLC closes or resets the connection
  during a request (`connected` turns false), so the next request fails at once
  with "Not connected", and `AsyncClient.browse()` now reconnects on firmware
  that resets the connection after a symbolic read, as `Client.browse()` does
  (#122).
* A client call without a connection raises `S7NotConnectedError` in both
  clients. With `auto_reconnect` on, a read that finds no connection now tries
  to reconnect if the connect parameters are still kept; after `disconnect()`
  it does not (#165).

### Bug fixes and hardening

* `create_subscription()` now works on an S7-1200 without TLS. A CPU 1215C
  FW V4.2 answered the subscription's `CreateObject` after the session
  activation with a SystemEvent and a TCP reset, while reads kept working
  (#104).
* A write on an S7-1200 without TLS no longer raises `unexpected or duplicate
  item` after it landed (#104, #136).
* `delete_subscription()` no longer makes an S7-1200 (key family 01) reset the
  connection. It and `write_symbolic()` send the V2 ObjectQualifier there, like
  the session's other data requests (#172).
* SessionKey renewal on an S7-1200 (key family 01) no longer resets the
  connection. The challenge is read with the layout the PLC accepts (#171).
* `create_alarm_subscription()` works on an S7-1200 without TLS. The request
  leaves out the alarm domain filter and the text attributes, which a CPU 1214C
  FW V4.2 refuses, and alarm texts are not requested there. Verified on one CPU
  and firmware (#175).
* Arrays of `DWORD` are read with four-byte elements, as a CPU 1214C sends them,
  instead of as VLQ; previously reading one failed or returned wrong values.
  Arrays of `LWORD` use eight-byte elements, by analogy with the scalar
  (unverified). Both array types can now be written (#176).
* `db_read_multi()` and `read_symbolic_multi()` keep the values of the items
  that were read when other items of the same request fail. An S7-1500 (CPU
  1512SP-1 PN, FW V2.9) answers such a request with a non-zero overall
  ReturnValue but still sends the good values. Previously every item came back
  as `b""` or the read raised (#145).
* A multi-read item for a missing data block is reported as a failed item
  instead of raising `RuntimeError`: the PLC answers it with both an empty value
  and an error. Seen on an S7-1500 (CPU 1512SP-1 PN, FW V2.9) (#133).
* The block language is parsed from `Block.BlockLanguage` (0x9DB). It was read
  from 0x9DA, so EXPLORE replies never reported a language (#137).
* A SessionKey renewal answered with the generic error function now fails as a
  renewal, keeping the old key and closing the connection, instead of
  installing a key the PLC rejected. Password legitimation answered that way
  raises `S7ConnectionError` instead of counting as success, and a session
  activation answered that way logs a warning (#158).
* A timeout no longer leaves a dead session behind that still reports
  `connected`. A request whose reply misses its deadline, and any read that
  stops part-way through a frame or a multi-part reply (in the async client also
  one cancelled from outside), close the session and raise `S7TimeoutError`.
  A notification wait that runs out before any byte of the next frame arrived
  leaves the session usable (#123).
* A failed reconnect inside `AsyncClient.browse()` no longer discards the
  `connect()` parameters (#122).
* `AsyncClient` raises `S7ConnectionError` for a V3 reply on a session without
  a session key. A fragment of a multi-part reply used to pass through
  unverified (#163).
* A malformed GetMultiVariables reply could hang `db_read()`,
  `db_read_multi()`, `read_area()` and `read_symbolic()` and exhaust memory; it
  now raises `ValueError`. Truncated or corrupt PLC replies raise `ValueError`
  from the PValue decoder, the alarm parsers,
  `typeinfo.extract_type_info_objects()` and the `tag_browser`
  `*_from_explore()` functions, instead of `struct.error`, `IndexError`,
  `zlib.error` or an XML `ParseError` (#120).
* The uint32 and int32 VLQ decoders raise `ValueError` for a value outside the
  type's range and for a fifth byte with a continuation flag. Arrays of
  `ULINT`, `LINT`, `TIMESPAN` and `DINT` are decoded and skipped with the VLQ
  reader of their own type; large elements used to raise or desynchronise an
  EXPLORE walk. A reply that starts with a return value too large for an
  IntegrityId is no longer stripped at a meaningless position (#155).
* `encode_typed_value(DataType.BLOB, ...)` writes the BlobRootId, so its output
  decodes correctly. `decode_pvalue_to_bytes` and `skip_typed_value` accept
  `S7STRING` values, as a VLQ length and the bytes (not confirmed against a PLC
  capture), and `skip_typed_value` skips packed structs correctly (#156).

### Testing

* `Server.port` is the TCP port the emulator listens on while it runs, and
  `Server.start(port=0)` lets the OS pick a free one (#132, #134).
* The emulator accepts `renewal_session_keys`, the keys it will accept in a
  SessionKey renewal, and answers SetVariable for session activation and
  legitimation (#158, #161).
* The emulator writes the ServerSessionVersion struct id as a fixed 4-byte word,
  matching a real CPU (#157), and sends key family 01 `SetMultiVariables`
  replies in the CPU 1214C layout (#104).
* `tests/test_client_parity.py` checks that `Client` and `AsyncClient` keep the
  same public API (#162).
* The real-PLC suites pass the configured password on every connect (#128,
  #131).

### Thanks

* @pmpn8ez for running probe after probe on a CPU 1214C (FW V4.2) without TLS,
  which found and confirmed most of this release's S7-1200 fixes (#136, #160,
  #173).
* @sullibar for typed values, the string and date write forms, and S7-1200
  subscriptions (#102, #104, #105).
* @bvanelli for program objects, the tag browser's member ids and inline
  structs, the block language fix and the S7-1500 captures behind #129 and #130
  (#121, #127, #128, #135, #137, #144).

0.3.0 (2026-10-20)
------------------

PLCSIM Advanced is now validated for the V1 SessionKey (key family 03) and TLS
sessions, including password legitimation. Tag values convert to and from Python
types, large batches are split to fit the PLC's request limits, and TLS gains
certificate pinning and an automatic mode. A `s7commplus` command-line tool is
new. Where an entry was verified only on PLCSIM or on a single CPU, it says so.

### Upgrading from 0.2.0

Most applications need no changes. Check the following if you use them:

* `connect()` no longer lets a raw `ssl.SSLError` or socket error escape a TLS
  handshake: catch `S7ConnectionError` instead (the original error is the
  `__cause__`). `use_tls` accepts only `True`, `False` or `"auto"`; any other
  string (such as `"false"`) raises `ValueError` instead of turning TLS on (#98).
* `explore()`, `explore_xml()`, `get_cpu_state()`, `list_datablocks()`,
  `browse()`, `refresh_tag_catalog()` and `read_alarms()` raise
  `S7ReturnValueError` when the PLC answers with an error ReturnValue. Code that
  decoded the ReturnValue from `explore()`'s reply itself, or treated an empty
  result as "not found", should catch it instead. `read_alarms()` and
  `parse_alarm_explore_response()` used to raise `RuntimeError` for this;
  truncated replies still raise `ValueError` (#110).
* `set_plc_operating_state()` raises `NotImplementedError` and sends nothing.
  It never produced a state change you could rely on; read the state with
  `get_cpu_state()` and change it from TIA Portal until #8 is resolved (#115).
* Multi-item reads and writes are split into requests of at most 50 items and
  900 bytes, and a `db_write_multi` or `write_tags` batch split over several
  requests is not atomic. `S7WriteError` is a `RuntimeError`, so existing handlers still catch
  refused writes; keep a batch to one request if it must not be applied in part.
  A single item too large for one request, and a `create_subscription()` over
  `max_request_bytes`, now raise `ValueError` before anything is sent: set
  `max_request_bytes` higher or to `0` for a PLC that accepts larger requests,
  or use `create_subscriptions()` for many items (#100).
* `SubscriptionItem.from_tag()` items now carry `symbol_crc == 0`. To send the
  browsed CRC anyway, build `SubscriptionItem(tag.access_area, tag.lids,
  symbol_crc=tag.symbol_crc, tag=tag)` (#92).

### New features

* `iter_preset_streams()` yields each preset-dictionary zlib stream in an EXPLORE
  payload as a `PresetStream`, in the order the streams appear, and skips streams
  that are empty or fail to decompress (#64). `iter_preset_headers()` yields the
  offset and `PresetIdentity` of each stream without decompressing it.
  `PresetIdentity` names a preset dictionary by `adler`, `kind` and
  `version`, parsed from its file name. `zlib_dicts.ZLIB_DICT_IDENTITIES`
  maps each Adler-32 to one and supersedes `ZLIB_DICT_NAMES`, which is kept
  for compatibility (#64).
* PLCSIM / PLCSIM Advanced (key family 03) **password legitimation**, a manual
  port of HarpoS7's `SolveLegitimateChallengePlcSim`. The family-03 legacy
  authentication shipped in 0.2.0 as emulator-tested only and refused a
  `password`; it is now validated against S7-PLCSIM Advanced V8 (CPU 1511-1 PN,
  NoAccess FW V2.8 project) with the sync and async clients: connect with a
  password, browse, symbolic and byte-offset reads and writes, and data
  subscriptions from access sequences, reaching `protection_level` 1 after
  `LegitimatedLevel1`. Subscriptions to catalog tags were created and deleted
  but got no values in that validation (see the SymbolCRC fix, #92).
  Byte-offset reads/writes are refused on optimized blocks, as on real
  hardware; use symbolic access there (#83, #66).
  A real S7-1200 or S7-1500 is not affected by these family-03 changes, most of
  which are verified on PLCSIM only: the ServerSessionVersion rewrite, skipping
  the session activation and SessionKey renewal, the response IntegrityId
  placement, the legitimation layout and the `write_symbolic`/subscription-delete
  ObjectQualifier version all apply to key family 03 only, so the other families
  send the same requests as in 0.2.0. The one shared change, in the V1 fragment
  HMAC check, only adds a dialect: every response accepted before is accepted as
  before.
* The new `s7commplus.values` module converts raw tag values to Python values
  and back (`decode()`, `encode()`; `SymbolicTag.encode_value()` is new) and
  builds structs and arrays from their leaves (`assemble()`, `split()`).
  Date and time values are naive: no PLC date or time type stores a time zone,
  so an aware `datetime` or `time` raises `ValueError` instead of being shifted
  or stripped. Ranges follow the TIA Portal data type documentation (DATE to
  2168-12-31, LDT and DTL 1970-01-01 to 2262-04-11). A STRING or WSTRING is
  encoded with its declared length (`string_length`), which sets its header and
  padding; when the catalog does not give it (`0`), encoding raises
  `ValueError`. `SymbolCatalog.members()` lists the leaf tags of a
  struct, UDT, DTL or array (#106).
* `Client` and `AsyncClient` can pin a PLC's TLS certificate instead of relying
  on a CA file: pass `tls_cert_fingerprint` (the SHA-256 as hex, separators
  ignored) to `connect()` and the connection is refused unless the PLC presents
  that exact certificate. `peer_certificate_fingerprint()` reads back the
  presented digest, and a mismatch raises `S7CertificateError`. The pin is
  checked right after the TLS handshake, before the session is created or a
  password is sent. A pin without `use_tls=True` is refused with `ValueError`
  before anything is sent, so a pinned certificate is never used in the clear
  (#97).
* `connect(use_tls="auto")` tries TLS first and continues without it only when
  the TLS handshake does not complete and no `tls_cert_fingerprint`, `tls_ca`,
  client certificate or `password` is given. A failure after the handshake is
  never retried in the clear, each fallback is logged as a warning, and every
  reconnect tries TLS first again. With none of those set, `"auto"` is not
  secure against an active attacker: anyone on the network path who resets
  the TLS handshake makes the client continue in plaintext (see the
  connection docs) (#98).
* `read_tags`, `read_symbolic_multi`, `db_read_multi`, `db_write_multi` and
  `write_tags` (both clients) split a large batch over several requests of at
  most `max_items_per_request` items (default 50; `0` sends a batch in one
  request) and return the results in item order. A CPU 1215C FW V4.2 (non-TLS
  V1 SessionKey session) answers a read of 50 items and refuses one of 51 or
  more with return value `0xA027A6000054FFFC`, whatever the request size;
  PLCSIM Advanced V8 (CPU 1511) is limited by the request size instead, and
  S7-1500 hardware has not been measured (#100).
* The same methods keep each request frame within `max_request_bytes` (default
  900; `0` disables the check), counted from the S7CommPlus frame header to its
  trailer with the IntegrityId at its 5-byte maximum and any SessionKey HMAC,
  but without the TLS record, COTP and TPKT. On PLCSIM Advanced V8 (CPU 1511,
  FW V2.9, TLS project) a read with a 1034-byte payload (a frame of about 1060
  bytes) made the PLC drop the connection, and one with an 834-byte payload was
  answered; real hardware has not been measured (#100).
* `create_subscriptions()` (both clients) spreads items over as many
  subscriptions as `max_request_bytes` requires, in order, and returns their
  IDs; reference IDs stay unique across them. If a subscription after the first
  fails, it raises the new `s7commplus.error.S7SubscriptionError`, whose
  `created` lists the subscriptions already created; they stay active (#100).
* `refresh_caches_if_program_changed()` (both clients, opt-in) rebuilds the tag
  catalog when it finds that the PLC program changed: the data-block list
  differs from the one the catalog was built from, or a cached data block's
  type-info modification time (attribute 529) differs or no longer answers. This
  narrows the window in which a cached address names a different variable after
  a download, but does not close it: a change confined to a nested UDT or the PLC
  tag table, an instance DB moved to another FB, or a PLC that does not report
  the time can go unnoticed. Call it before writing after a possible download.
  The modification time was seen on PLCSIM Advanced V8.0 (CPU 1511, FW V2.9)
  and, read-only, on a real CPU 1215C FW V4.2, where 42 of its 54 data blocks
  report it; that it changes on a download is not verified on hardware. The
  attribute's name has a single source, the attribute-id table of Wireshark's
  S7CommPlus dissector, at an unverified line (#101).
* Setting `auto_refresh_tags = True` (both clients, opt-in) runs that check when
  a tag read reports a failed item or a name is unknown and, if the program
  changed, resolves and reads the names again, once. It checks at most once per
  call and once every 10 seconds, so a tag that keeps failing or a misspelt name
  does not add 1 + N requests to every poll. A write that reached the PLC is
  never resent, and a write to a stale address does not trigger the check
  (#101).
* A `s7commplus` command-line tool: `browse`, `read`, `write`, `db-read`,
  `db-write` and `state`, carrying the same connection and TLS options as the
  clients, including certificate pinning (`--pin`, with the PLC certificate's
  fingerprint printed on connect). The TLS options imply `--tls`. The password
  comes from the `S7COMMPLUS_PASSWORD` environment variable, a no-echo
  `--ask-password` prompt or `--password`, and is never logged. `read` decodes
  scalar tags and `--json` emits strict JSON. `-v` sends the library's INFO log
  to stderr and `-vv` its DEBUG log, which holds the raw protocol frames. The
  exit status is 0 on success, 1 when the operation fails, including any
  `ValueError` the library raises once connected, and 2 for a usage error found
  before connecting or an unknown tag (#103).
* New exceptions in `s7commplus.error`: `S7ReturnValueError` (#110),
  `S7CertificateError` (#97), `S7TlsHandshakeError` (#98), and
  `S7SubscriptionError` and `S7WriteError` (#100).

### Behaviour changes

* `tags_from_explore()` and `block_interface_from_explore()` select their stream
  by dictionary kind instead of a hard-coded Adler-32, so a new version of a
  dictionary, once added to the package, is picked up without code changes.
  The streams picked for the bundled dictionaries are unchanged (#64).
* `SymbolicTag.decode_value()`, and with it subscription `decoded_values`, now
  decodes STRING and WSTRING by their length header (it used to decode the
  header bytes as text), CHAR, WCHAR, the date and time types, and array
  elements, which it used to leave as bytes. Bytes that are not a valid value
  of the type, or lie outside its range, are still returned unchanged (#106).
* A TLS handshake that does not complete now raises the new
  `S7TlsHandshakeError`, and a PLC certificate that fails `tls_ca` verification
  raises `S7CertificateError`, in both clients. Both are `S7ConnectionError`s;
  before, the raw `ssl.SSLError` or socket error escaped `connect()`. `use_tls`
  now accepts only `True`, `False` or `"auto"`; any other string (such as
  `"false"`) is refused with `ValueError` instead of turning TLS on (#98).
* `explore()`, `explore_xml()`, `get_cpu_state()`, `list_datablocks()`,
  `browse()`, `refresh_tag_catalog()` and `read_alarms()` (sync and async) raise
  `S7ReturnValueError` when the PLC returns an error ReturnValue (#110).
* `Client.set_plc_operating_state()` and `AsyncClient.set_plc_operating_state()`
  now raise `NotImplementedError` and send nothing. They sent an unvalidated
  request whose state numbering differed from the PLC's, and they never checked
  the answer (#115, #8).
* Multi-item reads and writes (`read_tags`, `read_symbolic_multi`,
  `db_read_multi`, `db_write_multi`, `write_tags`, both clients) are split into
  requests of at most 50 items and 900 bytes. A batch that used to go out in
  one request may now take several; set `max_items_per_request` or
  `max_request_bytes` to `0` to turn either bound off (#100).
* A `db_write_multi` or `write_tags` batch split over several requests is not
  atomic. The requests go out in order and a refused item does not stop the
  batch; `db_write_multi` then raises the new `s7commplus.error.S7WriteError`
  after the last request, with `item_errors` keyed by position in the whole
  batch. A connection, timeout or protocol failure after the first request
  stops the batch: `db_write_multi` raises `S7WriteError` from it, and
  `write_tags` returns its results with that error on every tag it could not
  confirm; `unknown` and `not_sent` name the items that may or may not have been
  written and the ones never sent. A failure of the first request propagates
  unchanged (#100).
* `db_read_multi` returns `b""` for each item of a request the PLC refuses as a
  whole, where it returned a shorter list, and raises `RuntimeError` when an
  answer skips or repeats an item, so no value can land on another item. The
  multi-item methods send no request for an empty batch (#100).
* An item too large for one request on its own (for example a `db_write` of a
  long byte block, or a long string in `write_tags`) raises `ValueError` before
  anything is sent, where the request used to go out and the PLC dropped the
  connection (#100).
* `create_subscription()` raises `ValueError` instead of sending a request over
  `max_request_bytes`, which the PLC would answer by dropping the connection; at
  the default that is about 40 to 46 items with a one-level LID path (#100).

### Bug fixes and hardening

* A multi-fragment V1 SessionKey response whose continuation digests are
  chained feed-forward (`HMAC(key, digest_{n-1} ‖ fragment_n)`, as PLCSIM
  Advanced uses) no longer fails with `Invalid V3 continuation HMAC`. The
  verifier previously accepted only the finalized-state resume dialect; it now
  detects the dialect from the second fragment and accepts either (#83, #66).
* Automatic 25-minute SessionKey renewal is skipped on PLCSIM (key family 03):
  the simulator resets the connection when a new SecurityKey is written to
  address 1830, so a renewal would end a long-lived session (#83, #66).
* PLCSIM Advanced no longer receives the address-323 session activation:
  S7CommPlus reads worked but the next `CreateObject`/`SetMultiVariables`
  (writes, subscriptions, deletes) answered with a fatal SystemEvent and a TCP
  reset. The activation is skipped for key family 03 (#83, #66).
* On a PLCSIM family-03 legacy session, `SET`/`CREATE`/`DELETE_OBJECT` response
  payloads keep their body-leading bytes so the per-item error list parses; the
  response IntegrityId follows the body there (#83, #66).
* On a PLCSIM family-03 session, `Client.write_symbolic`/`AsyncClient.write_symbolic`
  and the subscription delete use the session's `object_qualifier_version` like
  every other data path, instead of the negotiated protocol version. Other PLCs
  keep the negotiated version these two requests have always used (#83, #66).
* PLCSIM family-03 sessions rewrite ServerSessionVersion elements 315–318 to the
  real-PLC values in the session setup. Echoing PLCSIM's own values back was
  accepted for the setup and reads, but it made the post-auth legitimation fail;
  the real-PLC values work for both (#83, #66).
* The V1 legitimation `SET_VAR_SUBSTREAMED` request uses PLCSIM's captured layout
  (object qualifier key 1, no item-number byte, the IntegrityId before the
  trailing fill) for key family 03 only. The previous item-number byte made
  PLCSIM reject the request with a fatal SystemEvent. The other families keep the
  pre-existing layout byte-for-byte (#83, #66).
* Every data response the PLC splits over several PDUs is now reassembled,
  not only Explore; the session-setup replies are still read as one PDU. A
  read of many long strings returned only the items in the first PDU (PLCSIM
  Advanced V8.0, CPU 1511, FW V2.9 sent 4 of 19 `String[254]` values) and left
  the rest in the stream, so the next request failed. A response is complete
  only when the `72 <ver> 00 00` trailer follows its data, a split stale
  response is drained before the awaited one is read, and the async client,
  like the sync one, rejects a final trailer of another protocol version. A
  notification split over several PDUs is still not reassembled; none has
  been observed (#91).
* A subscription built from a catalog tag (a `SymbolicTag`, or
  `SubscriptionItem.from_tag`) now sends SymbolCRC 0, as named reads and
  writes do. It sent the browsed per-entry CRC, which PLCSIM Advanced V8.0
  (CPU 1511, FW V2.9) answered with item error 0x13 and no values (#92).
* `get_cpu_state()` (both clients) reads the CPU's OperatingState code (member
  0xD9E of the struct attribute 0x8BD, struct id 0xD99: 8 = RUN, 4 = STOP)
  and no longer returns `"UNKNOWN"` for a running PLCSIM Advanced CPU. The
  4/8 values and the struct layout come from PLCSIM Advanced V8.0 (CPU 1511,
  FW V2.9) and TIA Portal captures only. A read-only probe of a real CPU 1215C
  (FW V4.2) has since read the same struct (id 0xD99) with code 8 in RUN;
  STOP (4) remains unverified on hardware. The cycle-load attributes it read
  before are now only a fallback when that code is absent. The server
  emulator reports its `cpu_state` the same way (#93).
* `AsyncClient` now derives the TLS OMS exporter secret the way `Client` does,
  so after a TLS 1.3 handshake `oms_secret` holds the secret that the new (AES)
  legitimation of S7-1500 firmware V3.1+ and S7-1200 V4.7+ encrypts with. It
  used to call an `export_keying_material` method that CPython's `ssl` does
  not have, so every TLS connect logged "Could not extract OMS exporter
  secret", `oms_secret` stayed `None` and `authenticate()` with the new
  exchange always raised `S7ConnectionError`. Together with the blob root id
  and PLCSIM device string fixes below, both clients now legitimate with the
  new exchange. Tested live on S7-PLCSIM Advanced V8.0 only (#94).
* On Windows, every TLS connection of the synchronous `Client` left a
  `s7-tls-keylog-*` file holding the session's TLS secrets in the temp
  directory. The handshake secrets are logged to that file to derive the OMS
  secret, and the SSL context kept it open, so it could not be deleted. Both
  clients now stop the key log before deleting the file, also when the
  handshake fails, and log a warning naming any key log they cannot delete.
  Files left behind by earlier versions hold old session secrets and can be
  deleted (#94).
* Password legitimation with the new (AES) exchange was refused on S7-PLCSIM
  Advanced V8.0 whatever the password: the encrypted credentials wrote their
  username and password Blobs without the blob root id that every Blob
  carries, so the PLC could not read them. With it, the correct password is
  accepted there. Real S7-1500 V3.1+ and S7-1200 V4.7+ build the same payload
  but are untested; the new exchange had not been validated on any PLC before
  (#95).
* TLS password legitimation now works on S7-PLCSIM Advanced. It reports itself as
  `1;6ES7 SIM-01500-APLC;S4.1` instead of the project's CPU, which the device
  string parser could not read, so `authenticate()` (and `connect(password=...)`)
  raised "PLC firmware version does not support legitimation". The parser now
  reads it as the reference driver's pattern does: an S7-1500 at version 4.1,
  which takes the new exchange. PLCSIM refuses the legacy exchange, even for a
  project whose CPU firmware (V2.9) would use it on hardware. Seen on PLCSIM
  Advanced V8.0 only. A device string with a newline or a minor version of more
  than four digits is now unreadable, so `authenticate()` refuses it like any
  other; a minor version of thousands of digits used to escape as a bare
  `ValueError` (#95).
* `parse_block_interface()` / `block_interface_from_explore()` now return the
  members of instance DBs and DBs declared of a UDT instead of an empty list
  (#118).
* `FamilyOnlyFingerprintError`, `UnknownPublicKeyError` and any other `S7Error`
  subclass whose constructor takes more than the message can now be pickled,
  copied and deep-copied, so they cross process boundaries intact (#111).
* On Windows, `S7CommPlusServer.start()` raises `OSError` when the port is
  already in use, instead of sharing it with the other listener (#113).

### Documentation

* `delete_subscription()` and `delete_alarm_subscription()` now say that they
  delete the session's whole subscription container, every data and alarm
  subscription of the session, not only the one named (#100).

### Testing

* The server emulator accepts `max_response_pdu`, which splits every response
  after session setup over several PDUs as a PLC does, authenticated V3
  responses included (#91).
* The server emulator accepts `max_request_bytes` and, like a PLC, closes the
  connection on a longer request frame, counted after TLS decryption as the
  clients count it (#100).
* The real-PLC acceptance suite gains Gherkin scenarios for browsing and named
  reads and writes, data and alarm subscriptions, the CPU operating state, TLS
  (an untrusted CA is refused) and password legitimation, plus `@pending`
  scenarios for `reconnect()` and certificate pinning from open pull requests.
  Every scenario runs with both `Client` and `AsyncClient` (`--client`). The
  password comes only from `S7COMMPLUS_TEST_PASSWORD` and is redacted from the
  reports. CI dry-runs every scenario against fake clients, so an unbound step
  or stale step code fails before a volunteer's PLC run does (#108).

### Thanks

* @sullibar for the PLCSIM Advanced validation and most of this release's
  features and fixes (#83, #91–#95, #97, #98, #100, #101, #103, #106, #107).
* @bvanelli for the preset-stream iterator, the EXPLORE ReturnValue check and
  the instance DB interface fix (#64, #110, #118).

0.2.0 (2026-10-08)
------------------

The V1 SessionKey handshake (V1-initial S7-1200/S7-1500 without TLS) no longer
runs transpiled HarpoS7 code. Every cryptographic step was identified, proven
equal to the original, and replaced with a small readable module. As a result,
authentication is roughly 300× faster, `AsyncClient` gains V1 SessionKey
support, and the package is renamed after what it does (#1, #44).

### Upgrading from 0.1.0

The SessionKey package and its helpers were renamed. There is no compatibility
shim, because 0.1.0 was an early prerelease. Most applications only use `Client`
and `AsyncClient` and need no changes.

| 0.1.0 | 0.2.0 |
| --- | --- |
| `s7commplus.session_auth` | `s7commplus.v1_session_key` |
| `session_auth.family0` | `v1_session_key.real_plc` |
| `session_auth.legacy_auth` | `v1_session_key.handshake` |
| `session_auth.legitimate` | `v1_session_key.legitimation` |
| `HarpoAes`, `.encrypt_ecb()` | `AesEcb`, `.encrypt()` |
| `HarpoAesCtr`, `.init()` / `.encrypt_ctr()` / `.calculate_checksum()` | `AesGcm24`, `.start()` / `.encrypt()` / `.tag()` |
| `harpo_hash.lut1`, `generate_lookup_table`, `hash_block`, `LUT_SEED` | `ghash.times_x`, `multiplication_table`, `multiply`, `REDUCTION_TABLE` |
| `generate_lookup_table`, `hash_block`, `lut1` re-exported from the package | the `ghash` module is exported instead |

Other behaviour changes:

* `AsyncClient.explore()` now reassembles multi-fragment responses, as
  `Client.explore()` already did.
* The wheel no longer ships the analyses of retired HarpoS7 code or the artifact
  manifest (`artifacts.json`). They moved to `old/family0/` in the repository.
  `fingerprint_gates.bin` is gone.
* A legitimation the PLC refuses because of the password now raises
  `S7AuthenticationError`, not `S7ConnectionError`. Other rejections still raise
  `S7ConnectionError` (#73).
* The dictionaries returned by `list_datablocks()` gain the keys `language`,
  `knowhow_protected` and `unlinked` (#77). Existing keys are unchanged.

### New features

* `AsyncClient` supports V1 SessionKey authentication: the SecurityKey setup,
  activation and V1 password legitimation; V3 HMAC framing and verification;
  same-family key fallback; SessionKey renewal; and the `legacy_s7_1500`
  profile. `AsyncClient.connect()` accepts the same options as `Client.connect()`
  (`password`, `allow_legacy_key_fallback`,
  `legacy_session_key_refresh_interval`, `legacy_s7_1500`). Before, it refused
  these PLCs (#44).
* Opt-in `legacy_s7_1500=True` profile for the non-TLS S7-1512SP on firmware 2.6:
  browse and symbolic reads (#35, #12).
* Complete data-subscription lifecycle in both clients: subscriptions from
  catalog tags, symbolic access strings or explicit items; typed and raw
  notifications; bounded queues, callbacks and sync/async iterators with
  overflow diagnostics; finite-credit replenishment; data and alarm routing;
  early-notification buffering and stale-ID protection. Subscriptions are
  released on disconnect (#36, #7).
* `Client.resubscribe()` and `AsyncClient.resubscribe()` recreate the data
  subscriptions the PLC released after a reconnect. The returned
  `SubscriptionRestoreResult` maps each old ID to its new one, reports
  subscriptions the PLC rejected in `failed` without stopping the others, and
  `forget_lost_subscriptions()` drops what is still pending. It is opt-in:
  nothing is recreated implicitly, notifications from the gap are not replayed
  and alarm subscriptions are not restored (#69, #67).
* `connect(..., connection_type="hmi" | "es" | "pg")` on both clients selects the
  COTP identity the client presents. The default `"hmi"` is what the library has
  always used; whether firmware treats `"es"` or `"pg"` differently is not
  verified against a PLC (#74).
* Session introspection on both clients: `secured_session` (the secured-session
  bit of `ServerSession.Role`), `server_session_roles` (the raw `Roles` mask) and
  `session_oms_version` (negotiated SystemOMS and ProjectOMS, logged as `V1` to
  `V7` at connect, with a warning when a controller reports ProjectOMS 0). The bit
  meanings are inferred from TIA Portal captures, not verified against a PLC
  (#76, #85, #80, #86).
* `device_name()`, `device_family()` and `DEVICE_NAMES` map a controller's order
  number to its module name and family for S7-1200/1500 CPUs, SIPLUS variants,
  software controllers and PLCSIM (#75).
* `attribute_name()` and `describe_attribute()` name attribute ids for the
  ServerSession, Block, CPUexecUnit, Subscription and AlarmSubsystem classes.
  Unknown ids degrade to a numeric description (#84).
* Protocol tables in `protocol.py`: `AttributeFlags` with
  `attribute_flags_description()` (#79), `BlockLanguage` with
  `block_language_name()` (#77), `ServiceResult` with `service_result_code()`
  (#73), `invoke_method_name()` for INVOKE calls (#78), the operating-state
  attribute ids and `OperatingStateRequest` values (#81), and further wire
  constants (#72). The sources of the values are TIA Portal captures unless stated,
  and the constants are not verified against a live PLC. No operating-state write
  path ships (#8).
* PLCSIM / PLCSIM Advanced (key family 03) V1 SessionKey authentication, with an
  ECIES-over-P-256 seed (#65, #56). Emulator-tested only; see the known
  limitations.
* `Ids` gains the data-interface and comment attribute ids (#60).

### Performance

* Full V1 SessionKey authentication takes about 1.3–1.6 ms instead of 446 ms,
  and the challenge fingerprint about 0.01 ms instead of 0.51 ms (#44).

### Readability and auditability (#1)

* The handshake's primitives are identified and implemented directly, in about
  600 lines in `v1_session_key/real_plc/`: SeedTransform is x-only ECDH on a
  160-bit prime-order curve over `GF(2^160 − 47)`; PreSeed, Transform13 and
  KeyDerivation are PRESENT-80; the blob checksum is a GF(2^128) multiply; and
  the challenge fingerprint is a white-boxed fixed-key SPN on AES's inverse
  S-box. HarpoHash and HarpoAesCtr are GHASH and AES-GCM with a 24-bit counter
  (#44).
* No generated code or binary tables ship at runtime. The transpiled HarpoS7
  originals are kept, unshipped, under `old/family0/` as the references the
  tests compare against (#44).
* Tools to regenerate and verify every retained artifact against the pinned
  HarpoS7 revision (#40), plus the analyses and proofs behind the migration
  (#41, #42, #44).

### Bug fixes and hardening

* Stop logging the SessionKey session challenge bytes (#44).
* A V1 SessionKey connect without a password no longer sends the post-auth
  legitimation. S7-1200 PLCs with key family 01 reject it but still serve reads,
  so the connect used to fail. A wrong password still raises
  `S7ConnectionError` (#70, #71).
* SetupSession replies now go through the response dispatcher: a fatal
  SystemEvent is reported instead of being mistaken for a successful setup, and
  the reply function and sequence number are validated (#39, #34).
* `explore()` sends the structured EXPLORE request (#59), and the named tag API
  sends SymbolCRC 0 (#58).
* The server emulator refuses items it cannot resolve and writes whose value is
  not the size their address names (#62).
* The real-PLC acceptance runner redacts the tester's hostname from JUnit
  reports (#38).

### Documentation

* PyPI is the documented installation path for stable users (#31).
* A maintainer map of the V1 SessionKey call path, with a failure-diagnosis
  guide (#37), and the observed firmware-to-session-path mapping (#57).
* Explain previously "unknown" protocol bytes from independent TIA Portal
  captures (#46), and document request-counter, notification-frame and
  diagnostic-subscription behaviour (#47).

### Testing

* Golden TIA Portal ↔ PLCSIM capture fixtures with pinned parser regression
  tests (#48).
* CI runs the oldest and newest Linux, macOS and Windows runners (#63).
* Tests that study retired HarpoS7 code are marked `analysis` and run with
  `pytest --analysis`. CI passes the flag; a plain `pytest` takes about a
  minute (#44).

### Known limitations

* The rewritten cryptography is verified against HarpoS7's vectors, captured
  TIA traffic and the emulator, and was confirmed on an S7-1200 1215C (FW V4.2)
  with both the sync and async clients (#44). A V1 S7-1500 retest of the new
  code is still pending.
* PLCSIM's legacy authentication (key family 03) is implemented (#56) but only
  tested against the emulator. It skips the post-auth legitimation and rejects a
  `password` until a real PLCSIM capture shows what PLCSIM expects (#66).

### Thanks

* @AndrewStuhr for validating the S7-1512SP firmware 2.6 profile on hardware
  (#12, #35).
* @bmappi for the independent TIA Portal capture analysis behind #46–#48 (#45).
* @russwing for S7-1200 and S7-1500 TLS hardware reports (#32, #33).
* @xBiggs for the V1-initial S7-1200 SessionKey hardware testing this code is
  built on.
* @bonk-dev for [HarpoS7](https://github.com/bonk-dev/HarpoS7), which made the
  SessionKey handshake possible.

0.1.0
-----

First release as a standalone package, split out of python-snap7. See the
[v0.1.0 release notes](https://github.com/gijzelaerr/s7commplus/releases/tag/v0.1.0).
