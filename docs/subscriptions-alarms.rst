Subscriptions and alarms
========================

Data subscriptions
------------------

Both clients subscribe to symbolic variables using access sequences from
``browse`` or ``SymbolicTag`` objects from ``refresh_tag_catalog()``. Tags retain
datatype and reference metadata for decoded notifications:

.. code-block:: python

   from s7commplus import Client

   with Client() as client:
       client.connect("192.168.1.10")
       variables = client.browse()
       sequences = [item["access_sequence"] for item in variables[:2]]

       subscription_id = client.create_subscription(sequences, cycle_ms=100, queue_size=100)
       try:
           notification = client.receive_subscription_notification(subscription_id)
           print(notification.values)
           print(notification.decoded_values)
           print(notification.errors)
           print(client.subscription_diagnostics(subscription_id))
       finally:
           client.delete_subscription(subscription_id)

Raw bytes remain in ``values``. ``decoded_values`` holds the value of each
catalog tag decoded by its type with :meth:`~s7commplus.SymbolicTag.decode_value`,
array elements and the members of struct-array elements included; values
without a conversion, and bytes that are not a valid value of the type, remain
bytes. Since 0.3.0 this also decodes STRING and WSTRING (by their length
header), CHAR, WCHAR, the date and time types, and array elements, which 0.2.0
left as bytes. Catalog tags and access sequences subscribe with SymbolCRC 0,
as named reads and writes do (see :doc:`data-access`): the ``symbol_crc``
reported by a browse is per-entry type metadata, and PLCSIM Advanced answered a
subscription item that carried it with item error 0x13 and no values. Explicit
``SubscriptionItem`` values can set symbol CRCs, sub-areas, and stable
reference IDs.

One subscription request must fit ``client.max_request_bytes``, the request
frame limit described in :doc:`data-access` (default 900; ``0`` disables the
check). At the default that is about 40 to 46 items with a one-level LID path,
fewer with longer paths. ``create_subscription`` raises ``ValueError`` before
sending a larger request, which the PLC would answer by dropping the
connection. For more items, call ``create_subscriptions``: it spreads them, in
order, over as many subscriptions as needed and returns their IDs. Reference
IDs stay unique across the group (an item without one gets its 1-based
position), so a value can be matched to its item whichever subscription
delivered it:

.. code-block:: python

   subscription_ids = client.create_subscriptions(list(catalog), cycle_ms=500)

If creating a subscription after the first fails, ``create_subscriptions``
raises :class:`~s7commplus.error.S7SubscriptionError` from that failure; its
``created`` lists the subscriptions already created, which stay active.
``delete_subscription`` and ``delete_alarm_subscription`` delete only the
subscription named; the session's other data and alarm subscriptions keep
delivering, and new ones can be created on the same session.

The synchronous client also provides ``iter_subscription_notifications`` and
callbacks. The async client provides an async iterator and a queue-like view:

.. code-block:: python

   from s7commplus import AsyncClient

   async with AsyncClient() as client:
       await client.connect("192.168.1.10", use_tls=True, tls_ca="plc-ca.pem")
       catalog = await client.refresh_tag_catalog()
       subscription_id = await client.create_subscription(list(catalog)[:2])
       try:
           queue = client.subscription_queue(subscription_id)
           notification = await queue.get(timeout=10.0)
           print(notification.decoded_values)
       finally:
           await client.delete_subscription(subscription_id)

Finite notification credits are replenished as updates arrive. Queue and
sequence-loss counters are available through ``subscription_diagnostics``.
On disconnect or reconnect, local subscriptions are cleared, because the PLC
releases its subscription objects with the session. After reconnecting, call
``resubscribe()`` to create them again with their items, cycle, credits, queue
size and callbacks. The PLC assigns new IDs, so ``result.restored`` maps each
old ID to its new one (fetch queues and iterators again for the new IDs), and
``result.failed`` holds the error for every subscription the PLC rejected, for
example because a tag was renamed. Those stay pending, so another call retries
them, and ``forget_lost_subscriptions()`` drops them. Notifications from the
gap are not replayed, and alarm subscriptions are not restored. Automatic
reconnect stands down while subscriptions are live or await ``resubscribe()``
(see :doc:`connections`). The synchronous receiver blocks until a
notification arrives or its timeout runs out (see :doc:`connections`).

.. code-block:: python

   client.connect("192.168.1.10")
   result = client.resubscribe()
   for old_id, new_id in result.restored.items():
       print(f"{old_id:#x} is now {new_id:#x}")

Active alarms
-------------

Read a snapshot without creating a subscription:

.. code-block:: python

   from s7commplus import LanguageId

   alarms = client.read_alarms([LanguageId.ENGLISH_UNITED_STATES])
   for alarm in alarms:
       print(alarm.cpu_alarm_id, alarm.state, alarm.name)

Text lists, alarm texts and alarm classes
-----------------------------------------

An alarm text may name a text list, such as ``@1%t#280K@``. ``get_text_lists`` reads the lists of
the project and those of the PLC's system diagnostics, in every language of the project. Pass them
on to have the texts filled in:

.. code-block:: python

   lists = client.get_text_lists()
   for alarm in client.read_alarms(text_lists=lists):
       print(alarm.texts[1033].alarm_text, alarm.hmi.priority if alarm.hmi else None)

   print(lists.find("SYSTEM_SDiagS7P_CPUTextLib", 4, 1033))  # by name or number

``receive_alarm_notification`` takes ``text_lists`` too. The lists change only with a download, so read
them once. The PLC names only its system diagnostics lists. For a text with ``%t#MyList``, add the
number of that list to ``lists.names``. A token that cannot be filled in stays in the text.

``get_languages`` lists the languages, ``get_alarm_texts`` the texts of every alarm the PLC can raise, and
``get_alarm_classes`` the alarm classes. ``Alarm.hmi`` holds the priority, class and producer of an alarm.

These reads are experimental. Their layouts were recorded on a CPU 1211C FW V4.7, a CPU 1511-1 PN
FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6, all with TLS. None of them had an active alarm, so the way
an active system diagnostics alarm fills its texts is derived from the texts and not yet seen on a PLC.

Alarm notifications
-------------------

.. code-block:: python

   subscription_id = client.create_alarm_subscription(
       language_ids=[LanguageId.ENGLISH_UNITED_STATES]
   )
   try:
       notification = client.receive_alarm_notification(
           [LanguageId.ENGLISH_UNITED_STATES]
       )
       for alarm in notification.alarms:
           print(alarm.cpu_alarm_id, alarm.state)
   finally:
       client.delete_alarm_subscription(subscription_id)

On an S7-1200, with or without TLS, call ``create_alarm_subscription()``
without ``language_ids`` and ``domains``. A CPU 1214C FW V4.2 without TLS
(#173) and a CPU 1211C FW V4.7 over TLS refuse the subscription when it carries
the domain filter or the text attributes, so the client leaves them out there
and raises ``ValueError`` if either is given. The client recognises the
S7-1200 by its key family or, over TLS, by the order number the PLC reports.
Alarm texts are not requested on that PLC.

Both alarm receivers take a per-call ``timeout`` in seconds; without one they
wait for the ``notification_timeout`` passed to ``connect()``, else the request
timeout, and raise ``S7TimeoutError`` when it runs out:

.. code-block:: python

   notification = client.receive_alarm_notification(timeout=600.0)

Alarm and data notifications are routed to their respective receivers when
the client encounters them on the same connection. Keep one active receive
loop per client so two readers do not consume the same transport stream.

Notification frame anatomy
--------------------------

Notifications arrive as their own frame family (opcode 0x33) pushed by the PLC
on the subscription rid. The shared header after the subscription id carries
three UInt16 fields. Independent TIA captures show the constant pattern
``04 00 00 00 00 00`` there on different subscription objects, so the first
value is a marker (probably a notification format version), not a counter.
The parser skips these bytes.

What follows depends on the notification family:

- Alarm notifications: credit tick, sequence number (VLQ), change counter, and
  a timestamp when the change counter is zero. This is what
  ``parse_alarm_notification`` implements.
- Event and data notifications (what TIA gets from its online status and
  diagnostic event subscriptions): a zero byte, the sequence number (VLQ),
  another zero byte, an 8 byte timestamp block, then the value records. The
  two families look similar but are not interchangeable, so parsers should
  keep them separate.

Diagnostic events (Online and diagnostics view)
-----------------------------------------------

The objects behind TIA's Online and diagnostics view are plain OMS objects and
can be explored and subscribed to like any other object. Under ASRoot, rid 3
is PLCProgram, rid 10 is SWEvents, and the event objects live at rids 101 to
113 (DiagnosticError is 103, StartupEvent is 107, and so on). An EXPLORE of
rid 3 with the TIA attribute set returns the full tree in one response.

Subscribing works the same way as data subscriptions: create the subscription
object, register the watched attributes with SetMultiVariables, and the PLC
pushes notifications on the subscription rid. From the TIA decompile, the
diagnostic buffer TIA renders is the ASLog object (class 2448) with the
attributes LogEntry (2447), LogEntry2 (8062), and HeadPositionIndicator (3693).
