API reference
=============

Clients
-------

.. autoclass:: s7commplus.Client
   :members:
   :undoc-members:

.. autoclass:: s7commplus.AsyncClient
   :members:
   :undoc-members:

.. autoclass:: s7commplus.ProgramObject

.. autoclass:: s7commplus.BlockProperties
   :members: language_name

.. autoclass:: s7commplus.DataBlockKind
   :members:

.. autoclass:: s7commplus.OperatingStateChange
   :members:

.. autoclass:: s7commplus.CycleTime

.. autoclass:: s7commplus.MemoryUsage

.. autoclass:: s7commplus.MemoryArea
   :members: free

.. autoclass:: s7commplus.CommunicationLimits

.. autoclass:: s7commplus.ProgramStructure
   :members: folders, in_folder

.. autoclass:: s7commplus.StructureBlock

.. autoclass:: s7commplus.StructureTagTable

.. autoclass:: s7commplus.Trace
   :members: completed

.. autoclass:: s7commplus.StoredTrace

.. autoclass:: s7commplus.BlockWatchResult
   :members: rlo, executions

.. autoclass:: s7commplus.DataBlockSnapshot

Symbolic tags
-------------

.. autoclass:: s7commplus.SymbolCatalog
   :members:

.. autoclass:: s7commplus.SymbolicTag
   :members:

.. autoclass:: s7commplus.ArrayDimension
   :members:

.. autoclass:: s7commplus.TagResult
   :members:

.. automodule:: s7commplus.values
   :members: decode, encode, assemble, split

Block interfaces
----------------

.. autoclass:: s7commplus.BlockInterface
   :members:

.. autoclass:: s7commplus.Member
   :members:

.. autoexception:: s7commplus.BlockInterfaceError

.. autofunction:: s7commplus.resolve_id_path

.. autofunction:: s7commplus.block_interface_from_explore

.. autofunction:: s7commplus.find_preset_stream

.. autofunction:: s7commplus.iter_preset_streams

.. autofunction:: s7commplus.iter_preset_headers

.. autofunction:: s7commplus.decompress_blob

.. autofunction:: s7commplus.find_and_decompress

.. autoclass:: s7commplus.PresetStream
   :members:

.. autoclass:: s7commplus.PresetIdentity
   :members:

Comments
--------

.. autoclass:: s7commplus.Comments
   :members: find, languages, languages_present

Subscriptions and alarms
------------------------

.. autoclass:: s7commplus.SubscriptionItem
   :members:

.. autoclass:: s7commplus.SubscriptionNotification
   :members:

.. autoclass:: s7commplus.Alarm
   :members:

.. autoclass:: s7commplus.AlarmNotification
   :members:

.. autoclass:: s7commplus.AlarmText
   :members:

.. autoclass:: s7commplus.AlarmHmiInfo

.. autoclass:: s7commplus.AlarmClass

.. autoclass:: s7commplus.TextLists
   :members: find

.. autoclass:: s7commplus.TextList

.. autoclass:: s7commplus.LanguageId
   :members:

Server emulator
---------------

.. autoclass:: s7commplus.Server
   :members:

.. autoclass:: s7commplus.DataBlock
   :members:

.. autoclass:: s7commplus.CPUState
   :members:

.. autofunction:: s7commplus.server.forward_to

Protocol enums
--------------

.. autoclass:: s7commplus.protocol.DataType
   :members:

.. autoclass:: s7commplus.protocol.AccessLevel
   :members:

.. autoclass:: s7commplus.protocol.ArrayKind
   :members:

Return values
-------------

.. autoclass:: s7commplus.protocol.ReturnValue
   :members:

.. autoclass:: s7commplus.protocol.ServiceResult
   :members:
   :undoc-members:

.. autoclass:: s7commplus.protocol.GenericError
   :members:
   :undoc-members:

.. autoclass:: s7commplus.protocol.ErrorSource
   :members:
   :undoc-members:

.. autoclass:: s7commplus.protocol.OperatingStateRequest
   :members:

Exceptions
----------

Every class below is also importable from ``s7commplus``. ``S7RequestError``,
``S7WriteError``, ``S7SubscriptionError`` and ``S7NotConnectedError`` are also
``RuntimeError`` subclasses.

.. automodule:: s7commplus.error
   :members: S7Error, S7ConnectionError, S7NotConnectedError, S7CertificateError, S7TlsHandshakeError, S7ProtocolError, S7IntegrityError, S7ReturnValueError, S7TimeoutError, S7AuthenticationError, S7RateLimitError, S7WriteError, S7SubscriptionError, S7RequestError
