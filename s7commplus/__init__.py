"""S7CommPlus protocol client for S7-1200/1500 PLCs.

Pure Python implementation of the S7CommPlus protocol for direct
communication with Siemens S7-1200 and S7-1500 PLCs. For legacy
S7-300/400 PLCs, use ``snap7.Client`` instead.

Usage::

    from s7commplus import Client

    client = Client()
    client.connect("192.168.1.10")
    data = client.db_read(1, 0, 4)
"""

from .async_client import AsyncSubscriptionQueue
from .async_client import S7CommPlusAsyncClient as AsyncClient
from .alarm import Alarm, AlarmClass, AlarmHmiInfo, AlarmNotification, AlarmText, LanguageId
from .blob_decompressor import (
    PresetStream,
    decompress_blob,
    find_and_decompress,
    find_preset_stream,
    iter_preset_headers,
    iter_preset_streams,
)
from .block_properties import BlockProperties, DataBlockKind
from .cpu_limits import CommunicationLimits
from .cpu_usage import CycleTime, MemoryArea, MemoryUsage
from .network import NetworkParameters
from .block_interface import BlockInterface, BlockInterfaceError, Member, block_interface_from_explore, resolve_id_path
from .catalog import ArrayDimension, SymbolCatalog, SymbolicTag, TagResult
from .client import DBWriteItem, OperatingStateChange, ProgramObject, SymbolicReadItem
from .client import S7CommPlusClient as Client
from .comments import Comments
from .connection import S7CommPlusConnection
from .devices import DEVICE_NAMES, DeviceInfo, device_family, device_name, parse_device_string
from .identification import PlcIdentification
from .error import (
    S7AuthenticationError,
    S7CertificateError,
    S7ConnectionError,
    S7Error,
    S7IntegrityError,
    S7NotConnectedError,
    S7ProtocolError,
    S7RateLimitError,
    S7RequestError,
    S7ReturnValueError,
    S7SubscriptionError,
    S7TimeoutError,
    S7TlsHandshakeError,
    S7WriteError,
)
from .object_model import attribute_name, describe_attribute
from .program_structure import ProgramStructure, StructureBlock, StructureTagTable
from .server import CPUState, DataBlock
from .server import S7CommPlusServer as Server
from .snapshot import DataBlockSnapshot
from .text_library import TextList, TextLists
from .subscription import SubscriptionDiagnostics, SubscriptionItem, SubscriptionNotification, SubscriptionRestoreResult
from .trace import BlockWatchResult, StoredTrace, Trace
from .tag_browser import (
    DataBlock as ExploreDataBlock,
)
from .tag_browser import (
    Tag,
    datablocks_from_explore,
    tags_from_explore,
)
from .zlib_dicts import PresetIdentity

__all__ = [
    "Alarm",
    "AlarmNotification",
    "AlarmText",
    "ArrayDimension",
    "AsyncClient",
    "AsyncSubscriptionQueue",
    "BlockInterface",
    "BlockInterfaceError",
    "BlockProperties",
    "CPUState",
    "Client",
    "Comments",
    "CycleTime",
    "DBWriteItem",
    "DataBlock",
    "DataBlockKind",
    "DataBlockSnapshot",
    "DEVICE_NAMES",
    "ExploreDataBlock",
    "LanguageId",
    "Member",
    "MemoryArea",
    "MemoryUsage",
    "NetworkParameters",
    "OperatingStateChange",
    "PresetIdentity",
    "PresetStream",
    "ProgramObject",
    "S7CommPlusConnection",
    "S7AuthenticationError",
    "S7CertificateError",
    "S7ConnectionError",
    "S7Error",
    "S7IntegrityError",
    "S7NotConnectedError",
    "S7ProtocolError",
    "S7RateLimitError",
    "S7RequestError",
    "S7ReturnValueError",
    "S7SubscriptionError",
    "S7TimeoutError",
    "S7TlsHandshakeError",
    "S7WriteError",
    "Server",
    "SubscriptionItem",
    "SubscriptionNotification",
    "SubscriptionRestoreResult",
    "SubscriptionDiagnostics",
    "SymbolCatalog",
    "SymbolicReadItem",
    "SymbolicTag",
    "Tag",
    "TagResult",
    "block_interface_from_explore",
    "datablocks_from_explore",
    "decompress_blob",
    "attribute_name",
    "describe_attribute",
    "device_family",
    "device_name",
    "parse_device_string",
    "DeviceInfo",
    "PlcIdentification",
    "find_and_decompress",
    "find_preset_stream",
    "iter_preset_headers",
    "iter_preset_streams",
    "resolve_id_path",
    "tags_from_explore",
    "AlarmClass",
    "AlarmHmiInfo",
    "CommunicationLimits",
    "ProgramStructure",
    "StructureBlock",
    "StructureTagTable",
    "TextList",
    "TextLists",
    "BlockWatchResult",
    "StoredTrace",
    "Trace",
]
