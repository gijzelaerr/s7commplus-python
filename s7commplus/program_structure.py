"""The blocks of a PLC program in the folders of the TIA project, from an EXPLORE reply, without I/O.

.. warning:: This module is **experimental** and may change.

An EXPLORE of RID ``0x8A11FFFF`` ("EsInfo_FFFF", class 4273) for its attribute 4275 returns a BLOB with an XML document,
compressed with zlib and no preset dictionary. The stream ends without zlib's last block and checksum. The document has:

- ``Entity Id="Target"``: in ``GroupStructureV2`` one ``Unit`` with the folders of its program blocks, PLC data types and tag
  tables, each a ``Group`` that holds more groups and ``OnlineId`` elements. An ``OnlineId`` is the RID of a block or the name of
  a tag table, with its first character escaped as XML names are (``_x0032_316173412`` is 2316173412). What is in no folder is
  not in that tree. ``TagTables`` lists the tag tables with their time of change.
- an ``Entity`` with a ``Rid`` for each block, with a ``Header`` of its name, number, type, language and time of change.

Source: a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6, all with TLS (lab, 2027-01-02), whose
projects have block folders but no software units and no folders of data types or tag tables. That the RID holds the folders is
known from dotnetprojects/S7CommPlusDriver.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Optional

from .alarm import _Blob, explored_object
from .protocol import Ids

#: The most bytes of XML to unpack; the largest seen is 250 KB, for 129 blocks.
MAX_DOCUMENT_SIZE = 64 * 1024 * 1024

_ESCAPED = re.compile(r"_x([0-9A-Fa-f]{4})_")


@dataclass(frozen=True)
class StructureBlock:
    """A block or PLC data type of the program.

    Attributes:
        relation_id: Its RID.
        name: Its name.
        number: Its number.
        block_type: ``"OB"``, ``"FB"``, ``"FC"``, ``"DB"`` or ``"UDT"``, as the PLC sends it.
        subtype: A finer type, e.g. ``"OB.ProgramCycle"`` or ``"DB.Safety"``.
        language: Its programming language, e.g. ``"SCL"``, ``"FBD_CLASSIC"`` or ``"DB"``; empty for a data type.
        modified: When it was last changed, in UTC, as the PLC writes it (ISO 8601 with seven decimals).
        folder: The names of the folders it is in, the outermost first; empty outside any folder.
    """

    relation_id: int
    name: str
    number: int
    block_type: str
    subtype: str
    language: str
    modified: str
    folder: tuple[str, ...] = ()


@dataclass(frozen=True)
class StructureTagTable:
    """A tag table of the program: its name, when it was last changed (see `StructureBlock.modified`) and its folders."""

    name: str
    modified: str
    folder: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProgramStructure:
    """The blocks, data types and tag tables of a PLC program with their folders.

    Attributes:
        blocks: The blocks and data types, in the order the PLC lists them.
        tag_tables: The tag tables. An S7-1200 lists none.
        xml: The document they were read from, which also has fingerprints of each block.
    """

    blocks: tuple[StructureBlock, ...]
    tag_tables: tuple[StructureTagTable, ...]
    xml: str

    def folders(self) -> tuple[tuple[str, ...], ...]:
        """The folders that hold something, each as the names of its path, sorted."""
        folders = {block.folder for block in self.blocks} | {table.folder for table in self.tag_tables}
        return tuple(sorted(folders - {()}))

    def in_folder(self, *folder: str) -> tuple[StructureBlock, ...]:
        """The blocks directly in a folder, given by the names of its path; without names those in no folder."""
        return tuple(block for block in self.blocks if block.folder == folder)


def _document(response: bytes) -> str:
    blob = explored_object(response, Ids.ES_INFO_RID).attributes.get(Ids.CONSTANTS_GLOBAL_SYMBOLICS)
    if not isinstance(blob, _Blob):
        raise ValueError("The reply does not carry the program structure (attribute 4275)")
    # not zlib.decompress, which refuses a stream without an end
    stream = zlib.decompressobj()
    try:
        document = stream.decompress(blob.value, MAX_DOCUMENT_SIZE)
    except zlib.error as exc:
        raise ValueError(f"The program structure cannot be unpacked: {exc}") from exc
    if stream.unconsumed_tail:
        raise ValueError(f"The program structure is larger than {MAX_DOCUMENT_SIZE} bytes")
    return document.decode("utf-8", errors="replace")


def _unescaped(text: str) -> str:
    return _ESCAPED.sub(lambda match: chr(int(match.group(1), 16)), text)


def _folders(target: Optional[ET.Element]) -> Iterator[tuple[str, tuple[str, ...]]]:
    """Each online id in the folders with the path of its folder."""
    for unit in target.iterfind("GroupStructureV2/Unit") if target is not None else ():
        unit_name = unit.get("Name", "")
        top: tuple[str, ...] = (unit_name,) if unit_name else ()
        pending = [(group, top) for section in unit for group in section.iterfind("Group")]
        while pending:
            group, parent = pending.pop()
            path = (*parent, group.get("Name", ""))
            for online_id in group.iterfind("OnlineId"):
                yield _unescaped(online_id.text or ""), path
            pending.extend((child, path) for child in group.iterfind("Group"))


def parse_program_structure(response: bytes) -> ProgramStructure:
    """The program structure, from an EXPLORE reply of `Ids.ES_INFO_RID` for `Ids.CONSTANTS_GLOBAL_SYMBOLICS`.

    Raises:
        ValueError: If the reply is truncated or malformed, or does not carry the structure.
    """
    xml = _document(response)
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"The program structure is not XML: {exc}") from exc
    target = next((entity for entity in root.iterfind("Entity") if entity.get("Id") == "Target"), None)
    folders = dict(_folders(target))
    blocks = []
    for entity in root.iterfind("Entity"):
        header = entity.find("Header")
        if entity.get("Id") != "Block" or header is None:
            continue
        relation_id = entity.get("Rid", "")
        blocks.append(
            StructureBlock(
                int(relation_id),
                header.get("Name", ""),
                int(header.get("Number", "")),
                header.get("Type", ""),
                header.get("SubType", ""),
                header.get("ProgrammingLanguage", ""),
                header.get("LastModified", ""),
                folders.get(relation_id, ()),
            )
        )
    tables = [
        StructureTagTable(name, table.get("LoadRelevantModifiedTime", ""), folders.get(name, ()))
        for table in (target.iter("TagTable") if target is not None else ())
        for name in [table.get("Name", "")]
    ]
    return ProgramStructure(tuple(blocks), tuple(tables), xml)


def encode_program_structure(blocks: Sequence[StructureBlock]) -> bytes:
    """A compressed document that `parse_program_structure` reads back as ``blocks``, for the emulator."""
    root = ET.Element("PlcContentInfo")
    unit = ET.SubElement(ET.SubElement(ET.SubElement(root, "Entity", Id="Target"), "GroupStructureV2"), "Unit", Name="")
    groups: dict[tuple[str, ...], ET.Element] = {(): ET.SubElement(unit, "ProgramBlocks")}
    for block in blocks:
        for depth in range(1, len(block.folder) + 1):
            path = block.folder[:depth]
            if path not in groups:
                groups[path] = ET.SubElement(groups[path[:-1]], "Group", Name=path[-1])
        if block.folder:
            digits = str(block.relation_id)
            ET.SubElement(groups[block.folder], "OnlineId").text = f"_x{ord(digits[0]):04x}_{digits[1:]}"
        entity = ET.SubElement(root, "Entity", Id="Block", Rid=str(block.relation_id))
        header = ET.SubElement(entity, "Header", Name=block.name, Number=str(block.number), Type=block.block_type)
        header.set("SubType", block.subtype)
        if block.language:
            header.set("ProgrammingLanguage", block.language)
        header.set("LastModified", block.modified)
    stream = zlib.compressobj()
    # like a PLC, without zlib's last block and checksum
    return stream.compress(ET.tostring(root, encoding="utf-8")) + stream.flush(zlib.Z_SYNC_FLUSH)
