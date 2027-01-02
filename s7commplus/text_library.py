"""The text lists, project languages and configured alarm texts a PLC holds, from EXPLORE replies, without I/O.

.. warning:: This module is **experimental** and may change.

Source: read-only EXPLOREs of a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6, all with TLS
(lab, 2027-01-02). The object and attribute ids are those of dotnetprojects/S7CommPlusDriver, ``Core/Ids.cs`` and
``S7CommPlusTextListService.cs``; the layouts below are what the three CPUs send.

- RID ``0x72`` (class 4672) is the text container. The S7-1500s list the project languages, as Windows LCIDs, in its
  attribute 2717. The CPU 1211C does not send it, but all three have one child per language with the RID
  ``0x8A380000 + LCID``, and one with LCID 0 for the texts of no language.
- RID ``0x8A370000 + LCID`` (class 606) is the library of the text lists in that language, RID ``0x8A360000 + LCID`` that of
  the alarm texts. Attribute 608 holds its index tables, attribute 609 its texts.
- RID ``0x8A7E0000``, the container of the system diagnostics, names some lists in its attribute 3613: a big-endian count
  (UInt32), for each name a list number and the offset of the name (UInt16 each), and the names, each ended by a zero byte.

The tables are little-endian. Each starts with the version 2, a zero, the size in bits of its keys and its own size, all
UInt32; the texts start with the version 2 and their size. An index is a count (UInt32) and that many records. The first
table is one index, right after its header:

- text lists: the number of a list (UInt16) and the offset of its index in the second table (UInt32). That index has a value
  (UInt16) and the offset of its text (UInt32) per record.
- alarm texts: the RID of a block (UInt32) and the offset of its index in the second table (UInt32). That index has the
  number of an alarm (UInt16) and the offset of its index in the third table (UInt32), whose records are the kind of a text
  (one byte) and the offset of the text (UInt32). Kind 0 is the info text, 1 the alarm text and 2 to 10 are the additional
  texts; 255 is no text but a number of unknown meaning.

A text is its size in bytes (UInt16) and UTF-8.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Optional

from .alarm import AlarmText, _Blob, _Object, explored_object
from .protocol import Ids

_VERSION = 2
_TABLE_HEADER_SIZE = 16
_TEXTS_HEADER_SIZE = 8
_INFO_TEXT, _ALARM_TEXT, _LAST_ADDITIONAL_TEXT = 0, 1, 10

#: The numbers TIA Portal gives the text lists of ProDiag supervisions. Source: dotnetprojects/S7CommPlusDriver,
#: ``S7CommPlusTextLists.cs``; no lab CPU has a ProDiag block.
PRODIAG_TEXT_LISTS: dict[str, int] = {
    "SYSTEM_Global_ProDiag_SupervisionCategories": 0x8200,
    "SYSTEM_Global_ProDiag_SupervisionSubCategories1": 0x8201,
    "SYSTEM_Global_ProDiag_SupervisionSubCategories2": 0x8202,
    "SYSTEM_Global_ProDiag_SupervisionTypes": 0x8203,
}


@dataclass(frozen=True)
class TextList:
    """One text list of a PLC in one language.

    Attributes:
        number: The number of the list, which alarm texts use as ``%t#<number>K``.
        language_id: The Windows LCID of the texts; 0 for texts of no language.
        texts: The text of each value.
    """

    number: int
    language_id: int
    texts: dict[int, str] = field(default_factory=dict)


@dataclass(frozen=True)
class TextLists:
    """The text lists of a PLC.

    Attributes:
        languages: The LCIDs of the project languages.
        lists: Every list read, one for each language.
        names: The numbers of the lists that have a known name. The PLC names only its system diagnostics lists; add the
            names of your own lists here to have ``%t#<name>`` filled in.
    """

    languages: tuple[int, ...] = ()
    lists: tuple[TextList, ...] = ()
    names: dict[str, int] = field(default_factory=lambda: dict(PRODIAG_TEXT_LISTS))

    def __post_init__(self) -> None:
        index = {(text_list.number, text_list.language_id): text_list.texts for text_list in reversed(self.lists)}
        object.__setattr__(self, "_index", index)

    def find(self, text_list: int | str, value: int, language_id: int = 0) -> Optional[str]:
        """The text of ``value`` in a list, given by its number or its name.

        A text missing in ``language_id`` is looked up in the list of no language. None when there is none.
        """
        number = self.names.get(text_list) if isinstance(text_list, str) else text_list
        index: dict[tuple[Optional[int], int], dict[int, str]] = self.__dict__["_index"]
        text = index.get((number, language_id), {}).get(value)
        return index.get((number, 0), {}).get(value) if text is None else text


def parse_languages(response: bytes) -> tuple[int, ...]:
    """The LCIDs of the project languages, from an EXPLORE reply of the text container (`Ids.NATIVE_THE_TEXT_CONTAINER_RID`).

    Raises:
        ValueError: If the reply is truncated or malformed, or holds no text container.
    """
    container = explored_object(response, Ids.NATIVE_THE_TEXT_CONTAINER_RID)
    listed = container.attributes.get(Ids.TEXT_CONTAINER_LANGUAGES, [])
    languages = [value for value in (listed if isinstance(listed, list) else [listed]) if isinstance(value, int)]
    for child in container.children:
        if child.relation_id & 0xFFFF0000 == Ids.LANGUAGE_TEXTS_BASE_RID:
            languages.append(child.relation_id & 0xFFFF)
    return tuple(dict.fromkeys(language for language in languages if language))


def parse_text_list_names(response: bytes) -> dict[str, int]:
    """The numbers of the named text lists, from an EXPLORE reply of the system diagnostics (`Ids.SYSTEM_DIAGNOSTICS_RID`).

    Raises:
        ValueError: If the reply is truncated or malformed, or holds no such object.
    """
    blob = explored_object(response, Ids.SYSTEM_DIAGNOSTICS_RID).attributes.get(Ids.SYSTEM_DIAGNOSTICS_TEXT_LIST_NAMES)
    if not isinstance(blob, _Blob):
        return {}
    data = blob.value
    count = int.from_bytes(data[:4], "big")
    start = 4 + 4 * count
    if start > len(data):
        raise ValueError(f"{count} text list names do not fit in {len(data)} bytes")
    names: dict[str, int] = {}
    for number, offset in struct.iter_unpack(">HH", data[4:start]):
        end = data.find(0, start + offset)
        if end < 0:
            raise ValueError(f"The name of text list {number} has no end")
        names[data[start + offset : end].decode("utf-8", errors="replace")] = number
    return names


def _u32(data: bytes, offset: int) -> int:
    if offset + 4 > len(data):
        raise ValueError(f"Text library data of {len(data)} bytes has no number at {offset}")
    return int.from_bytes(data[offset : offset + 4], "little")


class _Library:
    """The index tables and texts of a text library object."""

    def __init__(self, obj: _Object, tables: int) -> None:
        index, texts = obj.attributes.get(Ids.TEXT_LIBRARY_OFFSET_AREA), obj.attributes.get(Ids.TEXT_LIBRARY_STRING_AREA)
        blobs = [blob.value for blob in index if isinstance(blob, _Blob)] if isinstance(index, list) else []
        if len(blobs) != tables or not isinstance(texts, _Blob):
            raise ValueError(f"Text library 0x{obj.relation_id:08X} has no {tables} index tables and texts")
        self._texts = texts.value
        self._tables = blobs
        for table in blobs:
            version, size = _u32(table, 0), _u32(table, 12)
            if version != _VERSION or size != len(table):
                raise ValueError(f"Text library index table of version {version} and size {size}, holding {len(table)} bytes")
        version, size = _u32(self._texts, 0), _u32(self._texts, 4)
        if version != _VERSION or size != len(self._texts):
            raise ValueError(f"Text library texts of version {version} and size {size}, holding {len(self._texts)} bytes")
        # Indexes that do not overlap hold no more records than fit in their table, so a reply cannot ask for more work.
        self._left = [len(table) for table in blobs]

    def records(self, table: int, offset: int, layout: str) -> list[tuple[int, int]]:
        """The (key, offset) records of the index at ``offset`` of a table."""
        data = self._tables[table]
        count = _u32(data, offset)
        size = struct.calcsize(layout)
        self._left[table] -= 4 + count * size
        if offset + 4 + count * size > len(data) or self._left[table] < 0:
            raise ValueError(f"Text library index of {count} records does not fit in its table of {len(data)} bytes")
        return [(key, target) for key, target in struct.iter_unpack(layout, data[offset + 4 : offset + 4 + count * size])]

    def text(self, offset: int) -> str:
        end = offset + 2 + int.from_bytes(self._texts[offset : offset + 2], "little")
        if end > len(self._texts):
            raise ValueError(f"The text at {offset} does not fit in the text library of {len(self._texts)} bytes")
        return self._texts[offset + 2 : end].decode("utf-8", errors="replace")


def parse_text_lists(response: bytes, language_id: int) -> tuple[TextList, ...]:
    """The text lists of one language, from an EXPLORE reply of ``Ids.TEXT_LISTS_BASE_RID + language_id``.

    Raises:
        ValueError: If the reply is truncated or malformed, or holds no such library.
    """
    library = _Library(explored_object(response, Ids.TEXT_LISTS_BASE_RID + language_id), 2)
    return tuple(
        TextList(number, language_id, {value: library.text(text) for value, text in library.records(1, offset, "<HI")})
        for number, offset in library.records(0, _TABLE_HEADER_SIZE, "<HI")
    )


def parse_alarm_texts(response: bytes, language_id: int) -> dict[int, AlarmText]:
    """The configured alarm texts of one language, from an EXPLORE reply of ``Ids.ALARM_TEXTS_BASE_RID + language_id``.

    Returns:
        The texts of each alarm by its `Alarm.cpu_alarm_id`: the RID of its block, the alarm's number and a zero.

    Raises:
        ValueError: If the reply is truncated or malformed, or holds no such library.
    """
    library = _Library(explored_object(response, Ids.ALARM_TEXTS_BASE_RID + language_id), 3)
    result: dict[int, AlarmText] = {}
    for relation_id, alarms in library.records(0, _TABLE_HEADER_SIZE, "<II"):
        for number, kinds in library.records(1, alarms, "<HI"):
            records = library.records(2, kinds, "<BI")
            texts = {kind: library.text(text) for kind, text in records if kind <= _LAST_ADDITIONAL_TEXT}
            result[relation_id << 32 | number << 16] = AlarmText(
                language_id,
                texts.get(_INFO_TEXT, ""),
                texts.get(_ALARM_TEXT, ""),
                tuple(texts.get(kind, "") for kind in range(2, _LAST_ADDITIONAL_TEXT + 1)),
            )
    return result


def encode_text_list_names(names: Mapping[str, int]) -> bytes:
    """The list of names that `parse_text_list_names` reads back as ``names``."""
    entries, texts = struct.pack(">I", len(names)), b""
    for name, number in names.items():
        entries += struct.pack(">HH", number, len(texts))
        texts += name.encode("utf-8") + b"\x00"
    return entries + texts


def encode_text_lists(lists: Mapping[int, Mapping[int, str]]) -> tuple[list[bytes], bytes]:
    """The index tables and texts that `parse_text_lists` reads back as ``lists``, as a PLC lays them out."""
    first, second, texts = struct.pack("<I", len(lists)), b"", b""
    for number, entries in lists.items():
        first += struct.pack("<HI", number, _TABLE_HEADER_SIZE + len(second))
        second += struct.pack("<I", len(entries))
        for value, text in entries.items():
            second += struct.pack("<HI", value, _TEXTS_HEADER_SIZE + len(texts))
            texts += _encode_text(text)
    return [_headed(first, 16), _headed(second, 16)], _headed_texts(texts)


def encode_alarm_texts(alarms: Mapping[int, AlarmText]) -> tuple[list[bytes], bytes]:
    """The index tables and texts that `parse_alarm_texts` reads back as ``alarms``, as a PLC lays them out."""
    blocks: dict[int, list[tuple[int, AlarmText]]] = {}
    for cpu_alarm_id, text in alarms.items():
        blocks.setdefault(cpu_alarm_id >> 32, []).append((cpu_alarm_id >> 16 & 0xFFFF, text))
    first, second, third, texts = struct.pack("<I", len(blocks)), b"", b"", b""
    for relation_id, entries in blocks.items():
        first += struct.pack("<II", relation_id, _TABLE_HEADER_SIZE + len(second))
        second += struct.pack("<I", len(entries))
        for number, alarm_text in entries:
            second += struct.pack("<HI", number, _TABLE_HEADER_SIZE + len(third))
            kinds = dict(enumerate((alarm_text.info_text, alarm_text.alarm_text, *alarm_text.additional_texts)))
            kinds = {kind: kind_text for kind, kind_text in kinds.items() if kind_text}
            third += struct.pack("<I", len(kinds))
            for kind, kind_text in kinds.items():
                third += struct.pack("<BI", kind, _TEXTS_HEADER_SIZE + len(texts))
                texts += _encode_text(kind_text)
    return [_headed(first, 32), _headed(second, 16), _headed(third, 8)], _headed_texts(texts)


def _headed(table: bytes, key_bits: int) -> bytes:
    return struct.pack("<IIII", _VERSION, 0, key_bits, _TABLE_HEADER_SIZE + len(table)) + table


def _headed_texts(texts: bytes) -> bytes:
    return struct.pack("<II", _VERSION, _TEXTS_HEADER_SIZE + len(texts)) + texts


def _encode_text(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<H", len(raw)) + raw
