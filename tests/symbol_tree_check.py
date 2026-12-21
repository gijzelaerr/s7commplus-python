"""SymbolTree and the catalog over it must give build_flat_list's entries, for any tree. Shared by
conftest's hook and by the tests that check a tree in the test itself, so Hypothesis can shrink a failure."""

import itertools

import pytest

from s7commplus import typeinfo as ti
from s7commplus.catalog import SymbolCatalog, _browse_entry


def assert_tree_matches_flat_list(roots: list[ti.Node], type_objects: list[ti.PObject]) -> None:
    """SymbolTree gives build_flat_list's entries: by name, in order, and in number. So does its catalog."""
    flat = ti.build_flat_list(roots)
    tree = ti.SymbolTree(roots, type_objects)
    first: dict[str, ti.VarInfo] = {}
    for info in flat:
        first.setdefault(info.name, info)  # resolve() finds the first of two tags with one name
    assert [tree.resolve(info.name) for info in flat] == [first[info.name] for info in flat]
    assert list(tree.iter_leaves()) == flat
    assert tree.count() == len(flat)
    assert_catalog_matches_flat_list(flat, tree)


def assert_catalog_matches_flat_list(flat: list[ti.VarInfo], tree: ti.SymbolTree) -> None:
    """The catalog of ``tree`` equals ``SymbolCatalog.from_browse`` of its flat list, or both refuse it."""
    try:
        expected = SymbolCatalog.from_browse([_browse_entry(info) for info in flat])
    except ValueError:
        with pytest.raises(ValueError, match="Duplicate symbolic tag name"):
            SymbolCatalog._from_tree(tree)
        return
    catalog = SymbolCatalog._from_tree(tree)
    tags = list(expected)
    assert (len(catalog), list(catalog)) == (len(tags), tags)
    assert [catalog.resolve(tag.name) for tag in tags] == tags
    # Every name, every part of one that ends before a "." or "[", and names no tag has.
    names = {tag.name for tag in tags}
    prefixes = {tag.name[:i] for tag in tags for i, char in enumerate(tag.name) if char in ".["}
    for name in sorted(names | prefixes | {"", "DB9", *(f"{name}x" for name in prefixes)}):
        assert catalog.members(name) == expected.members(name), name
        if name not in names:
            with pytest.raises(KeyError, match="Unknown symbolic tag"):
                catalog.resolve(name)


def tree_of(*tags: tuple[str, str, ti.Softdatatype]) -> ti.SymbolTree:
    """A SymbolTree whose tags are ``(name, access_sequence, softdatatype)``, in that order, of structs and scalars.

    ``tree_of(("DB1.Motor.Speed", "8A0E0001.A.2", REAL))`` makes root DB1 with struct Motor at LID 0xA holding Speed at LID 2.
    """
    rids = itertools.count(0x91000000)
    types: dict[str, ti.PObject] = {}
    roots: dict[str, ti.Node] = {}

    def type_of(path: str) -> ti.PObject:
        return types.setdefault(path, ti.PObject(relation_id=next(rids)))

    for name, access_sequence, softdatatype in tags:
        root, *members = name.split(".")
        access_area, *lids = (int(part, 16) for part in access_sequence.split("."))
        rid = type_of(root).relation_id
        roots.setdefault(root, ti.Node(node_type=ti.NodeType.ROOT, name=root, access_id=access_area, relation_id=rid))
        path = root
        for depth, (member, lid) in enumerate(zip(members, lids, strict=True)):
            parent, path = types[path], f"{path}.{member}"
            if member in parent.varname_list:
                continue
            if depth == len(members) - 1:
                vte = ti.VartypeListElement(lid=lid, softdatatype=int(softdatatype), offset_info=ti.OffsetInfo(code=8))
            else:
                struct = ti.OffsetInfo(code=12, relation_id=type_of(path).relation_id, has_relation=True)
                vte = ti.VartypeListElement(lid=lid, softdatatype=int(ti.Softdatatype.STRUCT), offset_info=struct)
            parent.vartype_list.append(vte)
            parent.varname_list.append(member)
    return ti.SymbolTree(list(roots.values()), list(types.values()))
