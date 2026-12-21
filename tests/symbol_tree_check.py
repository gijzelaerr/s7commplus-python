"""SymbolTree must give build_flat_list's entries, for any tree. Shared by conftest's hook and
by the tests that check a tree in the test itself, so Hypothesis can shrink a failure."""

from s7commplus import typeinfo as ti


def assert_tree_matches_flat_list(roots: list[ti.Node], type_objects: list[ti.PObject]) -> None:
    """SymbolTree gives build_flat_list's entries: by name, in order, and in number."""
    flat = ti.build_flat_list(roots)
    tree = ti.SymbolTree(roots, type_objects)
    first: dict[str, ti.VarInfo] = {}
    for info in flat:
        first.setdefault(info.name, info)  # resolve() finds the first of two tags with one name
    assert [tree.resolve(info.name) for info in flat] == [first[info.name] for info in flat]
    assert list(tree.iter_leaves()) == flat
    assert tree.count() == len(flat)
