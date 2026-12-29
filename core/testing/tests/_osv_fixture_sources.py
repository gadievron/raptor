"""Reviewed setup code for the SQLite ownership tests."""

import ast
import hashlib
from pathlib import Path
from types import MappingProxyType

# These approvals belong to test_osv_offline.py. The matching fixtures
# have different implementations with some of the same names.
OFFLINE_HELPERS = MappingProxyType({
    "_ZipServingHttp": "76d0196ec55c5571b9c37cb3082477bda904dfd7d723fecb1e5daed7e4b73237",
    "_make_zip": "f732af7e35826c8e0b292c07919703f0dad5e262ffffe7deeb37f540c902e9c5",
    "_osv": "3299ea1897f88336e8fb589319b4061876d40576b8511ab8cc949f25014a0b9c",
})

# The matching test module defines its own HTTP fixture.
MATCHING_HTTP_SHA256 = "8cf2fd7503e8c0105429580c8ce6e454ae4a6602edf7cc90cb07f29ccfddf857"

DATABASE_SETTINGS = (
    "_DEFAULT_TTL = 24 * 3600",
    "_BUSY_TIMEOUT_SECONDS = 60",
)

DATABASE_METHODS = MappingProxyType({
    "__init__": "ac3320734fc9ff1b6765979b7e5fbfddf2ecfff1ecaf78b41f3725e00d4aacb7",
    "close": "8e461a9115af3afa45bb666cbc0ff8abfd4e9b8f1f90f3d77474f287193748ce",
    "_init_db": "1fb90685d68a191dc43f4292bdbfe048609c30d9a16ee4e330bf43fbbf18c11f",
    "ensure_fresh": "783fbcd142abb0510168f6172f3e7c4a928b11b4665af0a44dcde4856092e347",
})


def database_setup(source: Path, *, include_refresh: bool) -> ast.Module:
    """Return a fresh syntax tree for the caller's private SQLite namespace."""
    text = source.read_text()
    tree = ast.parse(text)
    classes = (
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "OsvOfflineDB"
    )
    cls = next(classes)
    assert next(classes, None) is None
    # Definition effects lie outside the reviewed method bodies.
    assert not (cls.bases or cls.keywords or cls.decorator_list or cls.type_params)

    names = {"__init__", "_init_db", "close"}
    if include_refresh:
        names.add("ensure_fresh")
    methods = [
        node for node in cls.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert len(methods) == len(names)
    assert {method.name for method in methods} == names
    for method in methods:
        assert not method.decorator_list
        segment = ast.get_source_segment(text, method)
        assert segment is not None
        assert hashlib.sha256(segment.encode()).hexdigest() == DATABASE_METHODS[method.name]

    settings = [
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name)
            and target.id in {"_DEFAULT_TTL", "_BUSY_TIMEOUT_SECONDS"}
            for target in node.targets
        )
    ]
    assert tuple(ast.get_source_segment(text, node) for node in settings) == DATABASE_SETTINGS
    cls.body = list(methods)
    return ast.Module(body=[*settings, cls], type_ignores=[])
