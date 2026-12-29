"""Reviewed setup code for the SQLite ownership tests."""

import __future__
import ast
from collections.abc import Iterator
import hashlib
from pathlib import Path
from types import CodeType, MappingProxyType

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

# Keep the exact short definitions alongside the approvals for the longer methods.
_INITIALIZER = """def __init__(
        self,
        db_path: Path,
        *,
        http: HttpClient | None = None,
        ttl_seconds: int = _DEFAULT_TTL,
    ) -> None:
        self._db_path = db_path
        self._http = http
        self._ttl = ttl_seconds
        self._conn: sqlite3.Connection | None = None"""

_CLOSE = """def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None"""

_DATABASE_METHODS = MappingProxyType({
    "_init_db": "1fb90685d68a191dc43f4292bdbfe048609c30d9a16ee4e330bf43fbbf18c11f",
    "ensure_fresh": "783fbcd142abb0510168f6172f3e7c4a928b11b4665af0a44dcde4856092e347",
    "query": "582f9bd3a53bea265dcec093a6db037b6d914c72e29d4c3f8566f30f0082f353",
    "_lookup_rows": "f041ebf34ae60373be2fa15b8b8e4c4093c37f104ed5826811b5c86163463d67",
})


def _database_class(tree: ast.Module, text: str, names: set[str]) -> ast.ClassDef:
    classes = (
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "OsvOfflineDB"
    )
    cls = next(classes)
    assert next(classes, None) is None
    # Definition effects lie outside the reviewed method bodies.
    assert not (cls.bases or cls.keywords or cls.decorator_list or cls.type_params)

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
        if method.name == "__init__":
            assert segment == _INITIALIZER
        elif method.name == "close":
            assert segment == _CLOSE
        else:
            assert hashlib.sha256(segment.encode()).hexdigest() == _DATABASE_METHODS[method.name]
    cls.body = list(methods)
    return cls


def database_setup(source: Path, *, include_refresh: bool) -> ast.Module:
    """Return a fresh syntax tree for the caller's private SQLite namespace."""
    text = source.read_text()
    tree = ast.parse(text)
    names = {"__init__", "_init_db", "close"}
    if include_refresh:
        names.add("ensure_fresh")
    cls = _database_class(tree, text, names)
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
    return ast.Module(body=[*settings, cls], type_ignores=[])


_RECONNECT_CASE = """def test_close_releases_connection(tmp_path: Path) -> None:
    with closing(OsvOfflineDB(tmp_path / "osv.sqlite", http=_ZipServingHttp({}))) as db:
        db.ensure_fresh(["Homebrew"])
        db.close()
        # Subsequent operations must still work (lazy reconnect).
        assert db.query("PyPI", "x", "1.0") == []"""

_TIMEOUT_CASE = r'''def test_connection_waits_out_a_concurrent_ingest(tmp_path: Path) -> None:
    """The DB is shared across processes (~/.raptor/cache/sca) and a
    refresh holds one long write transaction; the 5s default busy
    timeout crashed the losing scan with \"database is locked\". The
    connection must be configured to wait out a full ingest."""
    with closing(OsvOfflineDB(tmp_path / "osv.sqlite", http=_ZipServingHttp({}))) as db:
        db._init_db()
        (timeout_ms,) = db._conn.execute("PRAGMA busy_timeout").fetchone()
        assert timeout_ms >= 30_000'''


def _check_unique_names(tree: ast.Module, names: set[str]) -> None:
    selected = [
        node.name for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names
    ]
    assert len(selected) == len(names) and set(selected) == names


def connection_fixture_code(root: Path, *, reconnect: bool) -> Iterator[CodeType]:
    """Compile the two source files in order for the caller's private namespace."""
    source = root / "packages/sca/tests/test_osv_offline.py"
    text = source.read_text()
    tree = ast.parse(text)
    if reconnect:
        case = "test_close_releases_connection"
        expected = _RECONNECT_CASE
    else:
        case = "test_connection_waits_out_a_concurrent_ingest"
        expected = _TIMEOUT_CASE
    _check_unique_names(tree, {"_ZipServingHttp", case})
    definitions: list[ast.stmt] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "_ZipServingHttp":
            assert not node.decorator_list
            segment = ast.get_source_segment(text, node)
            assert segment is not None
            assert hashlib.sha256(segment.encode()).hexdigest() == OFFLINE_HELPERS[node.name]
            definitions.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name == case:
            assert not node.decorator_list
            assert ast.get_source_segment(text, node) == expected
            definitions.append(node)
    assert len(definitions) == 2
    yield compile(
        ast.Module(body=definitions, type_ignores=[]), str(source), "exec",
        flags=__future__.annotations.compiler_flag,
    )

    source = root / "packages/sca/osv_offline.py"
    text = source.read_text()
    tree = ast.parse(text)
    methods = {"__init__", "close", "_init_db"}
    constants = {"_DEFAULT_TTL", "_BUSY_TIMEOUT_SECONDS"}
    if reconnect:
        methods.update({"ensure_fresh", "query", "_lookup_rows"})
        constants.add("_BUCKET_NAME")
    _check_unique_names(tree, methods | ({"_storage_ecosystem"} if reconnect else set()))
    settings = [
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id in constants for t in node.targets)
    ]
    assert len(settings) == len(constants)
    declarations = []
    for setting in settings:
        segment = ast.get_source_segment(text, setting)
        assert segment is not None
        declarations.append(segment)
    assert tuple(declarations[:2]) == DATABASE_SETTINGS
    body: list[ast.stmt] = list(settings)
    if reconnect:
        # The reconnect case also checks the entire bucket mapping in source order.
        assignments = "\n".join(declarations)
        assert hashlib.sha256(assignments.encode()).hexdigest() == (
            "dc0d7c6917195cd761d966fe3ecd762e86ed1f6bdbb3207455db747f0ee29c92"
        )
        (storage,) = (
            fn for fn in tree.body
            if isinstance(fn, ast.FunctionDef) and fn.name == "_storage_ecosystem"
        )
        assert not storage.decorator_list
        segment = ast.get_source_segment(text, storage)
        assert segment is not None
        assert hashlib.sha256(segment.encode()).hexdigest() == (
            "df4679e684e8ac9e8e40c2a82f76c1cb7aca7d3eb059995a5f97b6cb945b8398"
        )
        body.append(storage)
    body.append(_database_class(tree, text, methods))
    yield compile(
        ast.Module(body=body, type_ignores=[]), str(source), "exec",
        flags=__future__.annotations.compiler_flag,
    )
