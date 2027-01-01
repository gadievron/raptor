"""Exact offline fixture closes its first connection before a lazy reconnect."""

import __future__
import ast
import builtins
from contextlib import closing
import hashlib
import json
import logging
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace

import pytest

from core.testing.tests._osv_fixture_sources import connection_fixture_code

ROOT = Path(__file__).resolve().parents[3]
# Each definition has one approval. Keep short functions verbatim, including
# docstrings, and use the existing digests for longer definitions.
SPEC = [
    {
        "path": "packages/sca/ecosystems.py",
        "pins": {
            "distro_base": '''def distro_base(ecosystem: str) -> str | None:
    """Return the distro base name for image-derived ecosystem
    strings (``"Alpine:v3.16"`` → ``"Alpine"``), or ``None`` when
    the ecosystem is not a distro one."""
    base = ecosystem.split(":", 1)[0]
    return base if base in DISTRO_ECOSYSTEM_BASES else None'''
        },
        "constant_names": ["DISTRO_ECOSYSTEM_BASES"],
        "constant_source": 'DISTRO_ECOSYSTEM_BASES = ("Alpine", "Debian", "Red Hat", "Ubuntu")',
    },
    {
        "path": "packages/sca/osv.py",
        "pins": {
            "_canonical_name": "c8d4f6d5d612278da0ce9a40a84aac9a9eb9af6f02f150f9e8e30b46f45808d6",
            "_gha_parent_repo": '''def _gha_parent_repo(name: str) -> str:
    """Collapse a GHA sub-action ref to its ``owner/repo`` parent."""
    parts = name.split("/")
    return "/".join(parts[:2]) if len(parts) > 2 else name''',
        },
        "constant_names": [],
    },
    {
        "path": "packages/sca/naming.py",
        "pins": {
            "pep503_name": '''def pep503_name(name: str) -> str:
    """PEP 503 canonical form: fold ``-``/``_``/``.`` runs to ``-``,
    lowercase."""
    return _PEP503_RUNS_RE.sub("-", name).lower()''',
            "fold_name": "77e67f425d145ab7df80d9fed8b31daba4c426f7b315e0ab5c0bad934bb8326b",
        },
        "constant_names": ["_PEP503_RUNS_RE"],
        "constant_source": '_PEP503_RUNS_RE = re.compile(r"[-_.]+")',
    },
    {
        "path": "core/oci/distro.py",
        "pins": {
            "context_error": "26b0c3cc0007c5737bcc7a18532dc0d70847778716379c36655566785048e568"
        },
        "constant_names": ["_UBUNTU_LTS"],
        "constant_source": (
            '_UBUNTU_LTS = frozenset({"10.04", "12.04", "14.04", "16.04", "18.04",\n'
            '                         "20.04", "22.04", "24.04", "26.04"})'
        ),
    },
]


def _exercise(tmp_path, deny, expected_closed):
    connections, objects, events, imports, lookups, denials = [], [], [], [], [], []
    database = tmp_path / "osv.sqlite"
    logger = logging.Logger("owned.osv.reconnect", logging.CRITICAL)
    logger.manager = logging.Manager(logging.RootLogger(logging.CRITICAL))
    namespace = {
        "re": re,
        "Path": Path,
        "closing": closing,
        "logger": logger,
        "__package__": "packages.sca",
    }

    def importing(name, globals=None, locals=None, fromlist=(), level=0):
        assert (
            name == "ecosystems" and level == 1 and tuple(fromlist) == ("distro_base",)
        )
        imports.append((name, level, tuple(fromlist)))
        return SimpleNamespace(distro_base=namespace["distro_base"])

    namespace["__builtins__"] = {**vars(builtins), "__import__": importing}

    class Connection(sqlite3.Connection):
        def close(self):
            super().close()
            events.append(("close", self.ordinal))

        def execute(self, sql, *args):
            if sql.startswith("SELECT json FROM advisories"):
                lookups.append((self.ordinal, sql, args))
            return super().execute(sql, *args)

    def is_closed(connection):
        try:
            connection.execute("SELECT 1")
        except sqlite3.ProgrammingError as exc:
            assert "closed" in str(exc)
            return True
        return False

    def connected(path, **kwargs):
        assert path == str(database) and len(objects) == 1
        ordinal = len(connections)
        assert ordinal in (0, 1)
        assert objects[0]._conn is None
        if ordinal == 1:
            assert is_closed(connections[0])
            assert events == [("open", 0), ("close", 0)]
        connection = sqlite3.connect(path, factory=Connection, **kwargs)
        connection.ordinal = ordinal
        connections.append(connection)
        events.append(("open", ordinal))
        if deny and ordinal == 1:

            def authorize(action, table, column, *_):
                if (
                    action == sqlite3.SQLITE_READ
                    and table == "advisories"
                    and column == "json"
                ):
                    denials.append((table, column))
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            connection.set_authorizer(authorize)
        return connection

    namespace["sqlite3"] = SimpleNamespace(connect=connected)
    for code in connection_fixture_code(ROOT, reconnect=True):
        exec(code, namespace)
    for spec in SPEC:
        source = ROOT / spec["path"]
        text = source.read_text()
        tree = ast.parse(text)
        definitions = [
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name in spec["pins"]
        ]
        assert len(definitions) == len(spec["pins"])
        assert {n.name for n in definitions} == set(spec["pins"])
        assert sum(
            isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in spec["pins"]
            for n in ast.walk(tree)
        ) == len(definitions)
        for node in definitions:
            assert not node.decorator_list
            segment = ast.get_source_segment(text, node)
            assert segment is not None
            expected = spec["pins"][node.name]
            if expected.startswith("def "):
                assert segment == expected
            else:
                assert hashlib.sha256(segment.encode()).hexdigest() == expected
        constants = [
            n
            for n in tree.body
            if isinstance(n, ast.Assign)
            and any(
                isinstance(z, ast.Name) and z.id in spec["constant_names"]
                for z in n.targets
            )
        ]
        assert len(constants) == len(spec["constant_names"])
        if spec["constant_names"]:
            declarations = "\n".join(ast.get_source_segment(text, n) for n in constants)
            assert "constants_sha256" not in spec
            assert declarations == spec["constant_source"]
        exec(
            compile(
                ast.Module(body=[*constants, *definitions], type_ignores=[]),
                str(source),
                "exec",
                flags=__future__.annotations.compiler_flag,
            ),
            namespace,
        )
    component = namespace["OsvOfflineDB"]

    def constructed(*args, **kwargs):
        obj = component(*args, **kwargs)
        objects.append(obj)
        return obj

    namespace["OsvOfflineDB"] = constructed
    try:
        if deny:
            with pytest.raises(sqlite3.DatabaseError) as caught:
                namespace["test_close_releases_connection"](tmp_path)
            assert caught.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert denials == [("advisories", "json")]
        else:
            namespace["test_close_releases_connection"](tmp_path)
            assert denials == []
        assert len(connections) == 2 and connections[0] is not connections[1]
        assert (
            is_closed(connections[0]) and is_closed(connections[1]) is expected_closed
        )
        assert objects[0]._conn is (None if expected_closed else connections[1])
        assert objects[0]._http.calls == []
        assert imports == [("ecosystems", 1, ("distro_base",))] * 2
        assert (
            len(lookups) == 1
            and lookups[0][0] == 1
            and lookups[0][2] == (("PyPI", "x"),)
        )
        expected_events = [("open", 0), ("close", 0), ("open", 1)]
        if expected_closed:
            expected_events.append(("close", 1))
        assert events == expected_events
        with closing(sqlite3.connect(database)) as reader:
            assert {
                row[0]
                for row in reader.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            } == {"advisories", "ingest_meta"}
            assert reader.execute("SELECT * FROM advisories").fetchall() == []
            assert reader.execute("SELECT * FROM ingest_meta").fetchall() == []
        (tmp_path / "ownership-observation.json").write_text(
            json.dumps(
                {
                    "deny": deny,
                    "first_closed_before_reconnect": True,
                    "second_closed_before_rescue": expected_closed,
                    "owner_cleared": objects[0]._conn is None,
                    "http_calls": objects[0]._http.calls,
                    "events": events,
                    "lookups": lookups,
                    "denials": denials,
                    "original_empty_query_assertion_completed": not deny,
                }
            )
            + "\n"
        )
    finally:
        for connection in connections:
            sqlite3.Connection.close(connection)


@pytest.mark.parametrize(
    "deny", [False, True], ids=["empty-query", "reopened-read-refusal"]
)
def test_reconnected_fixture_retires_both_connections(tmp_path, deny):
    _exercise(tmp_path, deny, True)
