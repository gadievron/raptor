"""Exact client fixture acquisition and first-refresh setup ownership."""

import __future__
import ast
from contextlib import closing
import hashlib
import json
import io
import zipfile
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest

from core.testing.tests._osv_fixture_sources import OFFLINE_HELPERS, database_setup

ROOT = Path(__file__).resolve().parents[3]
PINS = {
    **OFFLINE_HELPERS,
    "test_osv_client_uses_offline_db_when_set": "bb96d6994995ab83bae1e008a739c63d93234a3ffa3f0d019a5d44d6a915584b",
    "component": "e7b480958d3dc97357441ce82a7ea38579cff9e30dc3998d422db59c9ed35833",
}
CASES = ["test_osv_client_uses_offline_db_when_set"]


class SetupBoundary(Exception):
    pass


def _exercise(tmp_path, case, deny, expected_closed):
    source = ROOT / "packages/sca/tests/test_osv_offline.py"
    text = source.read_text()
    names = {"_ZipServingHttp", "_make_zip", "_osv"}
    functions = [
        n
        for n in ast.parse(text).body
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names
    ]
    assert len(functions) == 3
    for node in functions:
        assert (
            hashlib.sha256(ast.get_source_segment(text, node).encode()).hexdigest()
            == PINS[node.name]
        )
    method = next(
        n
        for n in ast.parse(text).body
        if isinstance(n, ast.FunctionDef) and n.name == case
    )
    assert (
        hashlib.sha256(ast.get_source_segment(text, method).encode()).hexdigest()
        == PINS[case]
    )
    candidates = [
        n
        for n in method.body
        if (
            isinstance(n, ast.Assign)
            and isinstance(n.value, ast.Call)
            and isinstance(n.value.func, ast.Name)
            and n.value.func.id == "OsvOfflineDB"
        )
        or (
            isinstance(n, ast.With)
            and isinstance(n.items[0].context_expr, ast.Call)
            and isinstance(n.items[0].context_expr.func, ast.Name)
            and n.items[0].context_expr.func.id == "closing"
        )
    ]
    assert len(candidates) == 1
    owner = candidates[0]
    index = method.body.index(owner)
    block = method.body[index - 2 : index + (2 if isinstance(owner, ast.Assign) else 1)]
    assert (
        hashlib.sha256(
            "\n".join(ast.get_source_segment(text, n) for n in block).encode()
        ).hexdigest()
        == PINS["component"]
    )
    assert all(isinstance(n, ast.Assign) for n in block[:2])
    assert block[0].targets[0].id == "blob" and block[1].targets[0].id == "http"
    refresh = block[-1] if isinstance(owner, ast.Assign) else owner.body[0]
    assert (
        isinstance(refresh, ast.Expr)
        and isinstance(refresh.value, ast.Call)
        and refresh.value.func.attr == "ensure_fresh"
    )
    component_body = compile(
        ast.Module(body=block, type_ignores=[]),
        str(source),
        "exec",
        flags=__future__.annotations.compiler_flag,
    )
    owner_source = ROOT / "packages/sca/osv_offline.py"
    setup = database_setup(owner_source, include_refresh=True)
    connections, objects, denials, boundaries = [], [], [], []
    database = tmp_path / "osv.sqlite"
    boundary = SetupBoundary("stop after native schema setup before refresh work")

    class Connection(sqlite3.Connection):
        def commit(self):
            super().commit()
            assert not self.in_transaction
            boundaries.append({"before": database.read_bytes()})
            raise boundary

    def connected(path, **kwargs):
        assert path == str(database)
        connection = sqlite3.connect(path, factory=Connection, **kwargs)
        connections.append(connection)
        if deny:

            def authorize(action, name, *rest):
                if action == sqlite3.SQLITE_CREATE_TABLE and name == "advisories":
                    denials.append(name)
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            connection.set_authorizer(authorize)
        return connection

    owner_namespace = {"sqlite3": SimpleNamespace(connect=connected)}
    exec(
        compile(
            setup,
            str(owner_source),
            "exec",
            flags=__future__.annotations.compiler_flag,
        ),
        owner_namespace,
    )

    def constructed(*args, **kwargs):
        obj = owner_namespace["OsvOfflineDB"](*args, **kwargs)
        objects.append(obj)
        return obj

    namespace = {
        "OsvOfflineDB": constructed,
        "json": json,
        "pytest": pytest,
        "closing": closing,
        "io": io,
        "zipfile": zipfile,
        "Path": Path,
        "tmp_path": tmp_path,
    }
    exec(
        compile(
            ast.Module(body=functions, type_ignores=[]),
            str(source),
            "exec",
            flags=__future__.annotations.compiler_flag,
        ),
        namespace,
    )
    try:
        if deny:
            with pytest.raises(sqlite3.DatabaseError) as caught:
                exec(component_body, namespace)
            assert caught.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert denials == ["advisories"] and boundaries == []
        else:
            with pytest.raises(SetupBoundary) as caught:
                exec(component_body, namespace)
            assert caught.value is boundary
            assert len(boundaries) == 1 and denials == []
        assert len(objects) == len(connections) == 1
        assert objects[0]._http.calls == []
        closed = False
        try:
            connections[0].execute("SELECT 1")
        except sqlite3.ProgrammingError as exc:
            assert "closed" in str(exc)
            closed = True
        assert closed is expected_closed
        assert objects[0]._conn is (None if expected_closed else connections[0])
        if not deny:
            assert database.read_bytes() == boundaries[0]["before"]
            with closing(sqlite3.connect(database)) as reader:
                assert {
                    row[0]
                    for row in reader.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                } == {"advisories", "ingest_meta"}
                assert reader.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_eco_pkg'"
                ).fetchall() == [("idx_eco_pkg",)]
                assert reader.execute("SELECT * FROM advisories").fetchall() == []
                assert reader.execute("SELECT * FROM ingest_meta").fetchall() == []
        (tmp_path / "ownership-observation.json").write_text(
            json.dumps(
                {
                    "case": case,
                    "http_calls": objects[0]._http.calls,
                    "deny": deny,
                    "closed_before_rescue": closed,
                    "owner_cleared": objects[0]._conn is None,
                    "denials": denials,
                    "boundary_calls": len(boundaries),
                    "setup_only": True,
                }
            )
            + "\n"
        )
    finally:
        for connection in connections:
            sqlite3.Connection.close(connection)


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize(
    "deny", [False, True], ids=["setup-boundary", "schema-refusal"]
)
def test_client_fixture_acquisition_owns_schema_connection(tmp_path, case, deny):
    _exercise(tmp_path, case, deny, True)
