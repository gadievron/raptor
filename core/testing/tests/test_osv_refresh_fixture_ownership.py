"""Exact offline DB fixture setup; stop before advisory insertion or queries."""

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
    "test_ingest_and_query_pypi": "a4a26d814e13a6b86693ed3393e1e9cecf18acd22619ee92b677e1a875cbcd95",
    "test_pypi_name_normalisation": "ed43c109c514e1112ef8d604bcdb360a17817813f5fc13a5bca198762b78a899",
    "test_no_data_for_unknown_pkg": "d81380e7631812d93308746a7b8bd42f92d1734524f5dec7f1f12a7b598fb5a4",
    "test_freshness_skips_re_download": "f57dd8893f073461e11aac358226454e9e349af3ab814be758da561edbda9c3f",
    "test_force_redownloads": "54ad189432e642f1673a9e3da4dffecc204ebd3c5e95a9d0d2c63d2c3501fb98",
    "test_unknown_ecosystem_silently_skipped": "51ea7751d96669b9acb3cab4cc608d082e2456a1d3adea2329aa5e0bc66195fa",
    "test_cargo_bucket_name_remap": "6cd6d4e93e204e4924aaabd010b2160256e1da2bc7f2463d0d4355e6f1096563",
    "test_query_without_version_returns_all": "31f862bd271baae761e538db21948a8a610d33b15d16a572e0d2093982c08440",
}
CASES = [
    "test_ingest_and_query_pypi",
    "test_pypi_name_normalisation",
    "test_no_data_for_unknown_pkg",
    "test_freshness_skips_re_download",
    "test_force_redownloads",
    "test_unknown_ecosystem_silently_skipped",
    "test_cargo_bucket_name_remap",
    "test_query_without_version_returns_all",
]


class SetupBoundary(Exception):
    pass


def _exercise(tmp_path, case, deny, expected_closed):
    source = ROOT / "packages/sca/tests/test_osv_offline.py"
    text = source.read_text()
    names = {"_ZipServingHttp", "_make_zip", "_osv", case}
    functions = [
        n
        for n in ast.parse(text).body
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names
    ]
    assert len(functions) == 4
    for node in functions:
        assert (
            hashlib.sha256(ast.get_source_segment(text, node).encode()).hexdigest()
            == PINS[node.name]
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
                namespace[case](tmp_path)
            assert caught.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert denials == ["advisories"] and boundaries == []
        else:
            with pytest.raises(SetupBoundary) as caught:
                namespace[case](tmp_path)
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
def test_refresh_fixture_owns_schema_connection(tmp_path, case, deny):
    _exercise(tmp_path, case, deny, True)
