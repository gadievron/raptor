"""Exact offline DB fixture setup; stop before advisory insertion or queries."""

import __future__
import ast
from contextlib import closing
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest

from core.testing.tests._osv_fixture_sources import MATCHING_HTTP_SHA256, database_setup

ROOT = Path(__file__).resolve().parents[3]
EXPECTED_CLOSED = True
PINS = {
    "_ZipServingHttp": MATCHING_HTTP_SHA256,
    "test_unmapped_ecosystem_warns_visibly": "21b5cf31deba0ee524db78fa0d11456816527fff58ca94642d9ea54ac7dd8349",
    "test_known_no_coverage_ecosystem_stays_silent": "bc96d250ecb955e8d1a04b12c33e0e8d3aa6018aee0201e4fab7292d96205609",
}
CASES = [
    "test_unmapped_ecosystem_warns_visibly",
    "test_known_no_coverage_ecosystem_stays_silent",
]


class SetupBoundary(Exception):
    pass


def exercise(tmp_path, case, deny, expected_closed, caplog):
    source = ROOT / "packages/sca/tests/test_osv_offline_matching.py"
    text = source.read_text()
    names = {"_ZipServingHttp", case}
    functions = [
        n
        for n in ast.parse(text).body
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names
    ]
    assert len(functions) == 2
    for node in functions:
        assert (
            hashlib.sha256(ast.get_source_segment(text, node).encode()).hexdigest()
            == PINS[node.name]
        )
    owner_source = ROOT / "packages/sca/osv_offline.py"
    setup = database_setup(owner_source, include_refresh=True)
    assert isinstance(caplog, pytest.LogCaptureFixture)
    target = logging.getLogger("packages.sca.osv_offline")
    target.setLevel(logging.ERROR)
    root = logging.getLogger()
    capture_handler = caplog.handler
    retained_handlers = tuple(root.handlers) + tuple(target.handlers)

    def logging_state():
        return {
            "target_level": target.level,
            "root_level": root.level,
            "capture_handler": id(caplog.handler),
            "capture_level": caplog.handler.level,
            "disable": logging.root.manager.disable,
            "target_handlers_list": id(target.handlers),
            "target_handlers": [(id(h), h.level) for h in target.handlers],
            "root_handlers_list": id(root.handlers),
            "root_handlers": [(id(h), h.level) for h in root.handlers],
        }

    before_logging = logging_state()
    assert target.level == logging.ERROR
    connections, objects, denials, boundaries, seams, close_states = (
        [],
        [],
        [],
        [],
        [],
        [],
    )
    database = tmp_path / "osv.sqlite"
    boundary = SetupBoundary("stop after native schema setup before refresh work")

    class Connection(sqlite3.Connection):
        def close(self):
            close_states.append(logging_state())
            super().close()

        def commit(self):
            super().commit()
            assert not self.in_transaction
            boundaries.append({"before": database.read_bytes()})
            raise boundary

    def connected(path, **kwargs):
        assert target.level == caplog.handler.level == logging.WARNING
        assert caplog.handler is capture_handler
        seams.append(logging_state())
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
        "Path": Path,
        "logging": logging,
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
                namespace[case](tmp_path, caplog)
            assert caught.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert denials == ["advisories"] and boundaries == []
        else:
            with pytest.raises(SetupBoundary) as caught:
                namespace[case](tmp_path, caplog)
            assert caught.value is boundary
            assert len(boundaries) == 1 and denials == []
        assert len(objects) == len(connections) == 1
        assert objects[0]._http.calls == []
        assert (
            len(seams) == 1
            and seams[0]["target_level"] == seams[0]["capture_level"] == logging.WARNING
        )
        assert caplog.handler is capture_handler
        assert logging_state() == before_logging
        assert len(close_states) == int(expected_closed)
        assert all(state == before_logging for state in close_states)
        assert all(
            h is retained_handlers[i]
            for i, h in enumerate(tuple(root.handlers) + tuple(target.handlers))
        )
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
        (tmp_path / "caplog-ownership-observation.json").write_text(
            json.dumps(
                {
                    "case": case,
                    "deny": deny,
                    "closed_before_rescue": closed,
                    "owner_cleared": objects[0]._conn is None,
                    "http_calls": objects[0]._http.calls,
                    "denials": denials,
                    "boundary_calls": len(boundaries),
                    "before_logging": before_logging,
                    "after_logging": logging_state(),
                    "seams": seams,
                    "close_states": close_states,
                    "real_caplog_type": type(caplog).__qualname__,
                    "pytest_version": pytest.__version__,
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
def test_caplog_child(tmp_path, case, deny, caplog):
    exercise(tmp_path, case, deny, EXPECTED_CLOSED, caplog)
