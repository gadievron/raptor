"""Exact configured-timeout fixture ownership, without contention workers."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest

from core.testing.tests._osv_fixture_sources import connection_fixture_code

ROOT = Path(__file__).resolve().parents[3]


def _exercise(tmp_path, deny, expected_closed):
    connections, objects, reads, denials = [], [], [], []
    database = tmp_path / "osv.sqlite"

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql == "PRAGMA busy_timeout":
                reads.append(sql)
            return super().execute(sql, *args)

    def connected(path, **kwargs):
        assert path == str(database)
        connection = sqlite3.connect(path, factory=Connection, **kwargs)
        connections.append(connection)
        if deny:

            def authorize(action, name, value, *_):
                if (
                    action == sqlite3.SQLITE_PRAGMA
                    and name == "busy_timeout"
                    and value is None
                ):
                    denials.append((name, value))
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            connection.set_authorizer(authorize)
        return connection

    namespace = {
        "sqlite3": SimpleNamespace(connect=connected),
        "closing": closing,
        "Path": Path,
    }
    for code in connection_fixture_code(ROOT, reconnect=False):
        exec(code, namespace)
    component = namespace["OsvOfflineDB"]

    def constructed(*args, **kwargs):
        obj = component(*args, **kwargs)
        objects.append(obj)
        return obj

    namespace["OsvOfflineDB"] = constructed
    try:
        if deny:
            with pytest.raises(sqlite3.DatabaseError) as caught:
                namespace["test_connection_waits_out_a_concurrent_ingest"](tmp_path)
            assert caught.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert denials == [("busy_timeout", None)]
        else:
            namespace["test_connection_waits_out_a_concurrent_ingest"](tmp_path)
            assert denials == []
        assert reads == ["PRAGMA busy_timeout"]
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
                    "closed_before_rescue": closed,
                    "owner_cleared": objects[0]._conn is None,
                    "reads": reads,
                    "denials": denials,
                    "http_calls": objects[0]._http.calls,
                    "original_timeout_predicate_completed": not deny,
                }
            )
            + "\n"
        )
    finally:
        for connection in connections:
            sqlite3.Connection.close(connection)


@pytest.mark.parametrize(
    "deny", [False, True], ids=["configured-timeout", "pragma-refusal"]
)
def test_timeout_fixture_closes_connection(tmp_path, deny):
    _exercise(tmp_path, deny, True)
