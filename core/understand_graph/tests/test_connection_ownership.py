"""A connection belongs to open_graph until initialisation succeeds."""

import sqlite3
from contextlib import closing

import pytest

from core.testing.module_bindings import patch_module_attribute
from core.understand_graph import store


def test_native_readonly_pragma_failure_retires_unreturned_connection(tmp_path, monkeypatch):
    path = tmp_path / "graph.sqlite"
    real_connect = sqlite3.connect
    with closing(store.open_graph(path)) as seed:
        assert seed.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    created = []

    def readonly_connect(database, *args, **kwargs):
        conn = real_connect(database.resolve().as_uri() + "?mode=ro", uri=True)
        created.append(conn)
        return conn

    # Only the store's connection seam changes; SQLite still performs real
    # identity/PRAGMA operations on an ordinary, readable local database.
    patch_module_attribute(monkeypatch, store, "sqlite3", "connect", readonly_connect)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            store.open_graph(path)
        assert len(created) == 1
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            created[0].execute("SELECT 1")
    finally:
        for conn in created:
            conn.close()


@pytest.mark.parametrize("failure_type", [RuntimeError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("close_fails", [False, True])
def test_migration_failure_preserves_error_and_retires_connection(
    tmp_path, monkeypatch, failure_type, close_fails
):
    created = []
    real_connect = sqlite3.connect
    failure = failure_type("migration interrupted")

    class Connection(sqlite3.Connection):
        def close(self):
            super().close()
            if close_fails:
                raise OSError("close interrupted")

    def connect(database, *args, **kwargs):
        conn = real_connect(database, factory=Connection)
        created.append(conn)
        return conn

    def migrate(conn):
        raise failure

    patch_module_attribute(monkeypatch, store, "sqlite3", "connect", connect)
    monkeypatch.setattr(store, "migrate", migrate)
    try:
        with pytest.raises(failure_type) as caught:
            store.open_graph(tmp_path / "graph.sqlite")
        assert caught.value is failure
        assert len(created) == 1
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            created[0].execute("SELECT 1")
    finally:
        for conn in created:
            sqlite3.Connection.close(conn)


def test_success_transfers_usable_connection_to_caller(tmp_path):
    with closing(store.open_graph(tmp_path / "graph.sqlite")) as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
