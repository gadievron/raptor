"""Own each offline refresher during its exact acquisition/setup component."""

import __future__
import ast
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import time
import io
import zipfile
import pytest
from types import SimpleNamespace

from core.testing.tests._osv_fixture_sources import OFFLINE_HELPERS, database_setup

ROOT = Path(__file__).resolve().parents[3]
PINS = {
    **OFFLINE_HELPERS,
    "test_ingest_rechecks_freshness_after_taking_the_write_lock": "bb42a88c21bed9230cf1ee1151c5b6300c734af39d136cef344a4d90cdc46812",
}


class SetupBoundary(Exception):
    """Stop after real schema setup, before integration work."""


def _exercise(tmp_path, role, refusal):
    owner = ROOT / "packages/sca/osv_offline.py"
    setup = database_setup(owner, include_refresh=True)
    ns = {
        "sqlite3": sqlite3,
        "io": io,
        "json": json,
        "zipfile": zipfile,
        "closing": closing,
    }
    exec(
        compile(
            setup,
            str(owner),
            "exec",
            flags=__future__.annotations.compiler_flag,
        ),
        ns,
    )
    component = ns["OsvOfflineDB"]
    source = ROOT / "packages/sca/tests/test_osv_offline.py"
    native_text = source.read_text()
    native_tree = ast.parse(native_text)
    native = next(
        n
        for n in native_tree.body
        if isinstance(n, ast.FunctionDef)
        and n.name == "test_ingest_rechecks_freshness_after_taking_the_write_lock"
    )
    assert (
        hashlib.sha256(ast.get_source_segment(native_text, native).encode()).hexdigest()
        == PINS[native.name]
    )
    helpers = [
        n
        for n in native_tree.body
        if isinstance(n, (ast.FunctionDef, ast.ClassDef))
        and n.name in {"_osv", "_make_zip", "_ZipServingHttp"}
    ]
    for n in helpers:
        assert (
            hashlib.sha256(ast.get_source_segment(native_text, n).encode()).hexdigest()
            == PINS[n.name]
        )
    prefix = [
        n
        for n in native.body
        if isinstance(n, ast.Assign)
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id in {"rec", "http"}
    ]
    assert len(prefix) == 2
    ns["tmp_path"] = tmp_path
    exec(
        compile(
            ast.Module(body=[*helpers, *prefix], type_ignores=[]),
            str(source),
            "exec",
            flags=__future__.annotations.compiler_flag,
        ),
        ns,
    )
    database = tmp_path / "osv.sqlite"
    peer = None
    opened, objects, denied = [], [], []
    expected = ("GHSA-race", "PyPI", "racepkg", json.dumps(ns["rec"]))
    stamp = int(time.time())
    try:
        if role == "loser":
            peer = component(database, ttl_seconds=3600)
            peer._init_db()
            peer._conn.execute(
                "INSERT INTO advisories(osv_id,ecosystem,package,json) VALUES (?,?,?,?)",
                expected,
            )
            peer._conn.execute(
                "INSERT INTO ingest_meta(ecosystem,ingested_at) VALUES (?,?)",
                ("PyPI", stamp),
            )
            peer._conn.commit()
            assert not peer._conn.in_transaction

        class BoundaryConnection(sqlite3.Connection):
            def commit(self):
                super().commit()
                assert not self.in_transaction
                if not refusal:
                    raise SetupBoundary("schema committed before integration")

        def connected(path, **kwargs):
            con = sqlite3.connect(path, factory=BoundaryConnection, **kwargs)
            opened.append(con)

            def authorize(action, arg1, arg2, db_name, trigger):
                if (
                    refusal
                    and action == sqlite3.SQLITE_CREATE_TABLE
                    and arg1 == "advisories"
                ):
                    denied.append((action, arg1, arg2, db_name, trigger))
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            con.set_authorizer(authorize)
            return con

        ns["sqlite3"] = SimpleNamespace(connect=connected)

        def acquire(*args, **kwargs):
            obj = component(*args, **kwargs)
            objects.append(obj)
            return obj

        ns["OsvOfflineDB"] = acquire
        outer = next(
            n
            for n in native.body
            if isinstance(n, ast.With) and n.items[0].optional_vars.id == "winner"
        )
        selected = (
            outer
            if role == "winner"
            else next(
                n
                for n in outer.body
                if isinstance(n, ast.With) and n.items[0].optional_vars.id == "loser"
            )
        )
        expected_error = sqlite3.DatabaseError if refusal else SetupBoundary
        with pytest.raises(expected_error) as caught:
            exec(
                compile(
                    ast.Module(body=[selected], type_ignores=[]),
                    str(source),
                    "exec",
                    flags=__future__.annotations.compiler_flag,
                ),
                ns,
            )
        if refusal:
            assert caught.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert len(denied) == 1
        else:
            assert not denied
        assert len(opened) == len(objects) == 1
        con = opened[0]
        assert objects[0]._conn is None
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            con.execute("SELECT 1")
        assert ns["http"].calls == []
        if peer is not None:
            assert con is not peer._conn and not peer._conn.in_transaction
            assert 0 <= int(time.time()) - stamp < 3600
            assert peer._conn.execute(
                "SELECT osv_id,ecosystem,package,json FROM advisories"
            ).fetchall() == [expected]
            assert peer._conn.execute(
                "SELECT ecosystem,ingested_at FROM ingest_meta"
            ).fetchall() == [("PyPI", stamp)]
        (tmp_path / "ownership.json").write_text(
            json.dumps(
                {
                    "role": role,
                    "refusal": refusal,
                    "closed_before_rescue": True,
                    "denied": denied,
                    "http_calls": ns["http"].calls,
                    "supplied_cache_preserved": peer is not None,
                    "scope": "exact acquisition/setup component only; no ingestion, concurrency or full native execution",
                }
            )
            + "\n"
        )
    finally:
        for obj in objects:
            obj.close()
        if peer is not None:
            peer.close()


@pytest.mark.parametrize("role", ["winner", "loser"])
@pytest.mark.parametrize(
    "refusal", [False, True], ids=["setup-boundary", "sqlite-auth"]
)
def test_refresher_setup_ownership(tmp_path, role, refusal):
    _exercise(tmp_path, role, refusal)
