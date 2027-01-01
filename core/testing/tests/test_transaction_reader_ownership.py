"""Exact SQLite reader components retire connections after transaction exit."""

import ast
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest


_WALK_COUNT = '''with closing(sqlite3.connect(str(results))) as con:
        with con:
            assert con.execute("SELECT count(*) FROM walk_results").fetchone()[0] == {count}'''

# Match the exact reader text and any assertions
# immediately after it. An empty tail must match an empty selection.
CASES = [
    {
        "id": "0",
        "path": "core/dataflow/tests/test_cvefix_walk.py",
        "method": "test_walk_records_and_resumes",
        "reader": _WALK_COUNT.format(count=2),
        "tail": "",
    },
    {
        "id": "1",
        "path": "core/dataflow/tests/test_cvefix_walk.py",
        "method": "test_walk_keeps_both_cwes_of_one_commit",
        "reader": '''with closing(sqlite3.connect(str(results))) as con:
        with con:
            rows = con.execute(
                "SELECT cwe FROM walk_results WHERE fix_hash='fixA' ORDER BY cwe").fetchall()''',
        "tail": 'assert [r[0] for r in rows] == ["CWE-79", "CWE-89"]',
    },
    {
        "id": "2",
        "path": "core/dataflow/tests/test_cvefix_walk.py",
        "method": "test_promote_updates_only_on_recovery",
        "reader": '''with closing(sqlite3.connect(str(results))) as con:
        with con:
            got = {r[0]: (r[1], r[2], r[3]) for r in con.execute(
                "SELECT fix_hash, status, before_count, after_count FROM walk_results")}''',
        "tail": '''assert got["f1"] == ("ok_built", 5, 3)
assert got["f2"] == ("ok", 0, 0)
assert got["f3"] == ("ok", 2, 0)''',
    },
    {
        "id": "3",
        "path": "core/dataflow/tests/test_cvefix_walk.py",
        "method": "test_walk_limit",
        "reader": _WALK_COUNT.format(count=1),
        "tail": "",
    },
    {
        "id": "4",
        "path": "core/dataflow/tests/test_cvefix_bridge.py",
        "method": "test_synthesize_from_results_aggregates_persists_resumes",
        "reader": '''with closing(sqlite3.connect(str(synth))) as con:
        with con:
            # barrier query persisted for sound AND not_sound; reason persisted too;
            # backend column distinguishes Tier 0 (smt) from Tier 2 (codeql)
            assert con.execute("SELECT barrier_query FROM synth_results WHERE fix_hash='f1'").fetchone()[0] == "smt:charset:[a-z]+@x:1"
            assert con.execute("SELECT backend FROM synth_results WHERE fix_hash='f1'").fetchone()[0] == "smt"
            assert con.execute("SELECT barrier_query FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "QL2"
            assert con.execute("SELECT backend FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "codeql"
            assert con.execute("SELECT detail FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "suppress_fp_failed(after=2)"''',
        "tail": "",
    },
    {
        "id": "5",
        "path": "core/dataflow/tests/test_cvefix_bridge.py",
        "method": "test_synthesize_from_results_crash_isolation",
        "reader": '''with closing(sqlite3.connect(str(synth))) as con:
        with con:
            assert con.execute("SELECT status FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "error"
            assert con.execute("SELECT backend FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == ""''',
        "tail": "",
    },
]


def _exercise(case, deny, expected_closed, tmp_path):
    root = Path(__file__).resolve().parents[3]
    source = root / case["path"]
    text = source.read_text()
    native = next(
        n
        for n in ast.parse(text).body
        if isinstance(n, ast.FunctionDef) and n.name == case["method"]
    )
    blocks = [n for n in native.body if isinstance(n, ast.With)]
    assert len(blocks) == 1
    block = blocks[0]
    tail_assertions = []
    for statement in native.body[native.body.index(block) + 1 :]:
        if not isinstance(statement, ast.Assert):
            break
        tail_assertions.append(statement)
    assert "\n".join(
        ast.get_source_segment(text, n) for n in tail_assertions
    ) == case["tail"]
    assert ast.get_source_segment(text, block) == case["reader"]
    walker = "walk.py" in case["path"]
    producer = root / (
        "core/dataflow/cvefix_walk.py" if walker else "core/dataflow/cvefix_bridge.py"
    )
    pt = producer.read_text()
    schema = next(
        n
        for n in ast.parse(pt).body
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "_SCHEMA" for t in n.targets)
    )
    schema_text = ast.literal_eval(schema.value)
    graph = tmp_path / "results.sqlite"
    method = case["method"]
    with closing(sqlite3.connect(graph)) as seed:
        seed.execute(schema_text)
        if walker:

            def row(fix, cwe="CWE-89", before=2, after=1):
                return (
                    fix,
                    "CVE-" + fix,
                    cwe,
                    "Python",
                    "https://github.com/org/app",
                    "par",
                    "ok",
                    before,
                    after,
                    0.0,
                )

            if "both_cwes" in method:
                rows = [row("fixA", cwe, 1, 1) for cwe in ["CWE-89", "CWE-79"]]
            elif "promote" in method:
                rows = [
                    (
                        "f1",
                        "CVE-f1",
                        "CWE-89",
                        "Java",
                        "https://github.com/o/a",
                        "f1p",
                        "ok_built",
                        5,
                        3,
                        0.0,
                    ),
                    (
                        "f2",
                        "CVE-f2",
                        "CWE-79",
                        "Java",
                        "https://github.com/o/a",
                        "f2p",
                        "ok",
                        0,
                        0,
                        0.0,
                    ),
                    (
                        "f3",
                        "CVE-f3",
                        "CWE-22",
                        "Java",
                        "https://github.com/o/a",
                        "f3p",
                        "ok",
                        2,
                        0,
                        0.0,
                    ),
                ]
            elif "limit" in method:
                rows = [row("fix1", before=0, after=0)]
            else:
                rows = [row("fix1"), row("fix2")]
            seed.executemany(
                "INSERT INTO walk_results VALUES (?,?,?,?,?,?,?,?,?,?)", rows
            )
        else:
            if "aggregates" in method:
                rows = [
                    (
                        "f1",
                        "CWE-89",
                        "CVE-f1",
                        "Python",
                        "f1:id",
                        "sound",
                        "smt",
                        "smt:charset:[a-z]+@x:1",
                        "tier0 unsat",
                        0.0,
                    ),
                    (
                        "f2",
                        "CWE-79",
                        "CVE-f2",
                        "Python",
                        "f2:id",
                        "not_sound",
                        "codeql",
                        "QL2",
                        "suppress_fp_failed(after=2)",
                        0.0,
                    ),
                    (
                        "f3",
                        "CWE-78",
                        "CVE-f3",
                        "Python",
                        None,
                        "build_fail",
                        "",
                        None,
                        "",
                        0.0,
                    ),
                ]
            else:
                rows = [
                    (
                        "f1",
                        "CWE-89",
                        "CVE-f1",
                        "Python",
                        "f1:id",
                        "sound",
                        "codeql",
                        "QL",
                        "",
                        0.0,
                    ),
                    (
                        "f2",
                        "CWE-79",
                        "CVE-f2",
                        "Python",
                        None,
                        "error",
                        "",
                        None,
                        "codeql exploded",
                        0.0,
                    ),
                    (
                        "f3",
                        "CWE-78",
                        "CVE-f3",
                        "Python",
                        "f3:id",
                        "sound",
                        "codeql",
                        "QL",
                        "",
                        0.0,
                    ),
                ]
            seed.executemany(
                "INSERT INTO synth_results VALUES (?,?,?,?,?,?,?,?,?,?)", rows
            )
        seed.commit()
    before = graph.read_bytes()
    connections, denials, events = [], [], []
    table = "walk_results" if walker else "synth_results"

    def authorize(action, name, *rest):
        if action == sqlite3.SQLITE_READ and name == table:
            denials.append((action, name))
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    class ObservedConnection(sqlite3.Connection):
        def __exit__(self, *exc):
            try:
                return super().__exit__(*exc)
            finally:
                events.append("transaction_exit")

        def close(self):
            super().close()
            events.append("close")

    def connect(path):
        assert Path(path) == graph
        con = sqlite3.connect(path, factory=ObservedConnection)
        connections.append(con)
        if deny:
            con.set_authorizer(authorize)
        return con

    namespace = {
        "sqlite3": SimpleNamespace(connect=connect),
        "results": graph,
        "synth": graph,
        "closing": closing,
    }
    refused = False
    try:
        try:
            exec(
                compile(
                    ast.Module(body=[block] + tail_assertions, type_ignores=[]),
                    str(source),
                    "exec",
                ),
                namespace,
            )
        except sqlite3.DatabaseError as exc:
            assert exc.sqlite_errorcode == sqlite3.SQLITE_AUTH
            refused = True
        assert refused is deny and bool(denials) is deny
        assert len(connections) == 1 and namespace["con"] is connections[0]
        try:
            connections[0].execute("SELECT 1")
        except sqlite3.ProgrammingError as exc:
            assert "closed" in str(exc)
            closed = True
        else:
            closed = False
        assert graph.read_bytes() == before
        record = {
            "case": case["id"],
            "refused": refused,
            "closed": closed,
            "exact_component": True,
            "bytes_unchanged": True,
            "events": list(events),
        }
        (tmp_path / "observation.json").write_text(json.dumps(record, indent=2) + "\n")
        assert closed is expected_closed
        assert events == ["transaction_exit", "close"]
    finally:
        for con in connections:
            con.close()


@pytest.mark.parametrize("case", CASES, ids=lambda row: row["id"])
@pytest.mark.parametrize("deny", [False, True], ids=["normal", "read-refusal"])
def test_reader_component_retires_connection(case, deny, tmp_path):
    _exercise(case, deny, True, tmp_path)
