"""Semgrep names files by their full path; /audit finds its results all the same."""

from __future__ import annotations

import pytest

from core.audit.scan_results import EarlierResults
from core.audit.sweep import SarifCache, _normalize_sarif_path, import_sibling_sarif
from core.audit.tests.test_sibling_sarif import _make_project, _result, _sarif


def test_a_full_path_below_the_target_gets_the_short_key(tmp_path):
    full = str(tmp_path / "src" / "a.c")
    assert _normalize_sarif_path(full, tmp_path) == "src/a.c"
    assert _normalize_sarif_path(f"file://{full}", tmp_path) == "src/a.c"
    assert _normalize_sarif_path("./src/a.c", tmp_path) == "src/a.c"


def test_the_target_can_be_named_through_a_link(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to("real")
    for name in ("real", "link"):
        assert _normalize_sarif_path(str(tmp_path / name / "a.c"), tmp_path / "link") == "a.c"


def test_a_neighbour_of_the_target_is_not_part_of_it(tmp_path):
    other = tmp_path / "target-old" / "src" / "a.c"
    assert _normalize_sarif_path(str(other), tmp_path / "target") == str(other).lstrip("/")


def test_results_of_an_earlier_scan_are_found(tmp_path):
    target, audit_run, (run,) = _make_project(tmp_path, layout="top")
    (run / "combined.sarif").write_text(_sarif([_result(uri=str(target / "src" / "a.c"))]))
    cache = SarifCache()
    assert import_sibling_sarif(cache, audit_run, target) == 1
    assert cache.lookup("src/a.c")


@pytest.mark.parametrize("resumed", [False, True])
def test_results_of_this_run_are_found_until_the_file_changes(tmp_path, resumed):
    target, audit_run, _ = _make_project(tmp_path, n_siblings=0)
    (audit_run / "scan").mkdir()
    (audit_run / "scan" / "semgrep_x.sarif").write_text(
        _sarif([_result(uri=str(target / "src" / "a.c"))]))
    first = SarifCache()
    EarlierResults(audit_run, target, resumed=False).read_other(first)
    assert first.lookup("src/a.c")
    if resumed:
        (target / "src" / "a.c").write_text("int g(void){return 1;}\n")
    again, earlier = SarifCache(), EarlierResults(audit_run, target, resumed=True)
    earlier.read_other(again)
    assert bool(again.lookup("src/a.c")) is not resumed
    assert earlier.changed == ({"src/a.c"} if resumed else set())


@pytest.mark.parametrize(("tool", "scanned"), [("semgrep", True), ("CodeQL", False)])
def test_only_codeql_results_make_a_codeql_scan_unnecessary(tmp_path, monkeypatch, tool, scanned):
    monkeypatch.setattr("core.audit.codeql_dbs.database_language", lambda path: "cpp")
    target, audit_run, (run,) = _make_project(tmp_path, layout="top")
    (run / "combined.sarif").write_text(_sarif([_result()], tool=tool))
    cache = SarifCache()
    assert import_sibling_sarif(cache, audit_run, target) == 1
    database = str(tmp_path / "db")
    todo = EarlierResults(audit_run, target, resumed=False).read_codeql(cache, [database])
    assert todo == ([database] if scanned else [])
