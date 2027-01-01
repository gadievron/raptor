"""Scan results of an earlier part of an audit count only for unchanged source."""

import json
import zipfile

import pytest

from core.audit.scan_results import STATE_FILE, EarlierResults, save_source_state
from core.audit.sweep import SarifCache


@pytest.fixture
def audit(tmp_path):
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    (out / "scan").mkdir(parents=True)
    for name in ("alert.c", "other.c", "clean.c"):
        (target / name).write_text("int f(void) { return 0; }\n")
    return target, out


def _sarif(path, *alerts, scanned=("alert.c", "other.c", "clean.c"), tool="CodeQL"):
    def place(name):
        return {"artifactLocation": {"uri": name}, "region": {"startLine": 1}}
    path.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"name": tool}},
        "artifacts": [{"location": {"uri": name}} for name in scanned],
        "results": [{"ruleId": "cpp/x", "message": {"text": "m"},
                     "locations": [{"physicalLocation": place(name)}]} for name in alerts]}]}))
    return path


def _database(tmp_path, target, name="one"):
    database = tmp_path / name
    database.mkdir()
    (database / "codeql-database.yml").write_text(f"primaryLanguage: cpp\n# {name}\n")
    with zipfile.ZipFile(database / "src.zip", "w") as archive:
        for path in target.iterdir():
            archive.writestr(str(path).lstrip("/"), path.read_bytes())
    return database


def _resume(target, out, databases=(), resumed=True):
    cache, earlier = SarifCache(), EarlierResults(out, target, resumed)
    earlier.read_other(cache)
    again = earlier.read_codeql(cache, [str(path) for path in databases])
    return cache, earlier, again


@pytest.fixture
def scanned(audit, tmp_path):
    """An audit with the finished CodeQL pass of its first part."""
    target, out = audit
    database = _database(tmp_path, target)
    save_source_state(_sarif(out / "scan" / "codeql_cpp.sarif", "alert.c", "other.c"),
                      target, database=database)
    return target, out, database


def test_unchanged_source_keeps_the_results(scanned):
    target, out, database = scanned
    cache, earlier, again = _resume(target, out, [database])
    assert cache.lookup("alert.c") and cache.lookup("other.c")
    assert cache.scanned_files == {"alert.c", "other.c", "clean.c"}
    assert not again and not earlier.message()


@pytest.mark.parametrize("edited", ["alert.c", "clean.c"])
def test_a_changed_file_has_no_result_and_was_not_scanned(scanned, edited):
    """A repaired fault is not reported again, and a file without alerts that
    was edited does not count as scanned without alerts."""
    target, out, database = scanned
    (target / edited).write_text("int f(void) { return 1; }\n")
    cache, earlier, again = _resume(target, out, [database])
    assert not cache.lookup(edited) and edited not in cache.scanned_files
    assert cache.lookup("other.c")
    assert not again
    assert earlier.message() == "The earlier results of 1 changed file(s) are not used"


def test_a_new_database_is_scanned_again(scanned, tmp_path):
    target, out, _database_before = scanned
    (target / "clean.c").write_text("int f(void) { return 1; }\n")
    new = _database(tmp_path, target, "two")
    cache, earlier, again = _resume(target, out, [new])
    assert again == [str(new)]
    assert not cache
    assert "CodeQL scans again (cpp)" in earlier.message()


def test_other_results_do_not_prevent_the_repeated_scan(scanned, tmp_path):
    target, out, _database_before = scanned
    save_source_state(_sarif(out / "scan" / "semgrep_rules.sarif", "other.c", tool="semgrep"),
                      target, started_ns=2 ** 63)
    new = _database(tmp_path, target, "two")
    cache, _earlier, again = _resume(target, out, [new])
    assert again == [str(new)]
    assert [hit["_sarif_source"] for hit in cache.lookup("other.c")] == ["semgrep"]


@pytest.mark.parametrize("damage", ["missing", "unreadable", "other results"])
def test_results_without_a_usable_record_are_made_again(scanned, damage):
    target, out, database = scanned
    if damage == "missing":
        (out / "scan" / STATE_FILE).unlink()
    elif damage == "unreadable":
        (out / "scan" / STATE_FILE).write_text("{")
    else:
        _sarif(out / "scan" / "codeql_cpp.sarif", "clean.c")
    cache, earlier, again = _resume(target, out, [database])
    assert again == [str(database)] and not cache and not cache.scanned_files
    assert earlier.message()
    cache, earlier, again = _resume(target, out)
    assert not again and not cache and not cache.scanned_files
    assert "cannot be compared with the source" in earlier.message()


def test_results_of_the_starting_command_are_read_and_recorded(audit):
    target, out = audit
    _sarif(out / "scan" / "combined.sarif", "alert.c", "other.c", tool="semgrep")
    cache, earlier, _again = _resume(target, out, resumed=False)
    assert cache.lookup("alert.c") and not earlier.message()
    (target / "alert.c").write_text("int f(void) { return 1; }\n")
    cache, earlier, _again = _resume(target, out)
    assert not cache.lookup("alert.c") and cache.lookup("other.c")


def test_a_file_edited_while_semgrep_ran_is_not_recorded(audit):
    target, out = audit
    path = _sarif(out / "scan" / "semgrep_rules.sarif", "alert.c", tool="semgrep")
    save_source_state(path, target, started_ns=1)
    assert json.loads((out / "scan" / STATE_FILE).read_text())[path.name]["files"] == {}


def test_a_later_audit_uses_the_saved_state_of_a_sibling(tmp_path):
    from core.audit.sweep import import_sibling_sarif
    from core.audit.tests.test_sibling_sarif import _make_project
    target, audit_run, (sibling,) = _make_project(tmp_path)
    save_source_state(sibling / "scan" / "combined.sarif", target, started_ns=2 ** 63)
    assert import_sibling_sarif(SarifCache(), audit_run, target) == 1
    (target / "src" / "a.c").write_text("int g;\n")
    (sibling / "scan" / "combined.sarif").touch()
    assert import_sibling_sarif(SarifCache(), audit_run, target) == 0


def test_only_databases_with_results_count_as_scanned(scanned, tmp_path):
    target, out, database = scanned
    other = _database(tmp_path, target, "two")
    earlier = EarlierResults(out, target, resumed=True)
    assert earlier.count_scanned([str(database), str(other)]) == 1
    assert earlier.count_scanned([str(other)]) == 0
