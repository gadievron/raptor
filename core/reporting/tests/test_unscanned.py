"""Which source files a scan did not look at, and how that is told."""

import os

import pytest

from core.reporting import unscanned
from core.reporting.scan_coverage import scan_execution_status, scan_gaps
from core.reporting.unscanned import nothing_to_scan, sentences, survey, with_other_scanner, write_list

_LEFT_OUT = ("vendor/", "node_modules/", "*.min.js")


def _project(folder, *names):
    for name in names:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n")
    return folder


def test_every_source_file_is_scanned_or_has_a_reason(tmp_path):
    _project(tmp_path, "main.py", "large.py", "broken.py", "locked.py", "odd.pl", "a.min.js", "README.md",
             "vendor/one/a.py", "vendor/b.py", "web/node_modules/x/i.js", ".git/hooks/x.py")
    entry, rows = survey(
        tmp_path, ["main.py", str(tmp_path / "broken.py")],
        {"large.py": "exceeded_size_limit", "locked.py": "insufficient_permissions", "odd.pl": "wrong_language",
         "vendor/one": "cli_exclude_flags_match", "a.min.js": "cli_exclude_flags_match"}, ["broken.py"], _LEFT_OUT)
    assert sorted(rows) == [
        ("failed", "broken.py"), ("generated", "a.min.js"), ("left_out_folder", "vendor/b.py"),
        ("left_out_folder", "vendor/one/a.py"), ("left_out_folder", "web/node_modules/x/i.js"),
        ("no_rule", "odd.pl"), ("too_large", "large.py"), ("unreadable", "locked.py")]
    assert entry["source_files"] == 9
    assert entry["groups"]["left_out_folder"]["folders"] == {"vendor/": 2, "web/node_modules/": 1}
    assert not entry["nothing_scanned"]


def test_a_file_that_no_scanner_mentions_is_still_noticed(tmp_path):
    entry, rows = survey(_project(tmp_path, "main.py", "other.py"), ["main.py"], {}, [], _LEFT_OUT)
    assert rows == [("no_rule", "other.py")]
    assert "other.py" in sentences({"not_scanned": entry})[1][0]


def test_a_folder_that_cannot_be_read_is_no_empty_folder(tmp_path):
    entry, _rows = survey(tmp_path / "gone", [], {}, [], _LEFT_OUT)
    metrics = {"execution_status": "ok", "not_scanned": entry}
    assert scan_execution_status(metrics) == "partial"
    assert "in the folders that could be read" in scan_gaps(metrics)[0][0]


@pytest.mark.parametrize(("names", "examined", "nothing"), [
    ((), (), True), (("README.md",), ("README.md",), True), (("a.py",), (), True), (("a.py",), ("a.py",), False),
    (("compose.yaml",), ("compose.yaml",), False)])
def test_text_and_pictures_are_not_a_scan(tmp_path, names, examined, nothing):
    entry, _rows = survey(_project(tmp_path, *names), examined, {}, [], _LEFT_OUT)
    assert entry["nothing_scanned"] is nothing


def test_a_folder_that_cannot_be_read_is_named(tmp_path, monkeypatch):
    _project(tmp_path, "main.py", "locked/a.py", "vendor/b.py")
    native = os.scandir

    def scandir(path):
        if os.path.basename(path) in ("locked", "vendor"):
            raise PermissionError(13, "Permission denied", path)
        return native(path)

    monkeypatch.setattr(os, "scandir", scandir)
    entry, rows = survey(tmp_path, ["main.py"], {}, [], _LEFT_OUT)
    metrics = {"execution_status": "ok", "not_scanned": entry}
    assert rows == [("locked_folder", "locked/")]
    assert scan_execution_status(metrics) == "partial"
    assert "1 folder could not be read, so nothing in it was scanned: locked/." in scan_gaps(metrics)[0][0]
    assert "locked/" in sentences({"not_scanned": {**entry, "scanner": "CodeQL"}})[1][0]


def test_a_few_special_rules_do_not_hide_that_semgrep_left_a_file_out(tmp_path):
    entry, rows = survey(_project(tmp_path, "large.c", "small.c"), [], {"large.c": "exceeded_size_limit"}, [],
                         _LEFT_OUT, few_rules=["large.c", "small.c"])
    assert rows == [("too_large", "large.c")]
    assert scan_execution_status({"execution_status": "ok", "not_scanned": entry}) == "partial"


@pytest.mark.parametrize(("reason", "status"), [
    ("a new reason", "partial"),
    ("exceeded_size_limit", "partial"), ("insufficient_permissions", "partial"),
    ("semgrepignore_patterns_match", "partial"), ("analysis_failed_parser_or_internal_error", "partial"),
    ("wrong_language", "ok")])
def test_only_an_unexpected_reason_makes_a_scan_incomplete(tmp_path, reason, status):
    entry, _rows = survey(_project(tmp_path, "a.py", "b.py"), ["a.py"], {"b.py": reason}, [], _LEFT_OUT)
    metrics = {"execution_status": "ok", "not_scanned": entry}
    assert scan_execution_status(metrics) == status
    assert bool(scan_gaps(metrics)) == (status == "partial")


def test_names_are_shown_safely_and_the_rest_is_counted(tmp_path):
    names = [f"{number}\x1b[31m.py" for number in range(8)]
    entry, rows = survey(_project(tmp_path, *names), [], dict.fromkeys(names, "exceeded_size_limit"), [], _LEFT_OUT)
    entry["list"] = write_list(tmp_path, rows)
    told = " ".join(what for what, _step in scan_gaps({"execution_status": "ok", "not_scanned": entry}))
    assert "\x1b" not in told + (tmp_path / entry["list"]).read_text()
    assert "and 3 more" in told


def test_a_large_project_is_counted_up_to_a_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(unscanned, "_MAX_ENTRIES", 4)
    _project(tmp_path, "a/a.py", "a/b.py", "b/c.py", "c/d.py")
    entry, _rows = survey(tmp_path, ["c/d.py"], dict.fromkeys(["a/a.py", "a/b.py"], "exceeded_size_limit"), [], _LEFT_OUT)
    assert (entry["all_counted"], entry["nothing_scanned"]) == (False, False)
    assert "At least 2 source files were not scanned" in sentences({"not_scanned": entry})[0][0][0]


def test_the_list_of_an_earlier_scan_does_not_stay(tmp_path):
    assert write_list(tmp_path, [("too_large", "a.py")])
    assert write_list(tmp_path, []) == ""
    assert not (tmp_path / unscanned.LIST_NAME).exists()


def test_what_another_scanner_has_read_is_taken_off_the_list(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    project = _project(tmp_path / "project", "a.py", "b.py", "vendor/c.py")
    entry, rows = survey(project, [], {"a.py": "exceeded_size_limit", "b.py": "exceeded_size_limit"}, [], _LEFT_OUT)
    entry["list"] = write_list(out, rows)
    assert entry["nothing_scanned"]
    after = with_other_scanner(entry, out, ["a.py"], _LEFT_OUT)
    assert after["groups"]["too_large"] == {"files": 1, "names": ["b.py"]}
    assert after["groups"]["left_out_folder"]["folders"] == {"vendor/": 1}
    assert not after["nothing_scanned"]
    assert "\ta.py" not in (out / after["list"]).read_text()


def test_a_comparison_that_was_not_possible_is_a_gap():
    metrics = {"execution_status": "ok", "not_scanned": {"unknown": True}}
    assert scan_execution_status(metrics) == "partial"
    assert "could not compare" in scan_gaps(metrics)[0][0]


_OWN = "engine.semgrep.rules.injection.raptor.injection.command.taint.python"


def test_files_with_rules_that_ran_out_of_time_are_named_with_the_rules(tmp_path):
    _project(tmp_path, "big.py", "main.py")
    late = {"big.py": ["", _OWN, "python.lang.eval"]}
    entry, rows = survey(tmp_path, ["big.py", "main.py"], {}, [], _LEFT_OUT, unfinished=late)
    assert rows == [("not_fully_analysed", "big.py")]
    entry["list"] = write_list(tmp_path, rows, {file: unscanned.rules_of(rules) for file, rules in late.items()})
    listed = "eval, raptor.injection.command.taint.python and other rules"
    assert (tmp_path / entry["list"]).read_text().splitlines() == [
        "reason\tfile\trules", f"not fully analysed, because rules ran out of time\tbig.py\t{listed}"]
    metrics = {"execution_status": "ok", "not_scanned": entry,
               "semgrep_not_fully_analysed": unscanned.unfinished_entry(late)}
    assert scan_execution_status(metrics) == "partial"
    assert [what for what, _step in scan_gaps(metrics)] == [
        "1 source file was not fully analysed by Semgrep, because rules ran out of time. "
        f"Findings may be missing there: big.py ({listed})."]
    assert unscanned.LIST_NAME in sentences(metrics)[1][-1]


def test_another_scanner_does_not_complete_the_rules_that_ran_out_of_time(tmp_path):
    rows = [("not_fully_analysed", "big.py"), ("no_rule", "odd.pl")]
    entry = {"source_files": 2, "groups": {}, "list": write_list(tmp_path, rows, {"big.py": "a.b, c and other rules"})}
    entry = with_other_scanner(entry, tmp_path, ["big.py", "odd.pl"], _LEFT_OUT)
    assert list(entry["groups"]) == ["not_fully_analysed"]
    assert (tmp_path / entry["list"]).read_text().splitlines()[1].endswith("\tbig.py\ta.b, c and other rules")


def test_a_file_that_also_failed_keeps_the_names_of_its_rules(tmp_path):
    write_list(tmp_path, [("failed", "big.py")], {"big.py": "a.b"})
    assert (tmp_path / unscanned.LIST_NAME).read_text().splitlines()[1].endswith("\tbig.py\ta.b")


def test_many_files_are_summed_up():
    entry = unscanned.unfinished_entry({f"f{number:03}.py": [_OWN] for number in range(300)})
    text = unscanned.unfinished_sentence({"semgrep_not_fully_analysed": entry})
    assert text.startswith("300 source files were not fully analysed") and text.endswith("and 295 more.")
    assert len(text) < 600


@pytest.mark.parametrize(("names", "lacks", "nothing"), [
    ((".env",), True, False), ((".env",), False, True), (("README.md",), True, True),
    (("vendor/compose.yaml",), True, True)])
def test_configuration_files_count_when_rule_packs_are_missing(tmp_path, names, lacks, nothing):
    entry, _rows = survey(_project(tmp_path, *names), [], {}, [], _LEFT_OUT)
    metrics = {"not_scanned": entry, "dropped_registry_packs": ["semgrep_secrets"] if lacks else []}
    assert nothing_to_scan(metrics) is nothing
    assert ("no source code in this folder" in sentences(metrics)[0][0][0]) is nothing
