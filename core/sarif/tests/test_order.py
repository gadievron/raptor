"""Findings have one fixed order, whatever order the scanners finish in."""

import json
from itertools import permutations

import pytest

from core.reporting.adapters import context_from_sarif
from core.reporting.builders import build_document
from core.reporting.document import ReportContext
from core.reporting.findings import build_findings_rows, build_findings_spec
from core.reporting.summary import build_operator_summary
from core.sarif.order import in_place_order, place_key, place_numbers
from core.sarif.parser import merge_sarif


def _result(file, line, rule, column=1, message="m", level="warning"):
    return {"ruleId": rule, "level": level, "message": {"text": message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": file},
                "region": {"startLine": line, "startColumn": column}}}]}


def _write(path, *results, tool="Semgrep"):
    path.write_text(json.dumps({"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": tool}}, "results": list(results)}]}))
    return path


def test_order_is_file_line_rule_column_message():
    rows = [{"file": file, "line": line, "rule_id": rule, "start_column": column, "message": message}
            for file, line, rule, column, message in (
                ("a.c", 2, "r", 1, "m"), ("a.c", 10, "a", 1, "m"), ("a.c", 10, "b", 1, "z"),
                ("a.c", 10, "b", 2, "m"), ("a.c", 10, "b", 2, "n"), ("b.c", 1, "a", 1, "m"))]
    for shuffled in permutations(rows):
        assert in_place_order(shuffled) == rows


@pytest.mark.parametrize("differs", [
    {"level": ("error", "note", "warning")}, {"cwe_id": ("CWE-1", "CWE-2", None)},
    {"finding_id": ("a", "b", 3)}, {"properties": ({"label": "x"}, {"label": "y"}, {})}])
def test_findings_at_one_place_keep_their_numbers(differs):
    (name, values), = differs.items()
    rows = [{"file": "a.c", "line": 1, "rule_id": "r", "message": "m", name: value} for value in values]
    first = in_place_order(rows)
    for shuffled in permutations(rows):
        assert in_place_order(shuffled) == first
        assert [first[number - 1] for number in place_numbers(list(shuffled))] == list(shuffled)


def test_the_position_in_the_input_does_not_give_the_number():
    rows = [{"file": "a.c", "line": 1, "occurrence_ref": ref, "snippet": text}
            for ref, text in (("sarif:x:0:2", "a"), ("sarif:x:0:1", "b"))]
    assert [row["snippet"] for row in in_place_order(rows)] == ["a", "b"]
    assert in_place_order(rows) == in_place_order(rows[::-1])


@pytest.mark.parametrize("indexed", [False, True])
def test_reports_number_results_at_one_place_by_what_they_say(tmp_path, indexed):
    """The same line, rule and message with three levels and three rule labels."""
    outcomes = []
    for turn, order in enumerate(permutations(range(3))):
        results, rules = [], []
        for column, number in enumerate(order):
            result = _result("a.c", 1, "r", level=("error", "note", "warning")[number])
            result["properties"] = {"label": str(number)}
            result["partialFingerprints"] = {"primaryLocationLineHash": str(number)}
            if indexed:
                result["ruleIndex"] = column
                rules.append({"id": "r", "shortDescription": {"text": f"label {number}"}})
            results.append(result)
        source = tmp_path / f"{turn}.sarif"
        source.write_text(json.dumps({"version": "2.1.0", "runs": [
            {"tool": {"driver": {"name": "Semgrep", "rules": rules}}, "results": results}]}))
        merged = merge_sarif([str(source)])
        combined = tmp_path / f"merged-{turn}.sarif"
        combined.write_text(json.dumps(merged))
        numbered = context_from_sarif([source], run_id="run").findings
        outcomes.append((
            [result["properties"] for result in merged["runs"][0]["results"]],
            [(row["source_id"], row["scanner_level"]) for row in numbered],
            [(row["source_id"], row["scanner_level"]) for row in
             context_from_sarif([combined], run_id="run").findings]))
    assert all(outcome == outcomes[0] for outcome in outcomes)
    assert len(outcomes[0][0]) == 3 and outcomes[0][1] == outcomes[0][2]


def test_names_of_the_analysis_and_the_scanner_mean_the_same():
    assert (place_key({"file_path": "a.c", "start_line": 3, "rule_id": "r", "message": "m"})
            == place_key({"file": "a.c", "startLine": 3, "rule_id": "r", "message": "m"})
            == place_key({"file": "a.c", "line": 3, "rule_id": "r", "message": "m"}))


def test_odd_values_of_a_scanner_file_can_be_sorted():
    rows = [{}, {"file": 3, "line": "x"}, {"file": None, "line": float("nan")},
            {"line": float("inf")}, {"line": True, "rule_id": ["r"]}, {"file": "a", "line": 2.0}]
    assert len(in_place_order(rows)) == len(rows)


def test_merged_results_are_sorted_within_their_run(tmp_path):
    one = _write(tmp_path / "1.sarif", _result("b.c", 1, "r"), _result("a.c", 10, "r"))
    two = _write(tmp_path / "2.sarif", _result("a.c", 2, "r"))
    merged = [merge_sarif([str(p) for p in paths]) for paths in ((one, two), (two, one))]
    assert merged[0] == merged[1]
    assert [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
             r["locations"][0]["physicalLocation"]["region"]["startLine"])
            for r in merged[0]["runs"][0]["results"]] == [("a.c", 2), ("a.c", 10), ("b.c", 1)]


def test_every_part_of_a_report_uses_the_same_numbers(tmp_path):
    source = _write(tmp_path / "s.sarif", _result("b.c", 1, "r2"), _result("a.c", 5, "r1"))
    other = _write(tmp_path / "c.sarif", _result("a.c", 1, "r3"), tool="CodeQL")
    contexts = [context_from_sarif(paths, run_id="run") for paths in ([source, other], [other, source])]
    assert contexts[0].findings == contexts[1].findings
    context = contexts[0]
    assert [f["rule_id"] for f in context.findings] == ["r3", "r1", "r2"]
    # The reference still names the position in the scanner's own file.
    assert [f["occurrence_ref"].split(":", 2)[2] for f in context.findings] == ["0:0", "0:1", "0:0"]
    references = build_document(context).extensions["raptor.references"]
    assert references == {f"F{i:05d}": f["occurrence_ref"] for i, f in enumerate(context.findings, 1)}
    for row in build_operator_summary(context).rows:
        assert references[row["ref"]] == row["occurrence_ref"]


def test_a_saved_report_keeps_its_numbers(tmp_path):
    source = _write(tmp_path / "s.sarif", _result("b.c", 1, "r2"), _result("a.c", 5, "r1"))
    context = context_from_sarif([source], run_id="run")
    context.findings.reverse()  # As an earlier version numbered them.
    saved = json.loads(json.dumps(context.to_dict()))
    assert (build_document(ReportContext.from_dict(saved)).extensions["raptor.references"]
            == build_document(context).extensions["raptor.references"]
            == {f"F{i:05d}": f["occurrence_ref"] for i, f in enumerate(context.findings, 1)})


def test_a_list_in_another_order_shows_the_same_numbers():
    shown = [{"file_path": "b.c", "start_line": 1}, {"file_path": "a.c", "start_line": 9},
             {"file_path": "a.c", "start_line": 2}]
    numbers = place_numbers(shown)
    assert numbers == [3, 2, 1]
    assert [row[0] for row in build_findings_rows(shown, numbers=numbers)] == ["3", "2", "1"]
    assert [row[0] for row in build_findings_spec(shown, numbers=numbers).table_rows] == ["3", "2", "1"]
    assert [row[0] for row in build_findings_rows(shown)] == ["1", "2", "3"]


@pytest.mark.parametrize("count", [0, 1])
def test_short_lists_have_numbers(count):
    rows = [{"file": "a.c", "line": 1}] * count
    assert build_findings_rows(rows, numbers=place_numbers(rows)) == build_findings_rows(rows)
