"""One row for one fault in the closing list, however many rules hit it."""

from core.reporting.document import ReportContext
from core.reporting.summary import build_operator_summary, render_operator_summary


def _hit(rule, line=9, start=12, end=68, cwe="CWE-78", **more):
    return {"tool": "Semgrep", "rule_id": rule, "file": "app.py", "line": line, "start_column": start,
            "end_column": end, "cwe_id": cwe, "scanner_level": "error", "occurrence_ref": f"{rule}{line}{start}", **more}


def _summary(*findings, **options):
    return build_operator_summary(ReportContext("scan", "run", findings=list(findings)), **options)


def _rows(*findings):
    return [(row["rule"], len(row["other_refs"])) for row in _summary(*findings).rows]


def test_rules_that_hit_one_fault_share_a_row():
    summary = _summary(_hit("a"), _hit("b", start=36, end=55), _hit("c", start=63, end=67), _hit("d", line=20))
    assert [(row["ref"], row["other_refs"]) for row in summary.rows] == [("F00001", ["F00002", "F00003"]), ("F00004", [])]
    assert summary.total == 4
    assert "| Semgrep / a (and 2 other rules) |" in render_operator_summary(summary, markdown=True)
    text = render_operator_summary(summary, width=40)
    assert "Showing 4 of 4 captured findings in 2 places" in text
    assert "[error] (and 2 other rules)\n" in text


def test_different_faults_on_one_line_keep_their_rows():
    assert _rows(_hit("a"), _hit("b", cwe="CWE-89")) == [("a", 0), ("b", 0)]
    assert _rows(_hit("a", start=1, end=9), _hit("b", start=12, end=20)) == [("a", 0), ("b", 0)]
    assert _rows(_hit("a", start=1, end=9), _hit("a", start=12, end=20), _hit("b", start=1, end=20)) == [
        ("a", 0), ("a", 0), ("b", 0)]
    assert _rows(_hit("a"), _hit("b", status="Confirmed")) == [("a", 0), ("b", 0)]


def test_without_a_cwe_or_columns_nothing_is_put_together():
    assert _rows(_hit("a", cwe=None), _hit("b", cwe=None)) == [("a", 0), ("b", 0)]
    assert _rows(_hit("a", start=None), _hit("b", start=None)) == [("a", 0), ("b", 0)]


def test_a_multi_line_hit_contains_a_hit_on_its_first_line():
    assert _rows(_hit("a", start=5, end=2, end_line=12), _hit("b", start=40, end=50)) == [("a", 1)]


def test_the_limit_counts_faults():
    findings = [_hit(rule, line=line) for line in range(1, 6) for rule in "abcd"]
    assert [row["location"] for row in _summary(*findings, limit=5).rows] == [f"app.py:{line}" for line in range(1, 6)]
