"""The line that says which scan results an audit used."""

from __future__ import annotations

import os

import pytest

from core.audit.report import format_summary, generate_report
from core.audit.scan_evidence import ScanEvidence, load_scan_evidence
from core.audit.sweep import SarifCache, import_sibling_sarif
from core.audit.tests.test_sibling_sarif import _make_project


@pytest.mark.parametrize(("evidence", "expected"), [
    (ScanEvidence(own=True), "Scan results used: those already in this run."),
    (ScanEvidence(earlier_runs=[2800.0]), "Scan results used: those of an earlier run (2 hours old)."),
    (ScanEvidence(earlier_runs=[2800.0, 9940.0]),
     "Scan results used: those of 2 earlier runs (the newest 1 minute old)."),
    (ScanEvidence(codeql=2), "Scan results used: a CodeQL scan of 2 databases."),
    (ScanEvidence(), "No scan results to use: the audit continues without them. "
                     "A /scan of the same project beforehand gives it more to compare with."),
])
def test_line(evidence, expected):
    assert evidence.line(now=10000.0) == expected


def test_the_report_repeats_the_line(tmp_path):
    evidence = ScanEvidence(own=True)
    evidence.save(tmp_path, evidence.line())
    report = generate_report(tmp_path)
    assert report["scan_evidence"] == evidence.line()
    assert evidence.line() in format_summary(report)


def test_no_saved_line_is_no_line(tmp_path):
    assert load_scan_evidence(tmp_path) == ""
    assert "scan_evidence" not in generate_report(tmp_path)


def test_an_earlier_run_counts_only_with_current_results(tmp_path):
    target, audit_run, _ = _make_project(tmp_path, n_siblings=2)
    used: list[float] = []
    import_sibling_sarif(SarifCache(), audit_run, target, used=used)
    assert len(used) == 2
    used.clear()
    os.utime(target / "src" / "a.c", (2**31, 2**31))
    import_sibling_sarif(SarifCache(), audit_run, target, used=used)
    assert used == []
