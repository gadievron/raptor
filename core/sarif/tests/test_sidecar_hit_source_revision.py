"""A sidecar read cannot retain an observed superseded report revision."""

import json
from pathlib import Path

from core.sarif import parser


def _document(file, message):
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "fixture-tool", "rules": [{"id": "R"}]}},
            "results": [{
                "ruleId": "R", "kind": "fail", "level": "warning",
                "message": {"text": message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": file},
                    "region": {"startLine": 2},
                }}],
            }],
        }],
    }


def _write(report, document):
    report.write_text(json.dumps(document), encoding="utf-8")


def _identity(rows):
    assert len(rows) == 1
    row, = rows
    assert row["tool"] == "fixture-tool"
    assert row["rule_id"] == "R"
    assert row["startLine"] == 2
    return row["file"], row["message"], row["finding_id"]


def _prime(tmp_path):
    report = tmp_path / "report.sarif"
    first = _document("alpha.py", "first observation")
    second = _document("beta_source.py", "a longer second observation")
    _write(report, first)
    rows = parser.parse_sarif_findings_cached(report)
    identity = _identity(rows)
    assert identity[:2] == ("alpha.py", "first observation")
    sidecar = report.with_name("." + report.name + ".findings-cache.json")
    assert sidecar.is_file()
    return report, sidecar, first, second, identity


def test_source_rewrite_during_real_sidecar_read_uses_new_report(tmp_path, monkeypatch):
    report, sidecar, first, second, old_identity = _prime(tmp_path)
    before_size = report.stat().st_size
    real_load = parser.load_json
    observed = []

    def load_then_rewrite(path, *args, **kwargs):
        value = real_load(path, *args, **kwargs)
        if Path(path) == sidecar and not observed:
            assert isinstance(value, dict) and isinstance(value.get("findings"), list)
            observed.append(True)
            _write(report, second)
            assert report.stat().st_size != before_size
        return value

    monkeypatch.setattr(parser, "load_json", load_then_rewrite)
    actual = parser.parse_sarif_findings_cached(report)
    assert observed == [True]
    assert json.loads(report.read_text(encoding="utf-8")) == second
    fresh = parser.parse_sarif_findings(report)
    expected = _identity(fresh)
    assert expected[:2] == ("beta_source.py", "a longer second observation")
    assert expected[2] != old_identity[2]
    assert _identity(actual) == expected, "sidecar hit retained an observed superseded source revision"


def test_stable_valid_hit_keeps_cache_behavior(tmp_path, monkeypatch):
    report, sidecar, first, second, expected = _prime(tmp_path)
    real_parse = parser.parse_sarif_findings
    parsed = []

    def observe_real_parse(*args, **kwargs):
        parsed.append(True)
        return real_parse(*args, **kwargs)

    monkeypatch.setattr(parser, "parse_sarif_findings", observe_real_parse)
    assert _identity(parser.parse_sarif_findings_cached(report)) == expected
    assert parsed == []
    assert sidecar.is_file()
    assert json.loads(report.read_text(encoding="utf-8")) == first


def test_revision_changed_before_hit_uses_current_report(tmp_path):
    report, sidecar, first, second, old_identity = _prime(tmp_path)
    _write(report, second)
    actual = _identity(parser.parse_sarif_findings_cached(report))
    assert actual[:2] == ("beta_source.py", "a longer second observation")
    assert actual[2] != old_identity[2]


def test_corrupt_sidecar_falls_back_to_real_report(tmp_path):
    report, sidecar, first, second, expected = _prime(tmp_path)
    sidecar.write_text("{not valid JSON", encoding="utf-8")
    assert _identity(parser.parse_sarif_findings_cached(report)) == expected
    assert json.loads(report.read_text(encoding="utf-8")) == first


def test_report_removed_during_sidecar_read_does_not_return_stale_finding(tmp_path, monkeypatch):
    report, sidecar, first, second, expected = _prime(tmp_path)
    real_load = parser.load_json
    removed = []

    def load_then_remove(path, *args, **kwargs):
        value = real_load(path, *args, **kwargs)
        if Path(path) == sidecar and not removed:
            removed.append(True)
            report.unlink()
        return value

    monkeypatch.setattr(parser, "load_json", load_then_remove)
    actual = parser.parse_sarif_findings_cached(report)
    assert removed == [True] and not report.exists()
    assert actual == [], "sidecar hit retained a finding after observed source-stat failure"
