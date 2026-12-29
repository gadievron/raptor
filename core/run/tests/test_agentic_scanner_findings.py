"""The findings of the scan stay in the report if a later step fails."""
import json
from importlib import import_module


def _sarif(path, *rules):
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep"}},
        "results": [{"ruleId": rule, "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}]} for rule in rules]}]}))
    return path


def test_a_file_that_cannot_be_read_is_named_and_the_others_count(tmp_path, monkeypatch):
    agentic = import_module("raptor_agentic")
    parser = import_module("core.sarif.parser")
    good, bad = _sarif(tmp_path / "good.sarif", "one", "two"), _sarif(tmp_path / "bad.sarif", "three")
    real = parser.parse_sarif_findings

    def parse(path):
        if path == bad:
            raise ValueError("broken")
        return real(path)
    monkeypatch.setattr(parser, "parse_sarif_findings", parse)
    steps = agentic.RunSteps()
    assert [row["rule_id"] for row in agentic._scanner_findings(steps, [bad, str(good)])] == ["one", "two"]
    assert "bad.sarif did not finish: ValueError: broken" in steps.gaps[0].what
    assert steps.final is None
