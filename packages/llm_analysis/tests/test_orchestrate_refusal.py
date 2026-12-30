"""orchestrate() tells its caller why no analysis started."""
import json

import pytest

from packages.llm_analysis import orchestrator


@pytest.mark.parametrize("in_session", [False, True])
def test_without_a_model(tmp_path, monkeypatch, capsys, in_session):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"mode": "prep_only", "results": [{"finding_id": "A", "file_path": "a.c"}]}))
    monkeypatch.setattr("shutil.which", lambda *_args, **_options: None)
    if in_session:
        monkeypatch.setenv("CLAUDECODE", "1")
    else:
        monkeypatch.delenv("CLAUDECODE", raising=False)
    refusal = []
    assert orchestrator.orchestrate(report, tmp_path, tmp_path / "out", refusal=refusal) is None
    [gap] = refusal
    said = capsys.readouterr()
    assert gap.expected is in_session
    assert gap.next_step
    if in_session:
        assert str(report) in gap.next_step
        assert "\u2717" not in said.err
    else:
        assert "no usable model" in gap.what
        assert gap.next_step in said.err


@pytest.mark.parametrize("in_session", ["", "1"])
def test_the_setting_that_excludes_the_only_model_is_named(tmp_path, monkeypatch, in_session):
    from packages.llm_analysis.conclusion import no_model
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"mode": "prep_only", "results": [{"finding_id": "A", "file_path": "a.c"}]}))
    monkeypatch.setattr("shutil.which", lambda *_args, **_options: "/usr/bin/true")
    monkeypatch.setenv("RAPTOR_NO_CLAUDE", "1")
    monkeypatch.setenv("CLAUDECODE", in_session)
    refusal = []
    assert orchestrator.orchestrate(report, tmp_path, tmp_path / "out", refusal=refusal) is None
    for gap in (*refusal, no_model(report)):
        assert "RAPTOR_NO_CLAUDE excludes Claude Code" in gap.what and not gap.expected
        assert "unset RAPTOR_NO_CLAUDE" in gap.next_step
    assert len(refusal) == 1
