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
