"""An audit cannot be recorded or replayed, and says so before it starts."""
from types import SimpleNamespace

import pytest

from core.audit.tests.test_audit_target_message import _load_cli


@pytest.mark.parametrize("mode", ["record", "replay"])
def test_run_and_resume_stop_before_they_start(tmp_path, monkeypatch, capsys, mode):
    cli = _load_cli()
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    monkeypatch.setenv("RAPTOR_LLM_TRANSCRIPT", f"{mode}:{tmp_path / 'calls.jsonl'}")
    before = sorted(tmp_path.rglob("*"))
    for start in (lambda: cli.cmd_run(SimpleNamespace(target=str(target), out=str(tmp_path / "new"))),
                  lambda: cli.cmd_resume(SimpleNamespace(out_dir=str(out)))):
        assert start() == 1
        said = capsys.readouterr().err
        assert "cannot record or replay the model calls of an audit" in said
        assert "without RAPTOR_LLM_TRANSCRIPT" in said
    assert sorted(tmp_path.rglob("*")) == before


def test_other_starts_are_not_refused(tmp_path, monkeypatch, capsys):
    cli = _load_cli()
    missing = str(tmp_path / "missing")
    monkeypatch.setenv("RAPTOR_LLM_TRANSCRIPT", " ")
    assert cli.cmd_run(SimpleNamespace(target=missing)) == 1
    monkeypatch.setenv("RAPTOR_LLM_TRANSCRIPT", f"record:{tmp_path / 'calls.jsonl'}")
    assert cli.cmd_run(SimpleNamespace(target=missing, forecast=True)) == 1
    said = capsys.readouterr().err
    assert said.count("target not found") == 2 and "record or replay" not in said


@pytest.mark.parametrize(("extra", "refused"), [((), True), (("--static-only",), True), (("--probe",), False), (("--dry-run",), False)])
def test_the_corpus_runner_refuses_only_audits(tmp_path, monkeypatch, capsys, extra, refused):
    from core.audit.corpus import run_corpus
    labels = tmp_path / "labels"
    labels.mkdir()
    monkeypatch.setenv("RAPTOR_LLM_TRANSCRIPT", f"record:{tmp_path / 'calls.jsonl'}")
    assert run_corpus.main(["--labels-dir", str(labels), *extra]) == 1
    said = capsys.readouterr().err
    assert ("cannot record or replay" in said) is refused
    assert ("No labels found." in said) is not refused
