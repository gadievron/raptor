"""The CLI witness opt-out stays disabled across persisted resume segments."""

import json

import pytest

from core.audit import pipeline, resume
from core.audit.tests.test_audit_forecast_cli import cli_env as cli_env


class PipelineReached(BaseException):
    """Stop at the original option handoff, before any model or witness work."""


@pytest.mark.parametrize("disabled", [False, True], ids=["default-on", "opt-out"])
def test_run_and_resume_preserve_automatic_witness_choice(cli_env, monkeypatch, disabled):
    seen = []

    def capture(opts):
        # Exercise the original second mapping too, without starting a runtime.
        config = pipeline._build_orchestrator_config(
            opts, None, [], pipeline.ReviewMode.SECURITY)
        assert config.automatic_witnesses is (not disabled)
        seen.append(opts)
        raise PipelineReached

    monkeypatch.setattr(pipeline, "run_audit_pipeline", capture)
    flags = ["--no-automatic-witnesses"] if disabled else []
    with pytest.raises(PipelineReached):
        cli_env.run_cli([
            "run", str(cli_env.target), "--out", str(cli_env.out_dir),
            "--integer-abi", "unknown", "--no-journal-checkpoint", *flags,
        ])
    assert seen[0].automatic_witnesses is (not disabled)
    stored = resume.load_run_config(cli_env.out_dir)
    assert stored["automatic_witnesses"] is (not disabled)
    before = (cli_env.out_dir / "audit-run-config.json").read_bytes()

    # Resume's eligibility/lifecycle details are incidental to this option
    # roundtrip. Keep its real parser, persisted config reader and opts builder.
    import core.run.metadata as metadata
    monkeypatch.setattr(resume, "resume_ineligibility", lambda *a, **k: None)
    monkeypatch.setattr(metadata, "load_run_metadata", lambda *a: {
        "target_path": str(cli_env.target),
    })
    monkeypatch.setattr(metadata, "resume_run", lambda *a, **k: 2)
    monkeypatch.setattr(resume, "append_resume_markers", lambda *a, **k: None)
    monkeypatch.setattr(cli_env.mod, "_resume_checklist_gate", lambda *a: None)
    with pytest.raises(PipelineReached):
        cli_env.run_cli(["resume", str(cli_env.out_dir)])
    assert len(seen) == 2
    assert seen[1].automatic_witnesses is (not disabled)
    assert (cli_env.out_dir / "audit-run-config.json").read_bytes() == before


def test_legacy_resume_without_witness_choice_keeps_enabled_default(cli_env, monkeypatch):
    # Pre-option runs have no stored key and retain the original True default.
    import core.run.metadata as metadata
    resume.save_run_config(cli_env.out_dir, {
        "target_path": str(cli_env.target), "integer_abi": "unknown",
        "no_journal_checkpoint": True,
    })
    monkeypatch.setattr(resume, "resume_ineligibility", lambda *a, **k: None)
    monkeypatch.setattr(metadata, "load_run_metadata", lambda *a: {
        "target_path": str(cli_env.target),
    })
    monkeypatch.setattr(metadata, "resume_run", lambda *a, **k: 2)
    monkeypatch.setattr(resume, "append_resume_markers", lambda *a, **k: None)
    monkeypatch.setattr(cli_env.mod, "_resume_checklist_gate", lambda *a: None)

    def capture(opts):
        assert opts.automatic_witnesses is True
        raise PipelineReached

    monkeypatch.setattr(pipeline, "run_audit_pipeline", capture)
    with pytest.raises(PipelineReached):
        cli_env.run_cli(["resume", str(cli_env.out_dir)])
    assert "automatic_witnesses" not in json.loads(
        (cli_env.out_dir / "audit-run-config.json").read_text())
