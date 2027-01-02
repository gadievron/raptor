"""Actual extensionless CLI option/save/resume transport, with no model work.

The existing forecast fixture owns its real loader/parser, lifecycle transport
stub and run resources. Only the expensive pipeline/final report and resume
metadata eligibility are stopped; actual option/config construction executes.
This does not qualify model execution or source-current resume authority.
"""
import json

import pytest

from core.audit.tests.test_audit_forecast_cli import cli_env as _forecast_cli_env

cli_env = _forecast_cli_env


def _capture_pipeline(cli_env, monkeypatch):
    from core.audit import pipeline, run_lock
    from core.audit.orchestrator import OrchestratorResult

    inherited = tuple(run_lock._HELD)
    captured = []
    owned_handles = []

    def capture(opts):
        config = pipeline._build_orchestrator_config(
            opts, client=None, models=["test-model"], mode=pipeline.ReviewMode.SECURITY,
        )
        captured.append((opts, config))
        for handle in tuple(run_lock._HELD):
            if (all(handle is not prior for prior in inherited)
                    and all(handle is not prior for prior in owned_handles)):
                assert handle.lock_path == run_lock.run_lock_path(cli_env.out_dir)
                assert handle.held
                owned_handles.append(handle)
        return OrchestratorResult()

    monkeypatch.setattr(pipeline, "run_audit_pipeline", capture)
    monkeypatch.setattr(cli_env.mod, "_finalize_run", lambda *args, **kwargs: 0)
    return captured, owned_handles


def _run_args(cli_env, unit=None, semantic=None):
    return ["run", str(cli_env.target), "--out", str(cli_env.out_dir),
            *([] if unit is None else ["--unit-model-call-limit", str(unit)]),
            *([] if semantic is None else ["--study-job-call-limit", str(semantic)]),
            "--integer-abi", "unknown", "--max-cost", "1", "--no-binary-oracle",
            "--no-supervisor-bound", "--no-study-lib", "--codeql-db",
            str(cli_env.out_dir / "unused-db")]


def _ready_transport_resume(cli_env, monkeypatch, owned_handles):
    # These are exact original handles observed at this test's pipeline entry;
    # do not remove a borrowed lock/stamp or manufacture a signed source run.
    assert owned_handles
    for handle in owned_handles:
        handle.release()
        assert not handle.held
        handle.lock_path.unlink(missing_ok=True)
    from core.audit import resume
    from core.run import metadata

    # The pipeline was deliberately stopped before producing model/G history.
    # Test only the actual resume option decoder, never claim resume admission.
    monkeypatch.setattr(resume, "resume_ineligibility", lambda *args, **kwargs: None)
    monkeypatch.setattr(metadata, "resume_run", lambda *args, **kwargs: 2)
    (cli_env.out_dir / "review-journal.jsonl").write_text("")


def _assert_resume_only_telemetry(out_dir):
    # Original cmd_resume records an attempt marker even when no model runs.
    rows = [json.loads(line) for line in (out_dir / "llm-telemetry.jsonl").read_text().splitlines()]
    assert len(rows) == 1
    row, = rows
    assert set(row) == {"event", "call_class", "segment", "ts"}
    assert row["event"] == row["call_class"] == "resume_marker"
    assert row["segment"] == 2 and type(row["segment"]) is int
    assert type(row["ts"]) is str and row["ts"]


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("unit,semantic,legacy", [
    (None, None, False), (11, 3, False), (5, None, False), (None, 2, True),
], ids=["default-six", "explicit-distinct-caps", "explicit-below-default", "legacy-default-six"])
def test_actual_cli_unit_limit_reaches_options_config_save_and_resume(
        cli_env, monkeypatch, unit, semantic, legacy):
    captured, handles = _capture_pipeline(cli_env, monkeypatch)
    expected = 6 if unit is None else unit
    assert cli_env.run_cli(_run_args(cli_env, unit, semantic)) == 0
    assert len(captured) == 1
    options, config = captured[0]
    assert options.unit_model_call_limit == config.unit_model_call_limit == expected
    assert options.study_job_call_limit == config.study_job_call_limit == semantic
    path = cli_env.out_dir / "audit-run-config.json"
    saved = json.loads(path.read_text())
    assert saved["unit_model_call_limit"] == expected
    assert saved["study_job_call_limit"] == semantic
    _ready_transport_resume(cli_env, monkeypatch, handles)
    if legacy:
        saved.pop("unit_model_call_limit")
        path.write_text(json.dumps(saved))
    before = path.read_bytes()
    assert cli_env.run_cli(["resume", str(cli_env.out_dir), "--no-supervisor-bound"]) == 0
    assert len(captured) == 2
    options, config = captured[1]
    assert options.unit_model_call_limit == config.unit_model_call_limit == expected
    assert options.study_job_call_limit == config.study_job_call_limit == semantic
    assert path.read_bytes() == before
    _assert_resume_only_telemetry(cli_env.out_dir)


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("raised, allowed", [(4, False), (5, True), (9, True)])
def test_a_resume_can_only_raise_the_limit_for_itself(cli_env, monkeypatch, capsys, raised, allowed):
    from core.audit.resume import next_call_limit
    captured, handles = _capture_pipeline(cli_env, monkeypatch)
    assert cli_env.run_cli(_run_args(cli_env, 5)) == 0
    _ready_transport_resume(cli_env, monkeypatch, handles)
    assert next_call_limit(cli_env.out_dir) == 10
    command = ["resume", str(cli_env.out_dir), "--no-supervisor-bound", "--unit-model-call-limit", str(raised)]
    if not allowed:
        assert cli_env.run_cli(command) == 1 and len(captured) == 1
        assert "--unit-model-call-limit 5 or more" in capsys.readouterr().err
        return
    assert cli_env.run_cli(command) == 0
    assert captured[1][0].unit_model_call_limit == captured[1][1].unit_model_call_limit == raised
    assert json.loads((cli_env.out_dir / "audit-run-config.json").read_text())["unit_model_call_limit"] == 5


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "not-a-number"])
def test_actual_parser_rejects_invalid_unit_limit_before_lifecycle(cli_env, value, capsys):
    with pytest.raises(SystemExit) as caught:
        cli_env.run_cli(_run_args(cli_env, value))
    assert caught.value.code == 2
    assert "--unit-model-call-limit must be a positive integer" in capsys.readouterr().err
    assert cli_env.lifecycle_calls == [] and cli_env.provision_calls == []
    assert not (cli_env.out_dir / "audit-run-config.json").exists()
    assert not (cli_env.out_dir / "llm-telemetry.jsonl").exists()


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize("value", [None, False, True, 0, -1, 1.5, "11"])
def test_actual_resume_refuses_invalid_saved_unit_limit_without_pipeline(
        cli_env, monkeypatch, value):
    captured, handles = _capture_pipeline(cli_env, monkeypatch)
    assert cli_env.run_cli(_run_args(cli_env, 11, 3)) == 0
    assert len(captured) == 1
    _ready_transport_resume(cli_env, monkeypatch, handles)
    path = cli_env.out_dir / "audit-run-config.json"
    saved = json.loads(path.read_text())
    saved["unit_model_call_limit"] = value
    path.write_text(json.dumps(saved))
    before = path.read_bytes()
    with pytest.raises(ValueError, match="^unit_model_call_limit must be a positive integer$"):
        cli_env.run_cli(["resume", str(cli_env.out_dir), "--no-supervisor-bound"])
    assert len(captured) == 1
    assert path.read_bytes() == before
    assert saved["study_job_call_limit"] == 3
    _assert_resume_only_telemetry(cli_env.out_dir)



@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_only_raised_limits_that_this_audit_recorded_count(tmp_path):
    from core.audit.record import AUDIT_LOG_FILENAME
    from core.audit.resume import highest_call_limit, next_call_limit, record_raised_call_limit
    audit, other = tmp_path / "audit", tmp_path / "other"
    for out in (audit, other):
        out.mkdir()
        (out / "audit-run-config.json").write_text(json.dumps({"unit_model_call_limit": 5}))
    for segment, limit in ((2, 4), (3, 9), (4, 7)):
        record_raised_call_limit(audit, segment, limit)
    assert (highest_call_limit(audit), next_call_limit(audit)) == (9, 14)

    record_raised_call_limit(other, 2, 50)
    with (audit / AUDIT_LOG_FILENAME).open("a") as log:
        log.write((other / AUDIT_LOG_FILENAME).read_text())
        log.write(json.dumps({"action": "audit_model_call_limit", "run_binding": str(audit.resolve()),
                              "segment": 5, "unit_model_call_limit": 40}) + "\n")
    assert highest_call_limit(other) == 50
    assert (highest_call_limit(audit), next_call_limit(audit)) == (9, 14)
