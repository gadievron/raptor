"""Corpus dispatch owns an original audit lifecycle before SDK admission."""
from types import SimpleNamespace
import time

import pytest

from core.audit.corpus import run_corpus
from core.audit import knowledge_resume_normal as normal
from core.audit.run_lock import original_process_run_lock, RUN_LOCK_NAME
from core.audit.resume import load_run_config
from core.audit.attempt_reservations import AttemptReservations
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import load_run_metadata
from core.run.report_identity import valid_identity


@pytest.fixture(autouse=True)
def release_test_run_lock(tmp_path, monkeypatch):
    from core.testing.key_metadata import _owned_test_key_metadata

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    with _owned_test_key_metadata(tmp_path):
        try:
            yield
        finally:
            handle = original_process_run_lock(tmp_path / "audit" / RUN_LOCK_NAME)
            if handle is not None:
                handle.release()


def _case(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text("def f():\n    return 1\n")
    out = tmp_path / "audit"
    label = SimpleNamespace(function_id="unit.py:f", source=SimpleNamespace(
        file="unit.py", line_start=1, line_end=2))
    monkeypatch.setattr(run_corpus, "_build_checklist", lambda *args: True)
    return target, out, label


def test_corpus_lifecycle_precedes_original_sdk_ledger(tmp_path, monkeypatch, sdk_clients):
    import core.audit.orchestrator as orchestrator
    from core.llm import transcript

    target, out, label = _case(tmp_path, monkeypatch)
    import core.run.metadata as metadata_api
    original_start = metadata_api.start_run

    def start_with_original_lock(*args, **kwargs):
        assert original_process_run_lock(out / RUN_LOCK_NAME) is not None
        return original_start(*args, **kwargs)

    monkeypatch.setattr(metadata_api, "start_run", start_with_original_lock)
    bundle = sdk_clients(run_dir=None, prepared=False)
    monkeypatch.setattr(transcript, "build_llm_client", lambda **kwargs: bundle.client)
    seen = []

    def admitted(config, review_fn, **kwargs):
        metadata = load_run_metadata(out)
        assert original_process_run_lock(out / RUN_LOCK_NAME) is not None
        assert metadata["status"] == "running"
        assert metadata["target_path"] == str(target.resolve())
        assert valid_identity(metadata["reporting_identity"])
        # The unchanged original run_audit_pipeline has already built the
        # genuine SDK client and OrchestratorConfig at this observation seam.
        assert config.llm_budget_client is bundle.client
        assert callable(review_fn)
        client = config.llm_budget_client
        store = client._attempt_reservation_store
        assert type(store) is AttemptReservations
        assert store.out_dir == out.resolve()
        assert store.identity == {key: metadata["reporting_identity"][key]
                                  for key in ("run_id", "pass_id", "attempt_id")}
        assert normal._identity(config) == metadata["reporting_identity"]
        saved = load_run_config(out)
        assert saved["target_path"] == str(target.resolve())
        assert saved["pins"] == ["unit.py:f"]
        assert saved["automatic_witnesses"] is False and saved["no_dynamic"] is True
        assert saved["max_cost_usd"] == 0.12
        config.run_deadline_monotonic = time.monotonic() + 10
        handle = original_process_run_lock(out / RUN_LOCK_NAME)
        assert handle is not None and handle.held
        runtime = None
        try:
            runtime = normal.initialize_original_normal_runtime(
                config, deadline_monotonic=config.run_deadline_monotonic)
            assert runtime is normal.original_normal_runtime(config)
            assert runtime._accounting_config is config
        finally:
            try:
                if runtime is not None:
                    runtime.close("corpus-lifecycle-control")
            finally:
                assert handle.held
        assert not store.gap and store.pending() == []
        seen.append(metadata["reporting_identity"])
        return SimpleNamespace(terminated_by="complete")

    monkeypatch.setattr(orchestrator, "run_orchestrator", admitted)
    run_corpus._run_audit_on_target(target, [label], out_dir=out, model="gpt-4o", static_only=True,
                                    run_budget=run_corpus.CorpusBudget(0.12, 10, group_cap=0.12))
    assert len(seen) == 1
    assert load_run_metadata(out)["status"] == "completed"
    assert load_run_metadata(out)["reporting_identity"] == seen[0]
    assert bundle.state["requests"] == []


@pytest.mark.parametrize("failure,status", [(RuntimeError("pipeline failed"), "failed"),
                                          (KeyboardInterrupt(), "cancelled")])
def test_corpus_lifecycle_retires_original_terminal(tmp_path, monkeypatch, failure, status):
    import core.audit.pipeline as pipeline

    target, out, label = _case(tmp_path, monkeypatch)
    seen = []

    def fail(opts):
        metadata = load_run_metadata(out)
        assert original_process_run_lock(out / RUN_LOCK_NAME) is not None
        assert metadata["status"] == "running"
        assert valid_identity(metadata["reporting_identity"])
        seen.append(metadata["reporting_identity"])
        raise failure

    monkeypatch.setattr(pipeline, "run_audit_pipeline", fail)
    if isinstance(failure, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            run_corpus._run_audit_on_target(target, [label], out_dir=out)
    else:
        outcomes, _, _ = run_corpus._run_audit_on_target(target, [label], out_dir=out)
        assert outcomes == {}
    assert len(seen) == 1
    assert load_run_metadata(out)["status"] == status
    assert load_run_metadata(out)["reporting_identity"] == seen[0]


def test_corpus_config_persistence_failure_stops_before_sdk(tmp_path, monkeypatch):
    import core.audit.pipeline as pipeline
    import core.audit.resume as resume

    target, out, label = _case(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(pipeline, "run_audit_pipeline", lambda opts: calls.append(opts))

    def refuse(*args, **kwargs):
        raise OSError("config write refused")

    monkeypatch.setattr(resume, "save_run_config", refuse)
    outcomes, _, _ = run_corpus._run_audit_on_target(target, [label], out_dir=out)
    assert calls == [] and outcomes == {}
    assert load_run_metadata(out)["status"] == "failed"


@pytest.mark.parametrize("terminal,status", [("empty_inventory", "failed"),
                                           ("sigterm", "interrupted"),
                                           ("environment", "interrupted"),
                                           ("no_review_succeeded", "interrupted")])
def test_corpus_result_terminal_is_not_unconditional_success(tmp_path, monkeypatch, terminal, status):
    import core.audit.pipeline as pipeline

    target, out, label = _case(tmp_path, monkeypatch)
    monkeypatch.setattr(pipeline, "run_audit_pipeline",
                        lambda opts: SimpleNamespace(terminated_by=terminal))
    health = {}
    run_corpus._run_audit_on_target(target, [label], out_dir=out, audit_health=health)
    assert load_run_metadata(out)["status"] == status
    if terminal in ("empty_inventory", "no_review_succeeded"):
        assert (health["returncode"], health["reason"]) == (1, terminal)
    assert original_process_run_lock(out / RUN_LOCK_NAME) is not None


def test_corpus_retirement_error_preserves_interrupt(tmp_path, monkeypatch):
    import core.audit.pipeline as pipeline
    import core.run.metadata as metadata

    target, out, label = _case(tmp_path, monkeypatch)
    original = KeyboardInterrupt("original cancellation")

    def interrupt(opts):
        raise original

    def failed_retirement(*args, **kwargs):
        raise OSError("retirement unavailable")

    monkeypatch.setattr(pipeline, "run_audit_pipeline", interrupt)
    monkeypatch.setattr(metadata, "cancel_run", failed_retirement)
    with pytest.raises(KeyboardInterrupt) as caught:
        run_corpus._run_audit_on_target(target, [label], out_dir=out)
    assert caught.value is original
    assert original_process_run_lock(out / RUN_LOCK_NAME) is not None


def test_foreign_original_run_lock_refuses_before_metadata(tmp_path, monkeypatch):
    import core.audit.pipeline as pipeline
    from core.audit.run_lock import AuditRunLocked
    from core.audit.tests.test_run_lock import _spawn, _finish, _HOLDER_SCRIPT, _REPO_ROOT

    target, out, label = _case(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(pipeline, "run_audit_pipeline", lambda opts: calls.append(opts))
    holder = _spawn(_HOLDER_SCRIPT, str(out), str(_REPO_ROOT))
    try:
        with pytest.raises(AuditRunLocked):
            run_corpus._run_audit_on_target(target, [label], out_dir=out)
        assert calls == []
        assert load_run_metadata(out) is None
        assert not (out / "audit-run-config.json").exists()
        assert holder.poll() is None
    finally:
        _finish(holder)


@pytest.mark.parametrize("protected", [KeyboardInterrupt("retirement cancellation"),
                                      SystemExit(23)])
def test_protected_retirement_outranks_ordinary_pipeline_error(tmp_path, monkeypatch, protected):
    import core.audit.pipeline as pipeline
    import core.run.metadata as metadata

    target, out, label = _case(tmp_path, monkeypatch)
    ordinary = RuntimeError("ordinary pipeline failure")

    def fail_pipeline(opts):
        raise ordinary

    def protected_retirement(*args, **kwargs):
        raise protected

    monkeypatch.setattr(pipeline, "run_audit_pipeline", fail_pipeline)
    monkeypatch.setattr(metadata, "fail_run", protected_retirement)
    with pytest.raises(type(protected)) as caught:
        run_corpus._run_audit_on_target(target, [label], out_dir=out)
    assert caught.value is protected
    assert any(frame.name == "protected_retirement" for frame in caught.traceback)
    assert original_process_run_lock(out / RUN_LOCK_NAME) is not None
