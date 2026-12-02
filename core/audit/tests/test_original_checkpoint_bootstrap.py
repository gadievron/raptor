"""Unexecuted SOURCE controls for original run entry bootstrap ordering.

Real factory negative/AUTO paths below use its actual selector. Cleanup tests
are explicitly caller-mechanism fault isolation with a resource probe, NOT an
original Runtime, SDK, MAC, accounting, owner, or cold-CLI acceptance witness.
"""
from pathlib import Path
import pytest
from core.audit import orchestrator as orch
from core.audit import knowledge_resume_normal as normal
from core.audit import environment
from core.llm import concurrency


class StartupCut(RuntimeError):
    pass


def prepare_entry(monkeypatch, tmp_path):
    # Isolate this original caller boundary, not environment/signal policy.
    monkeypatch.setattr(orch, "_apply_profile_gates", lambda config: None)
    monkeypatch.setattr(orch, "_reset_shutdown_state", lambda: None)
    monkeypatch.setattr(orch, "install_sigterm_grace", lambda: None)
    monkeypatch.setattr(environment, "preflight_environment", lambda paths: None)
    monkeypatch.setattr(environment, "effective_tmp_dir", lambda: tmp_path)
    config = orch.OrchestratorConfig(target_path=Path(tmp_path), out_dir=tmp_path / "run")
    config.out_dir = None
    config.llm_budget_client = None
    config.llm_client = None
    config.max_seconds = 30
    return config


def test_required_actual_factory_without_sdk_refuses_before_cold_probe(monkeypatch, tmp_path):
    config = prepare_entry(monkeypatch, tmp_path)
    config._knowledge_checkpoint_requirement = "required"
    entered = []
    actual = normal.initialize_original_normal_runtime
    def factory(value, **kwargs):
        entered.append((value, kwargs["deadline_monotonic"]))
        return actual(value, **kwargs)
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", factory)
    probe = []
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", lambda: probe.append(True))
    with pytest.raises(ValueError):
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert len(entered) == 1 and entered[0][0] is config
    # Metadata's cooperative bound is distinct from the original run bound.
    assert entered[0][1] <= config.run_deadline_monotonic
    assert probe == []
    assert config._knowledge_resume_runtime is None


def test_auto_actual_no_sdk_legacy_disposition_visible_before_probe(monkeypatch, tmp_path):
    config = prepare_entry(monkeypatch, tmp_path)
    config._knowledge_checkpoint_requirement = "auto"
    sentinel = StartupCut("original cold-boundary stop")
    def probe():
        assert config._knowledge_resume_runtime is None
        assert "caller-managed" in config._knowledge_checkpoint_unavailable
        raise sentinel
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", probe)
    with pytest.raises(StartupCut) as observed:
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert observed.value is sentinel


@pytest.mark.parametrize("terminal", [StartupCut("startup"), KeyboardInterrupt("startup")])
def test_original_resource_registry_covers_early_startup_failure(monkeypatch, tmp_path, terminal):
    config = prepare_entry(monkeypatch, tmp_path)
    events = []
    class ResourceProbe:
        def close(self, reason):
            events.append(("closed", reason))
    resource = ResourceProbe()  # Cleanup mechanism only, never an owner.
    def factory(value, **kwargs):
        events.append(("factory", value))
        return resource
    def probe():
        events.append(("probe", None))
        raise terminal
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", factory)
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", probe)
    with pytest.raises(type(terminal)) as observed:
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert observed.value is terminal
    assert events == [("factory", config), ("probe", None), ("closed", "run_review_complete")]


def test_failed_original_resource_registration_closes_returned_resource(monkeypatch, tmp_path):
    from core.audit.review_resources import RunReviewResources
    config = prepare_entry(monkeypatch, tmp_path)
    terminal = KeyboardInterrupt("registration")
    closed = []
    class ResourceProbe:
        def close(self, reason):
            closed.append(reason)
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", lambda *a, **k: ResourceProbe())
    def refuse(self, callback):
        raise terminal
    monkeypatch.setattr(RunReviewResources, "register", refuse)
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", lambda: pytest.fail("probe invoked"))
    with pytest.raises(KeyboardInterrupt) as observed:
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert observed.value is terminal
    assert closed == ["resume_resource_registration_failed"]


def test_default_auto_no_sdk_none_run_deadline_reaches_original_probe(monkeypatch, tmp_path):
    import math
    import time
    config = prepare_entry(monkeypatch, tmp_path)
    config.max_seconds = None
    config.run_deadline_monotonic = None
    received = []
    actual = normal.initialize_original_normal_runtime
    helper_bounds = []
    actual_deadline = orch._checkpoint_metadata_deadline
    def deadline(value):
        before = time.monotonic()
        result = actual_deadline(value)
        after = time.monotonic()
        helper_bounds.append((before, after, result))
        return result
    monkeypatch.setattr(orch, "_checkpoint_metadata_deadline", deadline)
    def factory(value, **kwargs):
        received.append(kwargs["deadline_monotonic"])
        return actual(value, **kwargs)
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", factory)
    sentinel = StartupCut("default AUTO reached original probe")
    def probe():
        assert config.run_deadline_monotonic is None and config.max_seconds is None
        assert "caller-managed" in config._knowledge_checkpoint_unavailable
        raise sentinel
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", probe)
    with pytest.raises(StartupCut) as seen:
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert seen.value is sentinel
    assert len(received) == 1 and math.isfinite(received[0])
    assert len(helper_bounds) == 1
    before, after, result = helper_bounds[0]
    assert config.checkpoint_io_timeout_s == 30.0
    assert received == [result] and before + 30.0 <= result <= after + 30.0
    assert config.run_deadline_monotonic is None


def test_existing_expired_deadline_refuses_before_factory_or_probe(monkeypatch, tmp_path):
    import time
    config = prepare_entry(monkeypatch, tmp_path)
    config.max_seconds = None
    original = time.monotonic() - 1
    config.run_deadline_monotonic = original
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", lambda *a, **k: pytest.fail("expired factory invoked"))
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", lambda: pytest.fail("expired probe invoked"))
    with pytest.raises(ValueError):
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert config.run_deadline_monotonic == original


def test_finite_earlier_deadline_is_forwarded_exactly_without_extension(monkeypatch, tmp_path):
    import time
    config = prepare_entry(monkeypatch, tmp_path)
    config.max_seconds = None
    original = time.monotonic() + 3
    config.run_deadline_monotonic = original
    actual = normal.initialize_original_normal_runtime
    received = []
    def factory(value, **kwargs):
        received.append(kwargs["deadline_monotonic"])
        return actual(value, **kwargs)
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", factory)
    sentinel = StartupCut("finite original probe")
    def probe():
        raise sentinel
    monkeypatch.setattr(concurrency, "warm_claudecode_probe", probe)
    with pytest.raises(StartupCut) as seen:
        orch.run_orchestrator(config, lambda *_: pytest.fail("review invoked"))
    assert seen.value is sentinel and received == [original]
    assert config.run_deadline_monotonic == original
