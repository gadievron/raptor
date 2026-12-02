"""SOURCE controls using genuine original unit +actual SDKMock PRE path.

No observer/controller/Scope is manually inserted or a prepared state seeded.
The shared observer inherits the same consume method; genuine ordinary shared
producer live coverage still requires its separate original pipeline control.
"""
import pytest
from core.audit import knowledge_resume_auxiliary as auxiliary
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.knowledge_calls import observed_client
from core.llm.budget_errors import LLMCallAdmissionRefused
from core.audit.tests.test_native_runtime_reuse import actual_native, sdk_clients as sdk_clients


@pytest.mark.parametrize("replace", [False, True])
def test_actual_unit_prepared_observer_retains_factory_callback_and_no_credit_rearm(
        sdk_clients, monkeypatch, tmp_path, replace):
    with actual_native(sdk_clients, tmp_path) as (config, runtime, bundle):
        (config.target_path / "unit.py").write_text("def owned():\n    return 1\n")
        key = ("unit.py", "owned", 1)
        actual = auxiliary._OriginalAuxiliaryObservation.consume_prepared_attempt
        records = []
        def consume(observer):
            original_callback = observer.preparation
            assert observer.scope.preparation_validity is original_callback
            assert observer.scope.preparation_current() is True
            prepared = observer._prepared
            assert prepared is not None and prepared["consumed"] is False
            if replace:
                observer.scope.preparation_validity = lambda: True
                assert observer.scope.preparation_current() is False
                with pytest.raises(ValueError):
                    observer._current()
            value = actual(observer)
            records.append((observer, prepared, value))
            if replace:
                assert value is False and prepared["consumed"] is False
            else:
                assert value is True and prepared["consumed"] is True
            return value
        monkeypatch.setattr(auxiliary._OriginalAuxiliaryObservation, "consume_prepared_attempt", consume)
        def unit(gap):
            return observed_client(bundle.client, purpose="critic").generate("Owned actual original auxiliary PRE control", max_tokens=16)
        gap = {"file": "unit.py", "name": "owned", "line_start": 1, "line_end": 2}
        invoke = runtime.wrap_unit(unit)
        if replace:
            with pytest.raises(LLMCallAdmissionRefused):
                invoke(gap)
            assert bundle.state["requests"] == []
        else:
            assert invoke(gap) is not None
            assert len(bundle.state["requests"]) == 1
        assert len(records) == 1
        # Genuine initial consumed floor survives refusal; no manual cap seed.
        controller = hooks.original_controller(runtime)
        assert controller.state.floor(key)["calls"] >= 1
        assert runtime._calls[key] >= 1
