"""Pure lookup controls, not FULL admission or original custody qualification.

Extract the maintained predicate only. Do not import its runtime module,
activate a factory, install a FULL module or write sys.modules entries.
"""
import ast
import builtins
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "core/audit/knowledge_resume_runtime_hooks.py"
FULL_MODULE = "core.audit.full_member_requests"


def _predicate(loader=None):
    tree = ast.parse(SOURCE.read_text())
    function = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "_original_study_ownership_predicate")
    namespace = {"__package__": "core.audit"}
    if loader is not None:
        def owned_import(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "importlib" and level == 0:
                return SimpleNamespace(import_module=loader)
            return builtins.__import__(name, globals, locals, fromlist, level)
        namespace["__builtins__"] = dict(vars(builtins), __import__=owned_import)
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(SOURCE), "exec"), namespace)
    return namespace[function.name]


def test_core_uses_only_the_supplied_predicate_and_keeps_domain_current():
    imports, calls = [], []
    def forbidden(*args):
        imports.append(args)
        pytest.fail("CORE must not load optional FULL")
    value = object()
    runtime = SimpleNamespace(original_source_study_dispatch_current=
                              lambda *args: calls.append(args) or value)
    config = SimpleNamespace(_knowledge_checkpoint_policy="bc63-core-v1")
    controller = SimpleNamespace(_policy_domain="bc63-core-v1", config=config)
    current = _predicate(forbidden)(runtime, controller)
    requests, token = object(), object()
    assert current(requests, token) is value
    assert calls == [(requests, token)] and imports == []
    config._knowledge_checkpoint_policy = "full-v1"
    assert current(requests, token) is False
    assert calls == [(requests, token)] and imports == []


def test_full_absence_remains_a_real_import_error_without_installing_a_module():
    assert not (ROOT / "core/audit/full_member_requests.py").exists()
    assert FULL_MODULE not in sys.modules
    controller = SimpleNamespace(_policy_domain="full-v1")
    with pytest.raises(ModuleNotFoundError) as caught:
        _predicate()(object(), controller)
    assert caught.value.name == FULL_MODULE
    assert FULL_MODULE not in sys.modules


@pytest.mark.parametrize("config", [
    SimpleNamespace(),
    SimpleNamespace(_knowledge_checkpoint_policy=None),
    SimpleNamespace(_knowledge_checkpoint_policy=1),
    SimpleNamespace(_knowledge_checkpoint_policy="full-v1"),
])
def test_core_missing_or_changed_policy_refuses_before_delegate(config):
    def forbidden(*args):
        pytest.fail("invalid CORE policy must not import or delegate")
    runtime = SimpleNamespace(original_source_study_dispatch_current=forbidden)
    controller = SimpleNamespace(_policy_domain="bc63-core-v1", config=config)
    assert _predicate(forbidden)(runtime, controller)(object(), object()) is False


@pytest.mark.parametrize("module_path", [None, "owned-optional.py"])
def test_present_namespace_without_predicate_keeps_from_import_error(module_path):
    calls = []
    def load(name, package):
        calls.append((name, package))
        return SimpleNamespace(__name__=FULL_MODULE, __file__=module_path)
    with pytest.raises(ImportError) as caught:
        _predicate(load)(object(), SimpleNamespace(_policy_domain="full-v1"))
    assert calls == [(".full_member_requests", "core.audit")]
    assert type(caught.value) is ImportError
    assert caught.value.name == FULL_MODULE and caught.value.path == module_path
    assert "cannot import name 'full_source_requests_owned'" in str(caught.value)
    assert FULL_MODULE not in sys.modules


@pytest.mark.parametrize("error_type", [ImportError, AttributeError, KeyboardInterrupt, SystemExit])
def test_module_initialization_errors_propagate_without_export_translation(error_type):
    failure = error_type("owned initialization failure")
    def load(name, package):
        raise failure
    with pytest.raises(error_type) as caught:
        _predicate(load)(object(), SimpleNamespace(_policy_domain="full-v1"))
    assert caught.value is failure


def test_present_noncallable_export_still_fails_only_on_delegation():
    def load(name, package):
        return SimpleNamespace(full_source_requests_owned=None)
    controller = SimpleNamespace(
        _policy_domain="full-v1",
        config=SimpleNamespace(_knowledge_checkpoint_policy="full-v1"),
    )
    current = _predicate(load)(object(), controller)
    with pytest.raises(TypeError):
        current(object(), object())


@pytest.mark.parametrize("error_type", [
    None, OSError, ImportError, AttributeError, KeyboardInterrupt, SystemExit,
])
def test_full_lookup_delegates_the_selected_callable_and_propagates_its_error(error_type):
    calls = []
    failure = error_type("owned predicate refusal") if error_type else None
    value = object()
    def selected(runtime, requests):
        calls.append((runtime, requests))
        if failure is not None:
            raise failure
        return value
    def load(name, package):
        assert (name, package) == (".full_member_requests", "core.audit")
        return SimpleNamespace(full_source_requests_owned=selected)
    config = SimpleNamespace(_knowledge_checkpoint_policy="full-v1")
    controller = SimpleNamespace(_policy_domain="full-v1", config=config)
    runtime, requests = object(), object()
    current = _predicate(load)(runtime, controller)
    if error_type is not None:
        with pytest.raises(error_type) as caught:
            current(requests, object())
        assert caught.value is failure
    else:
        assert current(requests, object()) is value
    assert calls == [(runtime, requests)]
    for changed_policy in ("bc63-core-v1", None, 1):
        config._knowledge_checkpoint_policy = changed_policy
        assert current(requests, object()) is False
        assert calls == [(runtime, requests)]
    assert FULL_MODULE not in sys.modules


def test_unknown_domain_does_not_load_or_select_full():
    def forbidden(*args):
        pytest.fail("unknown policy must not load FULL")
    with pytest.raises(ValueError, match="resume_checkpoint_policy_domain_unavailable"):
        _predicate(forbidden)(object(), SimpleNamespace(_policy_domain="unknown"))
