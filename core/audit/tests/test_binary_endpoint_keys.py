"""Exact dictionary keys and original endpoint identity remain mandatory."""
from pathlib import Path
import sys
import types

import pytest

from core.audit import binary_endpoint_registry as original


@pytest.fixture
def registry_case():
    name = "core.audit._endpoint_keys_owned_test"
    module = types.ModuleType(name)
    endpoint = types.ModuleType(name + "_endpoint")
    source = Path(original.__file__).read_text()
    assert name not in sys.modules and endpoint.__name__ not in sys.modules
    sys.modules[name] = module
    sys.modules[endpoint.__name__] = endpoint
    try:
        exec(compile(source, original.__file__, "exec"), module.__dict__)
        endpoint.__dict__["REG"] = module
        exec(compile("def endpoint(): return 1\n"
                     "_ORIGINAL_BINARY_ENDPOINT_BINDINGS = REG.seal_endpoints(('endpoint',))\n",
                     "<owned-endpoint-keys-test>", "exec"), endpoint.__dict__)
        catalog = endpoint.__dict__["_ORIGINAL_BINARY_ENDPOINT_BINDINGS"]
        yield module, endpoint, catalog
    finally:
        sys.modules.pop(endpoint.__name__, None)
        sys.modules.pop(name, None)


def test_issued_endpoint_unchanged(registry_case):
    module, endpoint, catalog = registry_case
    assert module.binding_current(catalog, ("endpoint",)) is True
    assert module.get_original_endpoint(endpoint.__name__, "endpoint")[0][2] is endpoint.endpoint


def test_exact_key_subclass_refusal_without_hooks(registry_case):
    module, endpoint, catalog = registry_case
    calls = []
    class Key(str):
        def __hash__(self):
            calls.append("hash")
            return str.__hash__(self)
        def __eq__(self, other):
            calls.append("eq")
            return str.__eq__(self, other)
    endpoint.__dict__[Key("foreign_key")] = None
    calls.clear()
    assert module.binding_current(catalog, ("endpoint",)) is False
    with pytest.raises(ValueError, match="original_binary_endpoint_definition_changed"):
        module.get_original_endpoint(endpoint.__name__, "endpoint")
    assert calls == []


def test_default_and_code_currentness_refuse(registry_case):
    module, endpoint, catalog = registry_case
    function = endpoint.endpoint
    defaults, code = function.__defaults__, function.__code__
    try:
        function.__defaults__ = ()
        assert module.binding_current(catalog, ("endpoint",)) is False
        with pytest.raises(ValueError, match="original_binary_endpoint_definition_changed"):
            module.get_original_endpoint(endpoint.__name__, "endpoint")
        function.__defaults__ = defaults
        function.__code__ = (lambda: 2).__code__
        assert module.binding_current(catalog, ("endpoint",)) is False
    finally:
        function.__defaults__, function.__code__ = defaults, code
    assert module.binding_current(catalog, ("endpoint",)) is True

