"""Implicit Java inputs cannot borrow a disjoint literal local's value."""

import hashlib
import os
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_java")

from core.analysis import java_taint_freedom as helpers  # noqa: E402
from core.analysis.cfg_builder_java import _get_parser  # noqa: E402
from core.analysis.const_fold_java import TAINT_FREE  # noqa: E402


def _origin():
    actual = Path(helpers.__file__).resolve()
    assert actual == Path(__file__).resolve().parents[1] / "java_taint_freedom.py"
    expected = os.environ.get("ANALYSIS_JAVA_EXPECTED_SHA256")
    if expected is not None:
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == expected


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _index(body, parameters, result_type="String"):
    source = ("class Example { private " + result_type + " helper("
              + parameters + ") throws Exception { " + body + " } }")
    tree = _get_parser().parse(source.encode())
    assert not tree.root_node.has_error, "The regression must be valid source syntax"
    index = helpers._derive_tf_helpers(source)
    assert index.ok
    return index


@pytest.mark.parametrize("body,parameters,result_type", [
    ('{ String x = "local"; } '
     'for (String x : values) { return x; } return "fallback";',
     "Iterable<String> values", "String"),
    ('{ String x = "local"; } '
     'for (String x : values) { String result = x; return result; } '
     'return "fallback";', "String[] values", "String"),
    ('{ String x = "local"; } '
     'if (input instanceof String x) { return x; } return "fallback";',
     "Object input", "String"),
    ('{ String x = "local"; } '
     'try { throw input; } catch (RuntimeException x) { return x; }',
     "RuntimeException input", "Object"),
    ('{ String x = "local"; } '
     'try (AutoCloseable x = input) { return x; }',
     "AutoCloseable input", "Object"),
], ids=["iterable", "array-alias", "pattern", "catch", "resource"])
def test_implicit_input_does_not_inherit_disjoint_literal(body, parameters, result_type):
    index = _index(body, parameters, result_type)
    assert ("helper", 1) not in index.taint_free
    assert index.refused.get("return-not-taint-free") == 1


@pytest.mark.parametrize("body,parameters,members", [
    ('for (String x : values) { return "constant"; } return "fallback";',
     "Iterable<String> values", {"constant", "fallback"}),
    ('if (input instanceof String x) { return "constant"; } return "fallback";',
     "Object input", {"constant", "fallback"}),
    ('try { throw input; } catch (RuntimeException x) { return "constant"; }',
     "RuntimeException input", {"constant"}),
    ('try (AutoCloseable x = input) { return "constant"; }',
     "AutoCloseable input", {"constant"}),
    ('if (flag) { String x = "left"; return x; } '
     'else { String x = "right"; return x; }',
     "boolean flag", {"left", "right"}),
], ids=["unused-loop", "unused-pattern", "unused-catch", "unused-resource",
        "literal-union"])
def test_literal_returns_remain_available(body, parameters, members):
    index = _index(body, parameters)
    assert ("helper", 1) in index.taint_free
    assert index.str_members[("helper", 1)] == frozenset(members)


def test_original_resolver_withholds_implicit_input_but_keeps_literal_neighbor():
    source = '''class Example {
        private String helper(Iterable<String> values) {
            { String x = "local"; }
            for (String x : values) { return x; }
            return "fallback";
        }
        private String constant(Iterable<String> values) { return "fixed"; }
        void invoke(Iterable<String> values) { helper(values); constant(values); }
    }'''
    tree = _get_parser().parse(source.encode())
    assert not tree.root_node.has_error
    resolver = helpers.make_tf_helper_resolver(source, member_check=lambda members: True)
    assert resolver is not None
    calls = {}
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "method_invocation":
            name = node.child_by_field_name("name")
            calls[name.text.decode()] = node
        pending.extend(node.children)
    assert resolver(calls["helper"], None, 0) is None
    assert resolver(calls["constant"], None, 0) is TAINT_FREE


def test_optional_diagnostic_pin_absent_is_supported(monkeypatch):
    monkeypatch.delenv("ANALYSIS_JAVA_EXPECTED_SHA256", raising=False)
    _origin()


@pytest.mark.parametrize("pin", ["", "0" * 64])
def test_supplied_diagnostic_pin_must_match(monkeypatch, pin):
    monkeypatch.setenv("ANALYSIS_JAVA_EXPECTED_SHA256", pin)
    with pytest.raises(AssertionError):
        _origin()
