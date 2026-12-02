"""Namespace lookup uses real inventory spans and never picks collision winners."""
from __future__ import annotations

import pytest

from core.analysis.reachability import (
    InternalFunction, Verdict, callers_of, callees_of, entry_reachability,
    function_called, enclosing_function,
)
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph, extract_call_graph_cpp
from core.inventory.extractors import _ts_parser_for


def _inventory(tmp_path, source, language="cpp", filename="owned.cpp"):
    if _ts_parser_for(language) is None:
        pytest.skip("exact namespace grammar required")
    root = tmp_path / "target"
    root.mkdir()
    (root / filename).write_text(source)
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)


def _function(inv, qualified):
    fr, = inv["files"]
    item, = [i for i in fr["items"] if i.get("qualified_name") == qualified]
    return InternalFunction(fr["path"], item["name"], item["line_start"],
                            definition_id=item["definition_id"])


def test_same_line_sibling_calls_bind_only_their_actual_namespace(tmp_path):
    inv = _inventory(tmp_path, "namespace A { void f() {} void g() { f(); } } "
                     "namespace B { void f() {} void g() { f(); } }")
    a, b = _function(inv, "A.f"), _function(inv, "B.f")
    ag, bg = _function(inv, "A.g"), _function(inv, "B.g")
    assert a != b and a.line == b.line
    assert callees_of(inv, ag).definitive == (a,)
    assert callees_of(inv, bg).definitive == (b,)
    assert callers_of(inv, a).definitive == (ag,)
    assert callers_of(inv, b).definitive == (bg,)
    assert function_called(inv, "A.f").verdict == Verdict.CALLED
    assert function_called(inv, "B.f").verdict == Verdict.CALLED
    # A legacy same-line identity must not silently select either physical f.
    assert callers_of(inv, InternalFunction(a.file_path, "f", 1)).definitive == ()
    assert enclosing_function(inv, a.file_path, 1) is None


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_reopened_collision_has_no_definitive_winner(tmp_path, reverse):
    pieces = ["namespace A { void f() {} }", "namespace A { void f() {} void g(){ f(); } }"]
    if reverse:
        pieces.reverse()
    inv = _inventory(tmp_path, "\n".join(pieces))
    g = _function(inv, "A.g")
    result = callees_of(inv, g)
    assert result.definitive == ()
    assert result.uncertain
    assert function_called(inv, "A.f").verdict == Verdict.UNCERTAIN
    assert entry_reachability(inv, g) != "no_path_from_entry"


def test_relative_qualification_does_not_bind_global_sibling(tmp_path):
    inv = _inventory(tmp_path, "namespace B { void f(){} } namespace A { namespace B { void f(){} } "
                     "void g(){ B::f(); } }")
    assert callees_of(inv, _function(inv, "A.g")).definitive == (_function(inv, "A.B.f"),)
    assert function_called(inv, "B.f").verdict != Verdict.CALLED


def test_absolute_qualification_binds_global_namespace(tmp_path):
    inv = _inventory(tmp_path, "namespace B { void f(){} } namespace A { namespace B { void f(){} } "
                     "void g(){ ::B::f(); } }")
    assert callees_of(inv, _function(inv, "A.g")).definitive == (_function(inv, "B.f"),)


def test_local_alias_cannot_leak_to_sibling_namespace(tmp_path):
    inv = _inventory(tmp_path, "namespace X { void f(){} } namespace Y { void f(){} } "
                     "namespace A { namespace Z = X; void g(){ Z::f(); } } "
                     "namespace B { namespace Z = Y; void g(){ Z::f(); } }")
    assert callees_of(inv, _function(inv, "A.g")).definitive == ()
    assert callees_of(inv, _function(inv, "B.g")).definitive == ()
    assert function_called(inv, "X.f").verdict == Verdict.UNCERTAIN


def test_graph_roundtrip_preserves_physical_call_ownership():
    graph = extract_call_graph_cpp("namespace A { void f(){} void g(){ f(); } }")
    data = graph.to_dict()
    assert data["symbol_schema"] == 2
    assert data["calls"][0]["caller_definition_id"]
    assert FileCallGraph.from_dict(data).to_dict() == data


def test_legacy_namespace_graph_cannot_establish_absence_or_choose_package():
    inv = {"files": [{"path": "owned.cpp", "language": "cpp", "items": [
        {"kind": "function", "name": "f", "line_start": 1, "line_end": 1}],
        "call_graph": {"package_name": "A", "imports": {},
                       "calls": [{"line": 1, "chain": ["f"], "caller": "f"}]}}]}
    assert function_called(inv, "A.f").verdict == Verdict.UNCERTAIN
    assert entry_reachability(inv, InternalFunction("owned.cpp", "f", 1)) != "no_path_from_entry"


def test_function_pointer_parameter_shadows_namespace_function(tmp_path):
    inv = _inventory(tmp_path, "void f(){} void g(void (*f)()){ f(); }")
    result = callees_of(inv, _function(inv, "g"))
    assert result.definitive == ()
    assert result.uncertain
    assert function_called(inv, "owned.f").verdict == Verdict.UNCERTAIN


def test_bound_inner_namespace_head_does_not_fall_outward(tmp_path):
    inv = _inventory(tmp_path, "namespace B { void f(){} } namespace A { namespace B {} void g(){ B::f(); } }")
    assert callees_of(inv, _function(inv, "A.g")).definitive == ()
    assert function_called(inv, "B.f").verdict == Verdict.UNCERTAIN


def test_php_variable_callable_preserves_unknown_dispatch(tmp_path):
    inv = _inventory(tmp_path, "<?php namespace A; function f(){} function g($fn){ $fn(); }", "php", "owned.php")
    assert function_called(inv, "A.f").verdict == Verdict.UNCERTAIN
    assert entry_reachability(inv, _function(inv, "A.f")) == "uncertain"
    assert inv["files"][0]["call_graph"]["lookup_complete"] is False


def test_php_case_insensitive_call_preserves_source_identity(tmp_path):
    inv = _inventory(tmp_path, "<?php namespace A; function F(){} function g(){ f(); }", "php", "owned.php")
    assert callees_of(inv, _function(inv, "A.g")).definitive == (_function(inv, "A.F"),)
    assert function_called(inv, "A.F").verdict == Verdict.CALLED
    assert function_called(inv, "a.f").verdict == Verdict.CALLED


def test_nested_calls_sharing_start_byte_do_not_hide_unrepresented_dispatch():
    graph = extract_call_graph_cpp("void f(){} void (*make())(){ return f; } void g(){ make()(); }")
    data = graph.to_dict()
    assert data["lookup_complete"] is False
    assert any(r["reason"] == "unrepresented_call" for r in data["excluded_regions"])
    inv = {"files": [{"path": "owned.cpp", "language": "cpp", "call_graph": data}]}
    assert function_called(inv, "A.hidden").verdict == Verdict.UNCERTAIN


def test_inner_type_construction_cannot_bind_outer_function(tmp_path):
    inv = _inventory(tmp_path, "void F(){} namespace A { class F {}; void g(){ F(); } }")
    assert callees_of(inv, _function(inv, "A.g")).definitive == ()
    assert function_called(inv, "owned.F").verdict == Verdict.UNCERTAIN


def test_audit_classification_uses_physical_namespace_and_refuses_legacy_collision(tmp_path):
    from core.analysis.reach_audit import classify_reachability
    inv = _inventory(tmp_path, "namespace A { void f(){} void g(){ f(); } } namespace B { void f(){} }")
    assert classify_reachability(inv, "owned.cpp", "f", 1, "owned") == "uncertain"


def test_virtual_implicit_receiver_is_not_a_definitive_lexical_call(tmp_path):
    inv = _inventory(tmp_path, "class C { virtual void f(){} void g(){ f(); } };")
    assert callees_of(inv, _function(inv, "C.g")).definitive == ()
    assert function_called(inv, "C.f").verdict == Verdict.UNCERTAIN


def test_private_csharp_method_has_actual_framework_entry_path(tmp_path):
    from core.analysis.reach_audit import classify_reachability
    from core.analysis.reachability import shortest_path
    source = ('[ApiController] class C : ControllerBase {\n'
              '[HttpGet] public void Entry(){ Helper(); }\n'
              'private void Helper(){}\n}')
    inv = _inventory(tmp_path, source, 'csharp', 'owned.cs')
    entry, helper = _function(inv, 'C.Entry'), _function(inv, 'C.Helper')
    assert shortest_path(inv, entry, helper) == (entry, helper)
    assert entry_reachability(inv, helper) == 'reachable'
    assert classify_reachability(inv, 'owned.cs', 'Helper', helper.line, 'owned') == 'reachable'


def test_comment_separated_virtual_modifier_cannot_gain_direct_edge(tmp_path):
    inv = _inventory(tmp_path, "class C { virtual/*owned*/void f(){} void g(){ f(); } };")
    assert callees_of(inv, _function(inv, "C.g")).definitive == ()
    assert function_called(inv, "C.f").verdict == Verdict.UNCERTAIN
