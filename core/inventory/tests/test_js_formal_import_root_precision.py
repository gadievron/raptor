"""Formal value bindings do not prove JavaScript imported callee identity."""
import pytest
from core.inventory.call_graph import FileCallGraph, extract_call_graph_javascript
from core.inventory.extractors import extract_items
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

pytest.importorskip("tree_sitter_javascript")
TARGET = reach.ExternalFunction("dep.run")


@pytest.fixture(autouse=True)
def _owned_indexes():
    with isolated_reachability_caches():
        yield


def _inventory(source, language="javascript"):
    if language != "javascript":
        pytest.importorskip("tree_sitter_typescript")
    path = "sample.js" if language == "javascript" else "sample.tsx" if language == "tsx" else "sample.ts"
    graph = extract_call_graph_javascript(source, language)
    items = [item.to_dict() for item in extract_items(path, language, source)]
    assert items
    return graph, {"files": [{"path": path, "language": language, "items": items, "call_graph": graph.to_dict()}]}


def _caller(inventory, name="caller"):
    record = inventory["files"][0]
    item = next(item for item in record["items"] if item.get("kind") == "function" and item["name"] == name)
    return reach.InternalFunction(record["path"], name, item["line_start"])


def _unknown(inventory, caller_name="caller", observed="run"):
    result = reach.function_called(inventory, TARGET.qualified_name)
    assert result.verdict is reach.Verdict.UNCERTAIN
    assert result.evidence == () and result.uncertain_reasons
    caller = _caller(inventory, caller_name)
    callers = reach.callers_of(inventory, TARGET)
    assert callers.definitive == () and caller in callers.uncertain
    callees = reach.callees_of(inventory, caller)
    assert TARGET not in callees.definitive and observed in callees.uncertain
    if "." not in observed:
        assert callees.has_method_dispatch is False
    assert reach.call_lines_of(inventory, caller, TARGET) == ()


@pytest.mark.parametrize("parameter", ["run", "run = fallback", "...run", "{run}", "[run]"])
def test_formal_binding_cannot_borrow_named_import_identity(parameter):
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(" + parameter + ") { run(); }\n")
    assert graph.imports == {"run": "dep.run"}
    assert [(call.chain, call.caller, call.line, call.receiver_unbound) for call in graph.calls] == [(["run"], "caller", 2, True)]
    assert graph.indirection == set()
    _unknown(inv)
    restored = FileCallGraph.from_dict(graph.to_dict())
    assert restored.calls[0].receiver_unbound is True
    assert restored.calls[0].chain == ["run"]


@pytest.mark.parametrize("declaration", ["function caller(dep)", "async function caller(dep)", "function* caller(dep)"])
def test_formal_namespace_receiver_cannot_borrow_module_alias(declaration):
    graph, inv = _inventory("import * as dep from 'dep';\n" + declaration + " { dep.run(); }\n")
    assert [(call.chain, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], True)]
    assert graph.imports == {"dep": "dep"}
    _unknown(inv, observed="dep.run")


def test_formal_negative_is_independent_of_module_import_visit_order():
    graph, inv = _inventory("function caller(run) { run(); }\nimport {run} from 'dep';\n")
    assert graph.calls[0].receiver_unbound is True
    assert graph.calls[0].line == 1
    _unknown(inv)


def test_parameter_scope_ends_before_unshadowed_sibling():
    graph, inv = _inventory("import {run} from 'dep';\nfunction shadowed(run) { run(); }\nfunction direct() { run(); }\n")
    assert [call.receiver_unbound for call in graph.calls] == [True, False]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == (("sample.js", 3),)
    direct, shadowed = _caller(inv, "direct"), _caller(inv, "shadowed")
    callers = reach.callers_of(inv, TARGET)
    assert callers.definitive == (direct,) and shadowed in callers.uncertain
    assert reach.call_lines_of(inv, direct, TARGET) == (3,)
    assert reach.call_lines_of(inv, shadowed, TARGET) == ()


@pytest.mark.parametrize("parameter", ["value", "value = run()", "{run: local}", "{value: local}"])
def test_unshadowed_import_and_default_expression_remain_positive(parameter):
    expression = "" if parameter == "value = run()" else "run();"
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(" + parameter + ") { " + expression + " }\n")
    calls = [call for call in graph.calls if call.chain == ["run"]]
    assert len(calls) == 1 and calls[0].receiver_unbound is False
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.js", 2),)
    caller = _caller(inv)
    assert reach.callers_of(inv, TARGET).definitive == (caller,)
    assert reach.call_lines_of(inv, caller, TARGET) == (2,)


@pytest.mark.parametrize("parameters", ["run = run()", "value = run(), run"])
def test_parameter_default_environment_never_reveals_shadowed_import(parameters):
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(" + parameters + ") {}\n")
    assert [(call.chain, call.receiver_unbound) for call in graph.calls] == [(["run"], True)]
    _unknown(inv)


@pytest.mark.parametrize("nested", ["function nested() { run(); }", "const lazy = () => run();"])
def test_nested_closure_retains_outer_formal_binding_negative(nested):
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(run) { " + nested + " }\n")
    assert graph.calls[0].chain == ["run"] and graph.calls[0].receiver_unbound is True
    caller_name = "nested" if nested.startswith("function") else "caller"
    assert graph.calls[0].caller == caller_name
    _unknown(inv, caller_name)


def test_single_identifier_arrow_parameter_keeps_raw_anonymous_owner_contract():
    graph, inv = _inventory("import {run} from 'dep';\nconst callback = run => run();\n")
    assert [(call.chain, call.caller, call.receiver_unbound) for call in graph.calls] == [(["run"], None, True)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    assert reach.callers_of(inv, TARGET).definitive == ()


@pytest.mark.parametrize("language", ["typescript", "tsx"])
def test_typed_formal_value_binding_has_same_negative_contract(language):
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(run: () => void) { run(); }\n", language)
    assert [(call.chain, call.receiver_unbound) for call in graph.calls] == [(["run"], True)]
    _unknown(inv)


def test_bare_formal_does_not_promote_same_file_function_of_same_name():
    graph, inv = _inventory("function run() {}\nfunction caller(run) { run(); }\n")
    assert graph.calls[0].receiver_unbound is True
    result = reach.function_called(inv, "sample.run")
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    target, caller = _caller(inv, "run"), _caller(inv)
    assert reach.callers_of(inv, target).definitive == ()
    assert caller in reach.callers_of(inv, target).uncertain
    assert reach.call_lines_of(inv, caller, target) == ()
    assert "run" in reach.callees_of(inv, caller).uncertain


def test_negative_formal_fact_disables_legacy_persisted_import_index(monkeypatch):
    _, inv = _inventory("import {run} from 'dep';\nfunction caller(run) { run(); }\n")
    loaded = []
    def forbidden(_inventory):
        raise AssertionError("old source-only fingerprint cannot prove formal import binding")
    def disabled_only(fingerprint):
        loaded.append(fingerprint)
        assert fingerprint is None
        return None
    monkeypatch.setattr(reach._reach_cache, "compute_fingerprint", forbidden)
    monkeypatch.setattr(reach._reach_cache, "load_index", disabled_only)
    _unknown(inv)
    assert loaded == [None]


def test_incomplete_bounded_formal_scan_does_not_promote_imported_root():
    parameters = ",".join("value" + str(index) for index in range(2001))
    graph, inv = _inventory("import * as dep from 'dep';\nfunction caller(" + parameters + ") { dep.run(); }\n")
    assert graph.calls[0].receiver_unbound is True
    assert graph.indirection == set()
    _unknown(inv, observed="dep.run")


def test_formal_scan_does_not_change_this_class_receiver_identity():
    graph, inv = _inventory("import {run} from 'dep';\nclass C {\n  method(value: string) { this.helper(); }\n  helper() { run(); }\n}\n", "typescript")
    self_call = next(call for call in graph.calls if call.chain == ["this", "helper"])
    assert self_call.receiver_class == "C" and self_call.receiver_unbound is False
    assert reach.function_called(inv, "sample.C.helper").verdict is reach.Verdict.CALLED
    imported_call = next(call for call in graph.calls if call.chain == ["run"])
    assert imported_call.receiver_unbound is False
    assert reach.function_called(inv, "dep.run").verdict is reach.Verdict.CALLED


def test_typed_parameter_receiver_hint_is_retained_for_class_dispatch():
    graph, inv = _inventory("class Handler { handle() {} }\nfunction caller(receiver: Handler) { receiver.handle(); }\n", "typescript")
    call = graph.calls[0]
    assert call.chain == ["receiver", "handle"]
    assert call.receiver_type == "Handler" and call.receiver_unbound is True
    target = _caller(inv, "handle")
    caller = _caller(inv)
    assert caller in reach.callers_of(inv, target).all_callers
    assert reach.callees_of(inv, caller).has_method_dispatch is True


def test_overlong_formal_name_is_incomplete_not_a_global_binding_proof():
    parameter = "value" * 820
    graph, inv = _inventory("import * as dep from 'dep';\nfunction caller(" + parameter + ") { dep.run(); }\n")
    assert graph.calls[0].receiver_unbound is True
    assert graph.indirection == set()
    _unknown(inv, observed="dep.run")



def _header_inventory(source, language="javascript"):
    if language != "javascript":
        pytest.importorskip("tree_sitter_typescript")
    path = "sample.js" if language == "javascript" else "sample.ts"
    graph = extract_call_graph_javascript(source, language)
    items = [item.to_dict() for item in extract_items(path, language, source)]
    # Computed methods may have no representable named function item. Do not
    # manufacture one merely to prove an eager enclosing call observation.
    return graph, {"files": [{"path": path, "language": language, "items": items, "call_graph": graph.to_dict()}]}


@pytest.mark.parametrize("container", ["class C { [dep.run()](dep) {} }", "const object = { [dep.run()](dep) {} };"])
def test_own_method_formal_is_not_active_in_eager_computed_name(container):
    graph, inv = _header_inventory("import * as dep from 'dep';\n" + container + "\n")
    assert [(call.chain, call.caller, call.line, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], None, 2, False)]
    assert graph.imports == {"dep": "dep"}
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == (("sample.js", 2),)


def test_computed_name_uses_outer_but_parameter_default_and_body_use_own_frame():
    graph, inv = _header_inventory("import * as dep from 'dep';\nclass C {\n  [dep.run()](dep = dep.run()) {\n    dep.run();\n  }\n}\n")
    assert [(call.chain, call.line, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], 3, False), (["dep", "run"], 3, True), (["dep", "run"], 4, True)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == (("sample.js", 3),)
    assert result.uncertain_reasons  # The body/default have not gained import proof.


def test_computed_name_inside_named_outer_retains_real_enclosing_import_caller():
    graph, inv = _inventory("import * as dep from 'dep';\nfunction outer(value) {\n  class C {\n    [dep.run()](dep) {}\n  }\n}\n")
    assert [(call.chain, call.caller, call.line, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], "outer", 4, False)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.js", 4),)
    outer = _caller(inv, "outer")
    assert outer.line == 2
    assert reach.callers_of(inv, TARGET).definitive == (outer,)
    assert TARGET in reach.callees_of(inv, outer).definitive
    assert reach.call_lines_of(inv, outer, TARGET) == (4,)


def test_outer_formal_still_owns_computed_name_when_inner_own_frame_is_absent():
    graph, inv = _inventory("import * as dep from 'dep';\nfunction outer(dep) {\n  class C {\n    [dep.run()](value) {}\n  }\n}\n")
    assert [(call.chain, call.caller, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], "outer", True)]
    _unknown(inv, "outer", "dep.run")


def test_parameter_decorator_uses_enclosing_environment_before_own_formal():
    graph, inv = _header_inventory("import * as dep from 'dep';\nclass C {\n  method(@dep.run() dep: unknown) {}\n}\n", "typescript")
    assert [(call.chain, call.line, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], 3, False)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.ts", 3),)
    # Raw named-owner attribution is inherited; this correction claims only
    # lexical import-root ownership, not new decorator caller semantics.


def test_parameter_decorator_keeps_genuinely_outer_formal_negative():
    graph, inv = _header_inventory("import * as dep from 'dep';\nfunction outer(dep: unknown) {\n  class C {\n    method(@dep.run() value: unknown) {}\n  }\n}\n", "typescript")
    assert [(call.chain, call.line, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], 4, True)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    assert reach.callers_of(inv, TARGET).definitive == ()


def test_method_decorator_remains_enclosing_not_own_parameter_scope():
    graph, inv = _header_inventory("import * as dep from 'dep';\nclass C {\n  @dep.run()\n  method(dep: unknown) {}\n}\n", "typescript")
    assert [(call.chain, call.line, call.receiver_unbound) for call in graph.calls] == [(["dep", "run"], 3, False)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.ts", 3),)



@pytest.mark.parametrize("language", ["javascript", "typescript"])
@pytest.mark.parametrize("parameter", [r"r\u0075n", r"\u0072un", r"\u{72}un"])
def test_escaped_formal_identifier_is_incomplete_not_unshadowed(parameter, language):
    annotation = "" if language == "javascript" else ": () => void"
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(" + parameter + annotation + ") { run(); }\n", language)
    assert [(call.chain, call.caller, call.line, call.receiver_unbound) for call in graph.calls] == [(["run"], "caller", 2, True)]
    assert graph.indirection == set()
    _unknown(inv)
    assert FileCallGraph.from_dict(graph.to_dict()).calls[0].receiver_unbound is True


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_literal_unicode_binding_keeps_its_literal_identity(language):
    annotation = "" if language == "javascript" else ": () => void"
    graph, inv = _inventory("import {café} from 'dep';\nfunction caller(café" + annotation + ") { café(); }\n", language)
    assert [(call.chain, call.receiver_unbound) for call in graph.calls] == [(["café"], True)]
    target = reach.ExternalFunction("dep.café")
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    caller = _caller(inv)
    assert reach.callers_of(inv, target).definitive == ()
    assert caller in reach.callers_of(inv, target).uncertain
    assert "café" in reach.callees_of(inv, caller).uncertain
    assert reach.call_lines_of(inv, caller, target) == ()


@pytest.mark.parametrize("parameter", ["café", r"value = 'r\u0075n'", r"{'r\u0075n': local}"])
def test_literal_unicode_and_escaped_nonbinding_strings_do_not_poison_imports(parameter):
    graph, inv = _inventory("import {run} from 'dep';\nfunction caller(" + parameter + ") { run(); }\n")
    assert [(call.chain, call.receiver_unbound) for call in graph.calls] == [(["run"], False)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.js", 2),)
    assert reach.callers_of(inv, TARGET).definitive == (_caller(inv),)


@pytest.mark.parametrize("alias", ["callback", "café"])
@pytest.mark.parametrize("after", [False, True])
def test_shadowed_named_alias_keeps_candidate_symbol_uncertain(alias, after):
    imported = "import {run as " + alias + "} from 'dep';\n"
    function = "function caller(" + alias + ") { " + alias + "(); }\n"
    source = function + imported if after else imported + function
    graph, inv = _inventory(source)
    assert graph.imports == {alias: "dep.run"}
    assert [(call.chain, call.caller, call.line, call.receiver_unbound) for call in graph.calls] == [([alias], "caller", 1 if after else 2, True)]
    _unknown(inv, observed=alias)
    assert reach._unbound_import_tails(inv["files"][0]) == {alias, "run"}


def test_alias_uncertainty_does_not_erase_genuine_sibling_invocation():
    graph, inv = _inventory("import {run as callback} from 'dep';\nfunction shadowed(callback) { callback(); }\nfunction direct() { callback(); }\n")
    assert [call.receiver_unbound for call in graph.calls] == [True, False]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.js", 3),)
    direct, shadowed = _caller(inv, "direct"), _caller(inv, "shadowed")
    callers = reach.callers_of(inv, TARGET)
    assert callers.definitive == (direct,) and shadowed in callers.uncertain
    assert reach.call_lines_of(inv, direct, TARGET) == (3,)
    assert reach.call_lines_of(inv, shadowed, TARGET) == ()
    assert "callback" in reach.callees_of(inv, shadowed).uncertain


def test_deep_selector_uses_observed_tail_not_bare_alias_candidate():
    graph, inv = _inventory("import * as api from 'dep';\nfunction caller(api) { api.deep.run(); }\n")
    assert graph.calls[0].chain == ["api", "deep", "run"] and graph.calls[0].receiver_unbound is True
    assert reach._unbound_import_tails(inv["files"][0]) == {"run"}
    target = reach.ExternalFunction("dep.deep.run")
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    caller = _caller(inv)
    assert reach.callers_of(inv, target).definitive == ()
    assert caller in reach.callers_of(inv, target).uncertain
    assert "api.deep.run" in reach.callees_of(inv, caller).uncertain
    assert reach.call_lines_of(inv, caller, target) == ()


def test_module_scope_named_alias_stays_positive():
    graph, inv = _header_inventory("import {run as callback} from 'dep';\ncallback();\n")
    assert [(call.chain, call.caller, call.receiver_unbound) for call in graph.calls] == [(["callback"], None, False)]
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.js", 2),)
    assert reach.callers_of(inv, TARGET).definitive == ()  # No invented named owner.


def test_default_import_module_record_does_not_invent_default_symbol():
    graph, inv = _inventory("import callback from 'dep';\nfunction caller(callback) { callback(); }\n")
    assert graph.imports == {"callback": "dep"}
    assert graph.calls[0].receiver_unbound is True
    assert reach._unbound_import_tails(inv["files"][0]) == {"callback"}
    callees = reach.callees_of(inv, _caller(inv))
    assert callees.definitive == () and "callback" in callees.uncertain
    # The original map has no named-vs-default export proof: no .default guess.


def test_alias_candidate_tail_validation_is_bounded_and_never_promotes_edges():
    _, inv = _inventory("import {run as callback} from 'dep';\nfunction caller(callback) { callback(); }\n")
    record = inv["files"][0]
    original = record["call_graph"]["imports"]
    for malformed in (None, [], {"callback": None}, {"callback": 7}, {"callback": []}, {"callback": ""}, {"callback": "dep."}, {"callback": "dep." + "x" * 5000}):
        record["call_graph"]["imports"] = malformed
        assert reach._unbound_import_tails(record) == {"callback"}
    record["call_graph"]["imports"] = {"callback": "module" * 1000 + ".run"}
    assert reach._unbound_import_tails(record) == {"callback", "run"}
    record["call_graph"]["imports"] = original
    _unknown(inv, observed="callback")
    # Malformed-map checks above concern only this bounded candidate-tail
    # helper; they do not qualify arbitrary corrupt inventories as valid input.



@pytest.mark.parametrize("language", ["javascript", "typescript"])
@pytest.mark.parametrize("length", [4095, 4096, 5000])
def test_valid_long_export_alias_remains_unknown_in_actual_consumer_apis(length, language):
    exported = "x" * length
    annotation = "" if language == "javascript" else ": () => void"
    graph, inv = _inventory("import {" + exported + " as callback} from 'dep';\nfunction caller(callback" + annotation + ") { callback(); }\n", language)
    target = reach.ExternalFunction("dep." + exported)
    assert graph.imports == {"callback": target.qualified_name}
    assert [(call.chain, call.caller, call.line, call.receiver_unbound) for call in graph.calls] == [(["callback"], "caller", 2, True)]
    # The original import inverse index retains this legitimate symbol even
    # when the bounded normal uncertainty-tail set cannot retain its suffix.
    inverse = reach._get_function_called_index(inv)
    assert inverse.files_by_token.get(exported) == (0,)
    stored_tails = reach._unbound_import_tails(inv["files"][0])
    assert (exported in stored_tails) is (length < 4096)
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    assert result.uncertain_reasons
    caller = _caller(inv)
    callers = reach.callers_of(inv, target)
    assert callers.definitive == () and caller in callers.uncertain
    callees = reach.callees_of(inv, caller)
    assert target not in callees.definitive and "callback" in callees.uncertain
    assert callees.has_method_dispatch is False
    assert reach.call_lines_of(inv, caller, target) == ()


def test_long_alias_query_preserves_genuine_sibling_positive_and_unknown_owner():
    exported = "x" * 5000
    graph, inv = _inventory("import {" + exported + " as callback} from 'dep';\nfunction shadowed(callback) { callback(); }\nfunction direct() { callback(); }\n")
    target = reach.ExternalFunction("dep." + exported)
    assert [call.receiver_unbound for call in graph.calls] == [True, False]
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.CALLED and result.evidence == (("sample.js", 3),)
    assert result.uncertain_reasons
    direct, shadowed = _caller(inv, "direct"), _caller(inv, "shadowed")
    callers = reach.callers_of(inv, target)
    assert callers.definitive == (direct,) and shadowed in callers.uncertain
    assert target in reach.callees_of(inv, direct).definitive
    assert target not in reach.callees_of(inv, shadowed).definitive
    assert "callback" in reach.callees_of(inv, shadowed).uncertain
    assert reach.call_lines_of(inv, direct, target) == (3,)
    assert reach.call_lines_of(inv, shadowed, target) == ()


def test_long_alias_uncertainty_reaches_source_backed_internal_target_too():
    exported = "x" * 5000
    _, inv = _inventory("import {" + exported + " as callback} from 'dep';\nfunction caller(callback) { callback(); }\n")
    source = "export function " + exported + "() {}\n"
    definitions = [item.to_dict() for item in extract_items("dep.js", "javascript", source)]
    assert any(item["name"] == exported and item["line_start"] == 1 for item in definitions)
    inv["files"].append({"path": "dep.js", "language": "javascript", "items": definitions,
                         "call_graph": extract_call_graph_javascript(source).to_dict()})
    target = reach.InternalFunction("dep.js", exported, 1)
    caller = _caller(inv)
    callers = reach.callers_of(inv, target)
    assert callers.definitive == () and caller in callers.uncertain
    assert reach.call_lines_of(inv, caller, target) == ()
    assert target not in reach.callees_of(inv, caller).definitive
    assert "callback" in reach.callees_of(inv, caller).uncertain


def test_long_alias_query_requires_whole_component_not_partial_tail():
    exported = "x" * 5000
    _, inv = _inventory("import {" + exported + " as callback} from 'dep';\nfunction caller(callback) { callback(); }\n")
    record = inv["files"][0]
    assert reach._js_unbound_alias_could_have_tail(record, exported) is True
    inverse = reach._get_function_called_index(inv)
    for partial in (exported[1:], "y" + exported[1:]):
        assert len(partial) >= 4096
        assert reach._js_unbound_alias_could_have_tail(record, partial) is False
        assert inverse.files_by_token.get(partial, ()) == ()
        # No partial spelling is promoted into a real call edge. This is not a
        # runtime points-to/suppression-grade claim about arbitrary values.
        result = reach.function_called(inv, "dep." + partial)
        assert result.verdict is not reach.Verdict.CALLED and result.evidence == ()
        assert reach.callers_of(inv, reach.ExternalFunction("dep." + partial)).definitive == ()
