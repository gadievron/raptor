"""Only inert grouped lexical callees gain original JS/TS call observations."""
import pytest
from core.inventory import call_graph as producer
from core.inventory.extractors import extract_items
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def _indexes():
    with isolated_reachability_caches():
        yield


def _inventory(source, language="javascript"):
    module = producer._import_grammar("tree_sitter_javascript" if language == "javascript"
                                      else "tree_sitter_typescript")
    assert module is not None, "authentic retained grammar required; unavailable not a pass"
    language_fn = module.language if language == "javascript" else module.language_typescript
    tree = producer._get_ts_parser(language_fn).parse(source.encode("utf-8"))
    assert not tree.root_node.has_error, "original raw source fixture must genuinely parse"
    graph = producer.extract_call_graph_javascript(source, language, _tree=tree)
    path = "sample.js" if language == "javascript" else "sample.ts"
    items = [item.to_dict() for item in extract_items(path, language, source)]
    assert items
    return graph, {"files": [{"path": path, "language": language,
                              "items": items, "call_graph": graph.to_dict()}]}


def _function(inv, name):
    record = inv["files"][0]
    row, = [item for item in record["items"] if item.get("kind") == "function"
            and item.get("name") == name]
    return reach.InternalFunction(record["path"], name, row["line_start"])


def _known(inv, target, line):
    caller = _function(inv, "caller")
    result = reach.function_called(inv, "dep.send")
    assert result.verdict is reach.Verdict.CALLED
    assert result.evidence == ((inv["files"][0]["path"], line),)
    assert reach.callers_of(inv, target).definitive == (caller,)
    assert target in reach.callees_of(inv, caller).definitive
    assert reach.call_lines_of(inv, caller, target) == (line,)


@pytest.mark.parametrize("language", ["javascript", "typescript"])
@pytest.mark.parametrize("callee,chain,imports", [
    ("(send)", ["send"], "import {send} from 'dep';"),
    ("((send))", ["send"], "import {send} from 'dep';"),
    ("(callback)", ["callback"], "import {send as callback} from 'dep';"),
    ("(api.send)", ["api", "send"], "import * as api from 'dep';"),
    ("((/*group*/ api /*selector*/ .send /*tail*/))", ["api", "send"],
     "import * as api from 'dep';"),
])
def test_original_imported_name_and_member_routes_survive_inert_grouping(language, callee, chain, imports):
    source = imports + "\nfunction caller(value) {\n  " + callee + "(value);\n}\n"
    graph, inv = _inventory(source, language)
    call, = graph.calls
    assert call.chain == chain and call.caller == "caller" and call.line == 3
    assert call.receiver_class is None and call.receiver_unbound is False
    assert call.argument_identifiers == ["value"]
    assert graph.indirection == set()
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    _known(inv, reach.ExternalFunction("dep.send"), 3)


def test_local_direct_function_caller_callee_and_site_are_preserved():
    source = "function send(value) { return value; }\nfunction caller(value) {\n  (send)(value);\n}\n"
    graph, inv = _inventory(source)
    call, = graph.calls
    assert (call.chain, call.caller, call.line) == (["send"], "caller", 3)
    target = _function(inv, "send")
    caller = _function(inv, "caller")
    assert reach.function_called(inv, "sample.send").verdict is reach.Verdict.CALLED
    assert reach.callers_of(inv, target).definitive == (caller,)
    assert target in reach.callees_of(inv, caller).definitive
    assert reach.call_lines_of(inv, caller, target) == (3,)


def test_multiline_group_uses_actual_call_start_line_not_property_line():
    source = "import * as api from 'dep';\nfunction caller(value) {\n  (\n    /* x */ api\n    .send\n  )(value);\n}\n"
    graph, inv = _inventory(source)
    call, = graph.calls
    assert call.chain == ["api", "send"] and call.line == 3
    assert source.split("\n")[2].strip() == "("
    _known(inv, reach.ExternalFunction("dep.send"), 3)


@pytest.mark.parametrize("declaration,callee,observed", [
    ("function caller(api, value)", "(api.send)", "api.send"),
    ("function caller(callback, value)", "((callback))", "callback"),
    ("function caller(value=(api.send)(0), api)", None, "api.send"),
])
def test_new_observation_retains_formal_binding_negative_evidence(declaration, callee, observed):
    source = "import * as api from 'dep';\nimport {send as callback} from 'dep';\n" + declaration
    source += " { " + (callee + "(value);" if callee else "") + " }\n"
    graph, inv = _inventory(source)
    call, = graph.calls
    assert call.receiver_unbound is True
    assert ".".join(call.chain) == observed and call.caller == "caller"
    target = reach.ExternalFunction("dep.send")
    result = reach.function_called(inv, target.qualified_name)
    assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    caller = _function(inv, "caller")
    assert caller not in reach.callers_of(inv, target).definitive
    assert caller in reach.callers_of(inv, target).uncertain
    assert target not in reach.callees_of(inv, caller).definitive
    assert reach.call_lines_of(inv, caller, target) == ()


def test_grouped_this_member_retains_the_original_lexical_receiver_hint():
    source = "class Handler {\n send(value) { return value; }\n caller(value) {\n  (this.send)(value);\n }\n}\n"
    graph, _ = _inventory(source)
    call, = graph.calls
    assert (call.chain, call.caller, call.line) == (["this", "send"], "caller", 4)
    assert call.receiver_class == "Handler" and call.receiver_type is None
    assert call.receiver_unbound is False


def test_typescript_receiver_hint_stays_hint_with_formal_negative():
    source = "class Service { send() {} }\nfunction caller(receiver: Service) { (receiver.send)(); }\n"
    graph, _ = _inventory(source, "typescript")
    call, = graph.calls
    assert call.chain == ["receiver", "send"] and call.receiver_type == "Service"
    assert call.receiver_unbound is True


@pytest.mark.parametrize("expression", [
    "(0, api.send)(value)", "(alias = api.send)(value)", "(true ? api.send : other)(value)",
    "(api['send'])(value)", "(api?.send)(value)", "(api.send)?.(value)",
    "(new Handler())(value)", "(()=>api.send)(value)",
])
def test_dynamic_optional_and_value_computation_are_not_new_exact_name_routes(expression):
    source = "import * as api from 'dep';\nfunction caller(value) { " + expression + "; }\n"
    graph, _ = _inventory(source)
    assert not any(call.chain == ["api", "send"] for call in graph.calls)
    # No absence/callability claim: these pre-existing unsupported routes
    # remain unqualified rather than gaining a guessed exact import target.


@pytest.mark.parametrize("expression", ["(api.send as unknown)(value)", "(api.send!)(value)"])
def test_ts_assertion_wrappers_are_not_inert_grouping_capability(expression):
    source = "import * as api from 'dep';\nfunction caller(value) { " + expression + "; }\n"
    graph, _ = _inventory(source, "typescript")
    assert not any(call.chain == ["api", "send"] for call in graph.calls)


def test_noncode_text_and_existing_ungrouped_calls_remain_distinct():
    source = "import * as api from 'dep';\nfunction caller(value) {\n const text='(api.send)(value)';\n // (api.send)(value);\n api.send(value);\n}\n"
    graph, inv = _inventory(source)
    call, = graph.calls
    assert (call.chain, call.line) == (["api", "send"], 5)
    _known(inv, reach.ExternalFunction("dep.send"), 5)


def test_grouped_direct_dynamic_builtins_retain_truthful_existing_flags():
    graph, _ = _inventory("function caller(value) { (eval)(value); (require)(value); }\n")
    assert {producer.INDIRECTION_EVAL, producer.INDIRECTION_DYNAMIC_IMPORT} <= graph.indirection
    assert [call.chain for call in graph.calls] == [["eval"], ["require"]]
