"""Real Go parsing: recovered names cannot become graph identities or absence."""
import json

import pytest

from core.analysis.reachability import InternalFunction, Verdict, entry_reachability, function_called
from core.inventory.call_graph import (
    INDIRECTION_INCOMPLETE_PARSE,
    INDIRECTION_UNRESOLVED_CALL,
    FileCallGraph,
    _ts_tree,
    build_reverse_edges,
    _estimate_call_graph_bytes,
    extract_call_graph_go,
)
from core.testing.reachability_state import isolated_reachability_caches

pytest.importorskip("tree_sitter_go")


@pytest.fixture(autouse=True)
def owned_indexes():
    with isolated_reachability_caches():
        yield


def inventory(graph):
    return {"files": [{"path": "owned.go", "language": "go", "items": [
        {"name": "hidden", "kind": "function", "line_start": 9, "line_end": 9},
    ], "call_graph": graph.to_dict()}]}


@pytest.mark.parametrize("header", [
    "func \u037aName()", "func Name\u037a()", "func (r *\u037aReceiver) Name()",
])
def test_recovered_header_preserves_call_as_unknown_caller(header):
    graph = extract_call_graph_go("package owned\n" + header + " { leaf() }\nfunc Clean() { other() }\n")
    assert all(call.caller != "Name" for call in graph.calls)
    lost, = graph.unresolved_calls
    assert lost.line == 2 and lost.caller is None and lost.caller_unknown is True
    assert lost.chain == ["leaf"] and "caller_identity" in lost.reasons
    assert [(call.caller, call.chain) for call in graph.calls] == [("Clean", ["other"])]
    assert INDIRECTION_INCOMPLETE_PARSE in graph.indirection
    assert ("owned.go", "<module>") not in build_reverse_edges({"owned.go": graph}).get(("owned.go", "leaf"), set())


@pytest.mark.parametrize("call", ["\u037aName()", "Name\u037a()", "obj.\u037aName()", "obj.Name\u037a()"])
def test_recovered_callee_does_not_emit_a_shorter_named_edge(call):
    source = "package owned\nfunc Caller() { " + call + " }\n"
    tree = _ts_tree(source, "tree_sitter_go", "Go")
    assert tree is not None and tree.root_node.has_error
    pending = [tree.root_node]
    observed_calls = []
    residue = []
    while pending:
        node = pending.pop()
        if node.type == "call_expression":
            observed_calls.append((node.start_byte, node.end_byte))
        if node.is_error or node.is_missing:
            residue.append((node.start_byte, node.end_byte))
        pending.extend(node.children)
    graph = extract_call_graph_go(source, _tree=tree)
    assert not graph.calls
    # Preserve every call actually observed by the grammar. When recovery
    # emits no call node, retain real parse residue/uncertainty instead of
    # inventing a call event from call-like source text.
    assert len(graph.unresolved_calls) == len(observed_calls)
    assert residue and graph.parse_errors
    assert graph.to_dict()["parse_errors"] is True
    assert INDIRECTION_INCOMPLETE_PARSE in graph.indirection
    assert all(site.caller == "Caller" and not site.caller_unknown for site in graph.unresolved_calls)
    assert all(not site.chain for site in graph.unresolved_calls)
    assert function_called(inventory(graph), "unseen.Target").verdict == Verdict.UNCERTAIN


def test_recovered_argument_does_not_register_a_shorter_handler():
    graph = extract_call_graph_go("package owned\nfunc Caller() { register(\u037aHandler) }\n")
    assert [(call.caller, call.chain, call.argument_identifiers) for call in graph.calls] == [
        ("Caller", ["register"], []),
    ]
    lost, = graph.unresolved_calls
    assert lost.caller == "Caller" and lost.chain == ["register"]
    assert "argument_identity" in lost.reasons


def test_dynamic_callee_event_and_nested_call_are_retained():
    graph = extract_call_graph_go("package owned\nfunc Caller() { factory()() }\n")
    assert len(graph.calls) + len(graph.unresolved_calls) == 2
    assert [call.chain for call in graph.calls] == [["factory"]]
    assert graph.unresolved_calls[0].reasons == ["callee_unresolved"]
    assert not graph.parse_errors
    assert INDIRECTION_UNRESOLVED_CALL in graph.indirection


def test_clean_unicode_module_and_named_calls_keep_original_spelling():
    graph = extract_call_graph_go("package owned\nvar x = Start()\nfunc Δέλτα() { 对象.μέλος(Handler) }\n")
    assert not graph.unresolved_calls and not graph.indirection
    assert [(call.caller, call.chain) for call in graph.calls] == [
        (None, ["Start"]), ("Δέλτα", ["对象", "μέλος"]),
    ]
    assert graph.calls[1].argument_identifiers == ["Handler"]


def test_body_error_keeps_truthful_caller_without_shortened_callee():
    graph = extract_call_graph_go("package owned\nfunc Caller() { leaf(); \u037aTarget() }\n")
    assert [(call.caller, call.chain) for call in graph.calls] == [("Caller", ["leaf"])]
    assert graph.unresolved_calls and graph.parse_errors
    assert all(call.caller == "Caller" for call in graph.unresolved_calls)


def test_real_json_roundtrip_keeps_events_counts_and_absence_uncertainty():
    graph = extract_call_graph_go("package owned\nfunc \u037aName() { leaf() }\n")
    encoded = json.loads(json.dumps(graph.to_dict()))
    assert encoded["parse_errors"] is True
    assert encoded["unresolved_call_count"] == 1
    restored = FileCallGraph.from_dict(encoded)
    assert restored.to_dict() == encoded
    inv = inventory(restored)
    result = function_called(inv, "unseen.Target")
    assert result.verdict == Verdict.UNCERTAIN and not result.evidence
    assert entry_reachability(inv, InternalFunction("owned.go", "hidden", 9)) == "uncertain"
    assert _estimate_call_graph_bytes(restored) > _estimate_call_graph_bytes(FileCallGraph())


def test_dynamic_unresolved_call_blocks_absence_without_fabricated_parse_error():
    graph = extract_call_graph_go("package owned\nfunc Caller() { factory()() }\n")
    assert graph.parse_errors is False
    assert function_called(inventory(graph), "unseen.Target").verdict == Verdict.UNCERTAIN
    assert entry_reachability(inventory(graph), InternalFunction("owned.go", "hidden", 9)) == "uncertain"


def test_mismatched_supplied_tree_cannot_issue_current_named_facts():
    original = 'package old\nimport "fmt"\nfunc Old() { fmt.Println() }\n'
    tree = _ts_tree(original, "tree_sitter_go", "Go")
    assert tree is not None
    assert extract_call_graph_go(original, _tree=tree).imports == {"fmt": "fmt"}
    graph = extract_call_graph_go(
        'package new\nimport "os"\nfunc New() { os.Exit(0) }\n', _tree=tree)
    assert not graph.calls and not graph.imports and graph.package_name is None
    assert graph.unresolved_calls and graph.unresolved_calls[0].caller_unknown
    assert graph.parse_errors and INDIRECTION_INCOMPLETE_PARSE in graph.indirection


def test_same_bytes_wrong_grammar_tree_retains_calls_without_named_authority():
    pytest.importorskip("tree_sitter_javascript")
    source = "function Caller(){leaf()}"
    tree = _ts_tree(source, "tree_sitter_javascript", "JavaScript")
    assert tree is not None and not tree.root_node.has_error
    assert tree.root_node.text == source.encode("utf-8")
    # These actual JS node names/fields overlap with the Go visitor. No
    # substituted tree/validator or synthetic grammar verdict is involved.
    assert tree.root_node.named_children[0].type == "function_declaration"
    graph = extract_call_graph_go(source, _tree=tree)
    assert not graph.calls and not graph.imports and graph.package_name is None
    lost, = graph.unresolved_calls
    assert lost.caller is None and lost.caller_unknown is True and not lost.chain
    assert "caller_identity" in lost.reasons and "callee_unresolved" in lost.reasons
    assert graph.parse_errors and INDIRECTION_INCOMPLETE_PARSE in graph.indirection
    assert function_called(inventory(graph), "unseen.leaf").verdict == Verdict.UNCERTAIN
    assert entry_reachability(inventory(graph), InternalFunction("owned.go", "hidden", 9)) == "uncertain"


def test_wrong_tree_and_jointly_changed_cached_parser_cannot_rebaseline_go_grammar():
    pytest.importorskip("tree_sitter_javascript")
    from core.inventory.call_graph import _get_ts_parser, _import_grammar

    source = "function Caller(){leaf()}"
    tree = _ts_tree(source, "tree_sitter_javascript", "JavaScript")
    assert tree is not None and not tree.root_node.has_error
    grammar = _import_grammar("tree_sitter_go")
    assert grammar is not None
    parser = _get_ts_parser(grammar.language)
    native_parser = parser._parser
    original_language = native_parser.language
    assert original_language != tree.language
    try:
        # Actual cached Parser and actual wrong-language Tree, not a fake
        # validator or replacement grammar factory. Always restore the cache.
        native_parser.language = tree.language
        assert parser.language == tree.language
        graph = extract_call_graph_go(source, _tree=tree)
        assert not graph.calls and not graph.imports and graph.package_name is None
        lost, = graph.unresolved_calls
        assert lost.caller_unknown and lost.caller is None and not lost.chain
        assert graph.parse_errors and INDIRECTION_INCOMPLETE_PARSE in graph.indirection
        assert function_called(inventory(graph), "unseen.leaf").verdict == Verdict.UNCERTAIN
        assert entry_reachability(inventory(graph), InternalFunction("owned.go", "hidden", 9)) == "uncertain"
    finally:
        native_parser.language = original_language
    assert parser.language == original_language
    healthy = extract_call_graph_go("package owned\nfunc Owned() { leaf() }\n")
    assert [(call.caller, call.chain) for call in healthy.calls] == [("Owned", ["leaf"])]
    assert not healthy.unresolved_calls


def test_unresolved_graph_preserves_existing_exported_go_entry_positive():
    graph = extract_call_graph_go("package owned\nfunc Caller() { factory()() }\n")
    actual = inventory(graph)
    actual["files"][0]["items"][0]["name"] = "Visible"
    assert entry_reachability(actual, InternalFunction("owned.go", "Visible", 9)) == "reachable"


def test_refused_supplied_tree_keeps_current_capture_and_unknown_event():
    import hashlib
    old = 'package old\nfunc Old(){ leaf() }\n'
    current = 'package current\nfunc Current(){ other() }\n'
    tree = _ts_tree(old, "tree_sitter_go", "Go")
    assert tree is not None
    graph = extract_call_graph_go(current, _tree=tree)
    assert not graph.calls and not graph.imports and graph.package_name is None
    assert graph.parse_errors and INDIRECTION_INCOMPLETE_PARSE in graph.indirection
    assert graph.scopes == graph.definitions == graph.classes == []
    assert graph.lookup_complete is False
    assert graph.quality_losses["source_tree_mismatch"] == 1
    assert graph.unresolved_parse_incomplete
    assert graph.unresolved_source_sha256 == hashlib.sha256(current.encode()).hexdigest()
    assert graph.unresolved_call_schema == 2
    lost, = graph.unresolved_calls
    assert lost.caller_unknown and lost.caller is None and lost.chain == []
    assert lost.line == 0, "foreign tree coordinates are not current-source positions"
    assert graph.unresolved_call_observations == [], "foreign byte offsets cannot be retained"
    restored = FileCallGraph.from_dict(json.loads(json.dumps(graph.to_dict())))
    assert restored.to_dict() == graph.to_dict()
    assert function_called(inventory(restored), "unseen.leaf").verdict == Verdict.UNCERTAIN
