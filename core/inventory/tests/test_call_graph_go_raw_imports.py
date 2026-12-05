"""Go raw-string imports retain package bindings and indirection flags."""

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_go")

from core.inventory.call_graph import (  # noqa: E402
    INDIRECTION_WILDCARD_IMPORT,
    extract_call_graph_go,
)


@pytest.mark.parametrize("delimiter", ['"', "`"])
def test_raw_or_interpreted_import_binds_qualified_call(delimiter):
    source = (
        "package example\n"
        f"import {delimiter}net/http{delimiter}\n"
        'func handler() { http.Get("https://example.invalid/") }\n'
    )
    graph = extract_call_graph_go(source)
    assert graph.package_name == "example"  # Parser refusal is not a pass.
    assert graph.imports == {"http": "net/http"}
    assert any(call.chain == ["http", "Get"] and call.caller == "handler"
               for call in graph.calls)


def test_raw_alias_preserves_package_path():
    graph = extract_call_graph_go(
        "package example\nimport client `net/http`\n"
        'func handler() { client.Get("https://example.invalid/") }\n'
    )
    assert graph.imports == {"client": "net/http"}
    assert any(call.chain == ["client", "Get"] for call in graph.calls)


def test_raw_dot_import_remains_indirect():
    graph = extract_call_graph_go(
        "package example\nimport . `net/http`\n"
        'func handler() { Get("https://example.invalid/") }\n'
    )
    assert graph.package_name == "example"
    assert graph.imports == {}
    assert INDIRECTION_WILDCARD_IMPORT in graph.indirection


def test_raw_side_effect_import_does_not_create_callable_binding():
    graph = extract_call_graph_go(
        "package example\nimport _ `net/http/pprof`\nfunc handler() {}\n"
    )
    assert graph.package_name == "example"
    assert graph.imports == {}
    assert INDIRECTION_WILDCARD_IMPORT not in graph.indirection


def test_raw_import_block_preserves_each_binding_kind():
    graph = extract_call_graph_go(
        "package example\nimport (\n"
        '  "fmt"\n  client `net/http`\n  . `errors`\n  _ `net/http/pprof`\n'
        ')\nfunc handler() { fmt.Println(client.Get("x")) }\n'
    )
    assert graph.imports == {"fmt": "fmt", "client": "net/http"}
    assert INDIRECTION_WILDCARD_IMPORT in graph.indirection
    assert any(call.chain == ["client", "Get"] for call in graph.calls)


def test_raw_import_discards_carriage_return_per_string_semantics():
    graph = extract_call_graph_go(
        "package example\nimport `net/\rhttp`\nfunc handler() { http.Get(\"x\") }\n"
    )
    assert graph.imports == {"http": "net/http"}


def test_empty_raw_import_retains_import_identity_loss():
    graph = extract_call_graph_go(
        "package example\nimport ``\nfunc handler() {}\n"
    )
    assert graph.package_name == "example"
    assert graph.imports == {}
    assert graph.quality_losses.get("import_identity") == 1


def test_unterminated_raw_import_does_not_invent_package_binding():
    graph = extract_call_graph_go("package example\nimport `net/http\n")
    assert graph.parse_errors
    assert graph.imports == {}
