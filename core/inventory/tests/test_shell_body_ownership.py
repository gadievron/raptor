"""Shell review slices belong to each header's own bounded compound body."""
from copy import deepcopy

import pytest

from core.audit.context import _read_source
from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import ShellExtractor, extract_items
from core.inventory.shell_lexical import literal_shell_view, _shell_brace_ends


@pytest.mark.parametrize("header", ["sub()", "function sub", "function sub()"])
def test_subshell_body_cannot_borrow_later_function_braces(header):
    source = header + " (\n printf '%s' '('\n)\nnext() {\n :\n}\n"
    functions = ShellExtractor().extract("owned.sh", source)
    assert [(fn.name, fn.line_start, fn.line_end) for fn in functions] == [("sub", 1, 3), ("next", 4, 6)]
    assert all(not fn.definition_id and not fn.qualified_name for fn in functions)
    assert _shell_brace_ends(literal_shell_view(source).text, [0, 3]) == {0: 3, 3: 6}


def test_multiline_subshell_body_retains_nested_parentheses():
    source = "sub()\n(\n ( : )\n)\nnext() { :; }\n"
    assert [(fn.name, fn.line_end) for fn in ShellExtractor().extract("owned.sh", source)] == [("sub", 4), ("next", 5)]


def test_missing_body_does_not_adopt_next_header_brace():
    source = "missing()\nnext() {\n :\n}\n"
    functions, reasons = ShellExtractor().extract_with_limitations("owned.sh", source)
    assert [(fn.name, fn.line_end) for fn in functions] == [("missing", None), ("next", 4)]
    assert "shell-function-body-unmodelled" in reasons


def test_unsupported_compound_body_retains_explicit_inventory_loss():
    source = "conditional() if true; then\n :\nfi\nnext() { :; }\n"
    cache = {}
    functions = [item for item in extract_items("owned.sh", "shell", source, _tree_cache=cache) if item.kind == "function"]
    assert [(fn.name, fn.line_end) for fn in functions] == [("conditional", None), ("next", 4)]
    assert "shell-regex-only" in cache["source_limitations"]
    assert "shell-function-body-unmodelled" in cache["source_limitations"]


def test_case_pattern_close_cannot_truncate_subshell_body():
    source = 'sub() (\n case "$value" in\n x) :;;\n esac\n)\nnext() { :; }\n'
    functions, reasons = ShellExtractor().extract_with_limitations("owned.sh", source)
    assert [(fn.name, fn.line_end) for fn in functions] == [("sub", None), ("next", 6)]
    assert "shell-function-body-unresolved" in reasons


def test_completed_literal_prefix_survives_later_executable_substitution():
    source = "value='\nphantom() { :; }\n'\nlate=$(\nexecuted() { :; }\n)\nreal() { :; }\n"
    view = literal_shell_view(source)
    assert "phantom" not in view.text
    assert "executed() { :; }" in view.text
    assert view.text[view.text.index("late=$("):] == source[source.index("late=$("):]
    assert len(view.text) == len(source)
    assert view.text.count("\n") == source.count("\n")
    assert view.reasons == ("shell-command-substitution-unmodelled",)
    assert [fn.name for fn in ShellExtractor().extract("owned.sh", source)] == ["executed", "real"]


def test_completed_heredoc_prefix_survives_later_interpolating_heredoc():
    source = "cat <<'DOC'\nphantom() { :; }\nDOC\ncat <<DYNAMIC\n$(real() { :; }; real)\nDYNAMIC\n"
    view = literal_shell_view(source)
    assert "phantom" not in view.text
    assert view.text[view.text.index("cat <<DYNAMIC"):] == source[source.index("cat <<DYNAMIC"):]
    assert view.reasons == ("shell-interpolating-heredoc-unmodelled",)


def test_crlf_unicode_literals_preserve_physical_body_lines():
    source = "sub() (\r\n printf '%s' 'Café )'\r\n)\r\nnext() { :; }\r\n"
    assert [(fn.name, fn.line_start, fn.line_end) for fn in ShellExtractor().extract("owned.sh", source)] == [("sub", 1, 3), ("next", 4, 4)]


def test_body_nesting_budget_refuses_span_without_losing_header(monkeypatch):
    from core.inventory import shell_lexical
    monkeypatch.setattr(shell_lexical, "_BODY_NESTING_CAP", 2)
    functions, reasons = ShellExtractor().extract_with_limitations("owned.sh", "sub() ((( : )))\n")
    assert [(fn.name, fn.line_end) for fn in functions] == [("sub", None)]
    assert "shell-body-nesting-limit" in reasons


def test_real_inventory_context_slice_excludes_following_function(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.sh").write_text("sub() (\n printf '%s' owned\n)\nnext() {\n printf '%s' unrelated\n}\n")
    inv = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    record, = inv["files"]
    function, = [item for item in record["items"] if item["kind"] == "function" and item["name"] == "sub"]
    assert function["line_end"] == 3
    context = _read_source(root, record["path"], function["line_start"], function["line_end"])
    assert "sub() (" in context and "owned" in context
    assert "next" not in context and "unrelated" not in context
    assert record["source_limitations"] == ["shell-regex-only"]


def test_old_inventory_rebuilds_body_ownership_and_warm_cache(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.sh").write_text("sub() (\n :\n)\nnext() {\n :\n}\n")
    output = tmp_path / "inventory"
    first = build_inventory(str(root), str(output), parallel=False)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|shell-body=1", "").replace("|script-literals=2|", "|script-literals=1|")
    assert old["parse_fingerprint"] != first["parse_fingerprint"], "body/partial-literal producer salt must invalidate old inventories"
    for item in old["files"][0]["items"]:
        if item["kind"] == "function" and item["name"] == "sub":
            item["line_end"] = 6
    save_checklist(str(output), old)
    second = build_inventory(str(root), str(output), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert [i["line_end"] for i in second["files"][0]["items"] if i["kind"] == "function" and i["name"] == "sub"] == [3]
    third = build_inventory(str(root), str(output), parallel=False)
    assert third["files"][0]["items"] == second["files"][0]["items"]


def test_case_literal_brace_cannot_truncate_brace_body():
    source = 'sub() {\n case "$value" in\n }) :;;\n esac\n}\nnext() { :; }\n'
    functions, reasons = ShellExtractor().extract_with_limitations("owned.sh", source)
    assert [(fn.name, fn.line_end) for fn in functions] == [("sub", None), ("next", 6)]
    assert "shell-function-body-unresolved" in reasons
