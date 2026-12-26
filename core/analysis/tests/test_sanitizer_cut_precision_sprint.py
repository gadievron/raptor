"""A proven filename cannot lend its identity to another sink argument."""

from dataclasses import replace

import pytest

from core.analysis.cfg_builder import CallSite, build_python_cfg
from core.analysis.dataflow import reaching_defs
from core.analysis.sanitizer_cut import (
    VERDICT_CANDIDATE_ONLY,
    VERDICT_SUPPRESS,
    _vertex_cut_siblings_clean,
    evaluate_finding,
)


def _evaluate(statements, sink_arguments):
    # This is analysed source, never executed or imported. Both paths of
    # copyfile matter: cleaning its source does not clean its destination.
    source = (
        "import werkzeug\n"
        "import shutil\n"
        "def handle(raw):\n"
        "    name = werkzeug.utils.secure_filename(raw)\n"
        + statements
        + f"    shutil.copyfile({sink_arguments})\n"
    )
    graph = build_python_cfg(source, "handle")
    assert graph is not None
    sink = next(node for node in graph.nodes() if "shutil.copyfile" in node.calls)
    result = evaluate_finding(
        graph, [graph.entry_node], sink,
        cwe="CWE-22", language="python",
        source_symbols={"raw"}, sink_arg="name",
    )
    # Establish the real catalogue/value boundary: a missing catalogue
    # match or an unverified primitive must not make a refusal vacuous.
    assert result.value_bound_bindings
    assert all(not binding.unverified_source_contracts
               for binding in result.value_bound_bindings)
    assert {binding.callable for binding in result.value_bound_bindings} == {
        "werkzeug.utils.secure_filename",
    }
    return result


@pytest.mark.parametrize("statements,arguments", [
    pytest.param("", "name, raw", id="raw-destination"),
    pytest.param("", "name, raw + '/suffix'", id="compound-raw-destination"),
    pytest.param("", "name, raw[0]", id="subscript-destination"),
    pytest.param("", "name, '../' + name", id="transformed-sanitizer-output"),
    pytest.param("", "name, *raw", id="starred-destination"),
    pytest.param("", "name, **raw", id="keyword-unpacking"),
    pytest.param("    destination = select_path()\n", "name, destination",
                 id="unknown-helper-destination"),
    pytest.param("", "name, select_path(raw)", id="nested-destination"),
    pytest.param("", "name, raw.destination", id="attribute-destination"),
    pytest.param("", "src=name, dst=raw", id="raw-keyword-destination"),
    pytest.param(
        "    destination = werkzeug.utils.secure_filename(raw)\n"
        "    destination = raw\n", "name, destination",
        id="sanitizer-output-overwritten",
    ),
    pytest.param(
        "    if raw:\n"
        "        destination = werkzeug.utils.secure_filename(raw)\n"
        "    else:\n"
        "        destination = raw\n", "name, destination",
        id="one-branch-destination-unclean",
    ),
])
def test_unproven_destination_retains_finding(statements, arguments):
    result = _evaluate(statements, arguments)
    assert result.verdict == VERDICT_CANDIDATE_ONLY
    assert result.suppress is False
    assert "sibling argument" in result.reason


@pytest.mark.parametrize("statements,arguments", [
    pytest.param("", "name, 'fixed'", id="literal-destination"),
    pytest.param("", "name, name", id="same-proven-value"),
    pytest.param("", "src=name, dst='fixed'", id="literal-keyword-destination"),
    pytest.param(
        "    destination = werkzeug.utils.secure_filename(raw)\n",
        "name, destination", id="both-sanitizer-outputs",
    ),
    pytest.param(
        "    if raw:\n"
        "        destination = werkzeug.utils.secure_filename(raw)\n"
        "    else:\n"
        "        destination = werkzeug.utils.secure_filename(raw)\n",
        "name, destination", id="every-branch-sanitized",
    ),
])
def test_proven_destination_keeps_suppression(statements, arguments):
    result = _evaluate(statements, arguments)
    assert result.verdict == VERDICT_SUPPRESS
    assert result.suppress is True


@pytest.mark.parametrize("guard", [False, True], ids=["statement", "match-guard"])
@pytest.mark.parametrize("arguments,expected", [
    pytest.param("raw", True, id="name"),
    pytest.param("raw, 'fixed'", True, id="name-and-literal"),
    pytest.param("src=raw, dst='fixed'", True, id="direct-keywords"),
    pytest.param("raw + '/suffix'", False, id="compound"),
    pytest.param("raw.destination", False, id="attribute"),
    pytest.param("raw[0]", False, id="subscript"),
    pytest.param("select_path(raw)", False, id="nested-call"),
    pytest.param("*raw", False, id="starred"),
    pytest.param("**raw", False, id="keyword-unpacking"),
])
def test_original_ast_producers_record_argument_shapes(guard, arguments, expected):
    statement = (
        f"    match raw:\n        case _ if check({arguments}):\n            pass\n"
        if guard else f"    check({arguments})\n"
    )
    graph = build_python_cfg("def handle(raw):\n" + statement, "handle")
    assert graph is not None
    sites = [site for node in graph.nodes() for site in node.call_sites
             if site.name == "check"]
    assert len(sites) == 1
    assert sites[0].arguments_are_direct is expected
    # Shape metadata cannot add a sanitizer return to a guard/expression.
    assert sites[0].assigned_names == frozenset()


def test_scope_escape_copy_preserves_shape_without_return_authority():
    graph = build_python_cfg(
        "import werkzeug\n"
        "name = None\n"
        "def handle(raw):\n"
        "    global name\n"
        "    name = werkzeug.utils.secure_filename(raw)\n",
        "handle",
    )
    assert graph is not None
    sites = [site for node in graph.nodes() for site in node.call_sites
             if site.name == "werkzeug.utils.secure_filename"]
    assert len(sites) == 1
    assert sites[0].arguments_are_direct is True
    assert sites[0].assigned_names == frozenset()


def test_legacy_callsite_cannot_guess_direct_argument_evidence():
    graph = build_python_cfg(
        "def handle(name):\n    copyfile(name, 'fixed')\n", "handle",
    )
    assert graph is not None
    sink = next(node for node in graph.nodes() if "copyfile" in node.calls)
    # The original positional constructor remains valid, defaulting to
    # unverified shape evidence rather than borrowing a newer AST fact.
    legacy = CallSite("copyfile", frozenset({"name"}), frozenset(), sink.lineno)
    assert legacy.arguments_are_direct is False
    legacy_sink = replace(sink, call_sites=(legacy,))
    assert _vertex_cut_siblings_clean(
        graph, reaching_defs(graph), legacy_sink, "name", (), (), language="python",
    ) is False
