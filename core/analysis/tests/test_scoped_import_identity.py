"""Local import names must retain lexical owner identity in package edges."""

import copy
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import package_callgraph as package
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor


@pytest.fixture(autouse=True)
def _original_production_origins():
    root = Path(__file__).resolve().parents[3]
    names = ("ANALYSIS_SCOPED_ROOT", "ANALYSIS_SCOPED_PRODUCER_SHA", "ANALYSIS_SCOPED_CONSUMER_SHA")
    supplied = tuple(os.environ.get(name) for name in names)
    for module, name in ((inventory, "core/inventory/call_graph.py"),
                         (package, "core/analysis/package_callgraph.py")):
        assert Path(module.__file__).resolve() == root / name
    if any(value is not None for value in supplied):
        assert all(supplied), "partial or empty scoped diagnostic pins"
        assert Path(supplied[0]).resolve() == root
        assert hashlib.sha256(Path(inventory.__file__).read_bytes()).hexdigest() == supplied[1]
        assert hashlib.sha256(Path(package.__file__).read_bytes()).hexdigest() == supplied[2]


def _build(source, *, extra_sources=None):
    sources = {"pkg/alpha.py": "def run(): return 1\n",
               "pkg/beta.py": "def run(): return 2\n",
               "pkg/consumer.py": source}
    if extra_sources is not None:
        sources.update(extra_sources)
    records = []
    for path, content in sources.items():
        raw = inventory.extract_call_graph_python(content)
        restored = inventory.FileCallGraph.from_dict(raw.to_dict())
        assert restored.to_dict() == raw.to_dict()
        records.append({"path": path, "language": "python",
                        "items": [item.to_dict() for item in PythonExtractor().extract(path, content)],
                        "call_graph": restored.to_dict()})
    payload = {"files": records}
    original = copy.deepcopy(payload)
    graph = package.build_package_callgraph(payload)
    assert payload == original
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    return graph


def _edges(graph):
    nodes = {node.node_id: node for node in graph.nodes}
    return [(nodes[e.src].name, nodes[e.dst].file_path, e.lines, e.tier)
            for e in graph.edges if nodes[e.dst].name == "run"]


@pytest.mark.parametrize("style", ["from", "module"])
@pytest.mark.parametrize("async_prefix", ["", "async "])
@pytest.mark.parametrize("reverse", [False, True])
def test_sibling_local_imports_do_not_overwrite_module_or_each_other(style, async_prefix, reverse):
    if style == "from":
        declarations = [("first", "from pkg.alpha import run", "run()"),
                        ("second", "from pkg.beta import run", "run()")]
    else:
        declarations = [("first", "import pkg.alpha as local", "local.run()"),
                        ("second", "import pkg.beta as local", "local.run()")]
    if reverse:
        declarations.reverse()
    source = "from pkg.alpha import run\ndef plain():\n    run()\n"
    expected = [("plain", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC)]
    for name, imported, call in declarations:
        line = len(source.splitlines()) + 3
        source += f"{async_prefix}def {name}():\n    {imported}\n    {call}\n"
        expected.append((name, "pkg/alpha.py" if name == "first" else "pkg/beta.py",
                         (line,), package.TIER_RESOLVED_STATIC))
    assert sorted(_edges(_build(source))) == sorted(expected)


def test_module_import_protocol_is_not_replaced_by_sibling_local_import():
    source = ("from pkg.alpha import run\ndef first():\n    run()\n"
              "def second():\n    from pkg.beta import run\n    run()\n")
    # The raw observation protocol remains legacy-compatible; scoped
    # correction belongs to the package consumer's additive sideband.
    raw = inventory.extract_call_graph_python(source).to_dict()
    assert raw["imports"] == {"run": "pkg.beta.run"}
    assert raw["calls"] == [{"line": 3, "chain": ["run"], "caller": "first"},
                            {"line": 6, "chain": ["run"], "caller": "second"}]
    assert sorted(_edges(_build(source))) == [
        ("first", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC),
        ("second", "pkg/beta.py", (6,), package.TIER_RESOLVED_STATIC),
    ]


@pytest.mark.parametrize("body", [
    "from pkg.alpha import run\n    run = replacement\n    run()",
    "from pkg.alpha import run\n    run()\n    run = replacement",
    "from pkg.alpha import run\n    del run\n    run()",
    "if condition:\n        from pkg.alpha import run\n    run()",
    "global run\n    from pkg.alpha import run\n    run()",
    "from pkg.alpha import run\n    exec(payload)\n    run()",
])
def test_ambiguous_local_import_binding_does_not_make_exact_edge(body):
    graph = _build("def caller(replacement=None, condition=False, payload=''):\n    " + body + "\n")
    assert not _edges(graph)
    assert any(site.file_path == "pkg/consumer.py" for site in graph.unresolved_calls)


def test_parameter_shadow_cannot_borrow_module_import_identity():
    graph = _build("from pkg.alpha import run\ndef caller(run):\n    run()\n")
    assert not _edges(graph)
    assert any(site.line == 3 for site in graph.unresolved_calls)


def test_nonlocal_write_prevents_closed_import_identity():
    graph = _build("def outer():\n    from pkg.alpha import run\n    def mutate(value):\n        nonlocal run\n        run = value\n    run()\n")
    assert not _edges(graph)
    assert any(site.line == 6 for site in graph.unresolved_calls)


@pytest.mark.parametrize("source", [
    "from pkg.alpha import run\nfrom pkg.beta import *\ndef caller():\n    run()\n",
    "from pkg.beta import *\nfrom pkg.alpha import run\ndef caller():\n    run()\n",
])
def test_wildcard_namespace_is_conservatively_unknown_regardless_scan_order(source):
    graph = _build(source)
    assert not _edges(graph)
    assert any(site.line == 4 for site in graph.unresolved_calls)


@pytest.mark.parametrize("prefix", ["", "async "])
def test_nested_default_cannot_promote_outer_import_under_inner_caller(prefix):
    source = ("def outer():\n    from pkg.alpha import run\n"
              f"    {prefix}def inner(value=run()):\n        pass\n"
              "    run()\n")
    edges = _edges(_build(source))
    assert edges == [("outer", "pkg/alpha.py", (5,), package.TIER_RESOLVED_STATIC)]


def test_nested_body_local_write_does_not_poison_enclosing_import():
    graph = _build("def outer():\n    from pkg.alpha import run\n    def inner():\n        run = replacement\n        run()\n    run()\n")
    assert _edges(graph) == [("outer", "pkg/alpha.py", (6,), package.TIER_RESOLVED_STATIC)]


def test_module_only_import_positive_and_unknown_external_remain_distinct():
    graph = _build("from pkg.alpha import run\nfrom external import task\ndef caller():\n    run()\n    task()\n")
    assert _edges(graph) == [("caller", "pkg/alpha.py", (4,), package.TIER_RESOLVED_STATIC)]
    assert any(site.target == "external.task" for site in graph.external_calls)


def test_relative_local_import_is_not_guessed_as_absolute():
    graph = _build("def caller():\n    from .alpha import run\n    run()\n",
                   extra_sources={"alpha.py": "def run(): return 99\n"})
    assert _edges(graph) == [("caller", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC)]
    nodes = {node.node_id: node for node in graph.nodes}
    assert any(node.file_path == "alpha.py" and node.name == "run" for node in graph.nodes)
    edges = [edge for edge in graph.edges if 3 in edge.lines]
    assert len(edges) == 1
    assert nodes[edges[0].src].file_path == "pkg/consumer.py"
    assert nodes[edges[0].dst].file_path == "pkg/alpha.py"
    assert edges[0].kind == package.KIND_CALL
    assert not any(site.line == 3 for site in graph.unresolved_calls)


@pytest.mark.parametrize("header", [
    "def inner(value=(run := replacement)): pass",
    "def inner(*, value=(run := replacement)): pass",
    "class Inner(metaclass=(run := replacement)): pass",
])
def test_nested_header_write_invalidates_enclosing_import(header):
    graph = _build("def outer(replacement):\n    from pkg.alpha import run\n    "
                   + header + "\n    run()\n")
    assert not _edges(graph)
    assert any(site.line == 4 for site in graph.unresolved_calls)


def test_unique_global_relative_import_keeps_original_package_resolution():
    graph = _build("from .alpha import run\ndef caller():\n    run()\n")
    assert _edges(graph) == [("caller", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC)]


def test_written_scoped_call_roundtrip_retains_raw_legacy_observation():
    raw = inventory.extract_call_graph_python(
        "from pkg.beta import run\ndef caller():\n    from pkg.alpha import run\n    run()\n")
    encoded = raw.to_dict()
    assert encoded["imports"] == {"run": "pkg.alpha.run"}
    assert encoded["calls"] == [{"line": 4, "chain": ["run"], "caller": "caller"}]
    assert encoded["scoped_import_calls"] == [
        {"call_index": 0, "line": 4, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"},
    ]
    assert inventory.FileCallGraph.from_dict(encoded).to_dict() == encoded


def _build_with_optional_channel(channel):
    source = "from pkg.alpha import run\ndef caller():\n    run()\n"
    raw = inventory.extract_call_graph_python(source).to_dict()
    old_calls, old_imports, old_flags = copy.deepcopy(raw["calls"]), dict(raw["imports"]), list(raw["indirection"])
    raw["scoped_import_calls"] = channel
    raw["scoped_import_receipt"] = {"version": 1, "count": len(channel) if isinstance(channel, list) else 1}
    canonical = inventory.FileCallGraph.from_dict(raw).to_dict()
    assert canonical["calls"] == old_calls
    assert canonical["imports"] == old_imports
    assert canonical["indirection"] == old_flags
    payload = {"files": [
        {"path": "pkg/alpha.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/alpha.py", "def run(): pass\n")],
         "call_graph": inventory.extract_call_graph_python("def run(): pass\n").to_dict()},
        {"path": "pkg/consumer.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/consumer.py", source)],
         "call_graph": canonical},
    ]}
    return package.build_package_callgraph(payload), canonical


@pytest.mark.parametrize("bad", [None, {}, [None], [
    {"call_index": 0, "line": True, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}], [
    {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": ["pkg", "alpha", "run"]}], [
    {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg..alpha.run"}], [
    {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}] * 2001,
])
def test_malformed_or_overcap_scoped_facts_cannot_restore_package_fallback(bad):
    graph, canonical = _build_with_optional_channel(bad)
    assert canonical.get("scoped_import_loss") is True
    assert not _edges(graph)
    assert "scoped_import_facts" in graph.caps_hit
    assert any(site.line == 3 for site in graph.unresolved_calls)


@pytest.mark.parametrize("channel", [[
    {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"},
    {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg.beta.run"}], [
    {"call_index": 1, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}], [
    {"call_index": 0, "line": 999, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}], [
    {"call_index": 0, "line": 3, "chain": ["run"], "caller": None, "import_target": "pkg.alpha.run"}],
])
def test_conflicting_unmatched_or_wrong_origin_facts_do_not_create_synthetic_edge(channel):
    graph, _canonical = _build_with_optional_channel(channel)
    assert not _edges(graph)
    assert "scoped_import_facts" in graph.caps_hit
    assert any(site.line == 3 for site in graph.unresolved_calls)
    assert not any(site.line == 999 for site in graph.unresolved_calls)


def test_scoped_fact_cap_keeps_all_raw_calls_and_explicit_package_unknown():
    source = "def caller():\n    from pkg.alpha import run\n" + "    run()\n" * 2001
    raw = inventory.extract_call_graph_python(source)
    encoded = raw.to_dict()
    assert encoded.get("scoped_import_loss") is True
    assert len(encoded["scoped_import_calls"]) == 2000
    assert len(encoded["calls"]) == 2001
    assert inventory.FileCallGraph.from_dict(encoded).to_dict() == encoded


def test_legacy_inventory_does_not_require_optional_channel():
    raw = inventory.extract_call_graph_python("from pkg.alpha import run\ndef caller():\n    run()\n").to_dict()
    raw.pop("scoped_import_calls", None)
    raw.pop("scoped_import_loss", None)
    raw.pop("scoped_import_receipt", None)
    assert inventory.FileCallGraph.from_dict(raw).to_dict() == raw


def test_module_registration_reference_and_dispatch_table_facts_stay_legacy():
    graph = inventory.extract_call_graph_python(
        'from pkg.alpha import run\nfrom framework import register\n'
        'handlers = {"x": run}\nregister("/x", run)\n')
    assert graph.dispatch_tables == {"handlers": [["run"]]}
    assert len(graph.string_ref_calls) == 1
    assert graph.string_ref_calls[0].args.ref_args == [(1, ["run"])]


def test_local_reference_decorator_and_base_observations_are_not_rewritten():
    graph = inventory.extract_call_graph_python(
        'from pkg.alpha import run\nfrom framework import register\ndef outer():\n'
        '    from pkg.beta import run\n    register("/x", run)\n'
        '    @run\n    def inner(): pass\n    class Inner(run): pass\n')
    assert graph.imports == {"run": "pkg.beta.run", "register": "framework.register"}
    assert len(graph.string_ref_calls) == 1
    assert graph.string_ref_calls[0].args.ref_args == [(1, ["run"])]
    assert graph.decorated_functions[0].decorators == [["run"]]
    assert graph.classes[0].bases == ["run"]


@pytest.mark.parametrize("expression,has_outer_edge", [
    ("lambda value=run(): None", True), ("lambda: run()", False),
    ("(item for item in run())", True), ("(run() for item in values)", False),
    ("[item for item in run()]", True),
])
def test_scope_facts_preserve_eager_calls_without_promoting_implicit_bodies(expression, has_outer_edge):
    source = "def outer(values=()):\n    from pkg.alpha import run\n    value = " + expression + "\n"
    expected = [("outer", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC)] if has_outer_edge else []
    assert _edges(_build(source)) == expected


def test_same_line_implicit_and_eager_calls_keep_distinct_raw_indices():
    source = "def outer():\n    from pkg.alpha import run\n    value = [run() for item in run()]\n"
    raw = inventory.extract_call_graph_python(source).to_dict()
    assert raw["calls"] == [{"line": 3, "chain": ["run"], "caller": "outer"}] * 2
    assert raw["scoped_import_calls"] == [
        {"call_index": 0, "line": 3, "chain": ["run"], "caller": "outer", "import_target": ""},
        {"call_index": 1, "line": 3, "chain": ["run"], "caller": "outer", "import_target": "pkg.alpha.run"},
    ]
    graph = _build(source)
    assert _edges(graph) == [("outer", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC)]
    assert any(site.line == 3 for site in graph.unresolved_calls)


def _build_original_raw_call(raw_call, scoped):
    source = "from pkg.alpha import run\ndef caller():\n    run()\n"
    graph = inventory.extract_call_graph_python(source).to_dict()
    graph["calls"] = [raw_call]
    for key in ("scoped_import_calls", "scoped_import_receipt", "scoped_import_loss"):
        graph.pop(key, None)
    if scoped is not None:
        graph["scoped_import_calls"] = [scoped]
        graph["scoped_import_receipt"] = {"version": 1, "count": 1}
    return package.build_package_callgraph({"files": [
        {"path": "pkg/alpha.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/alpha.py", "def run(): pass\n")],
         "call_graph": inventory.extract_call_graph_python("def run(): pass\n").to_dict()},
        {"path": "pkg/consumer.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/consumer.py", source)],
         "call_graph": graph},
    ]})


@pytest.mark.parametrize("raw_call,site", [
    ({"line": True, "chain": ["run"], "caller": "caller"},
     {"call_index": 0, "line": 1, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}),
    ({"line": "3", "chain": ["run"], "caller": "caller"},
     {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}),
    ({"line": 3.0, "chain": ["run"], "caller": "caller"},
     {"call_index": 0, "line": 3, "chain": ["run"], "caller": "caller", "import_target": "pkg.alpha.run"}),
    ({"line": 3, "chain": [False], "caller": "caller"},
     {"call_index": 0, "line": 3, "chain": ["False"], "caller": "caller", "import_target": "pkg.alpha.run"}),
    ({"line": 3, "chain": ["run"], "caller": False},
     {"call_index": 0, "line": 3, "chain": ["run"], "caller": "False", "import_target": "pkg.alpha.run"}),
])
def test_covered_raw_row_cannot_gain_identity_through_legacy_coercion(raw_call, site):
    graph = _build_original_raw_call(raw_call, site)
    assert not _edges(graph)
    assert "scoped_import_facts" in graph.caps_hit
    assert len(graph.unresolved_calls) == 1


@pytest.mark.parametrize("line,expected_line", [(True, 1), ("3", 3)])
def test_file_graph_decoder_preserves_covered_row_type_loss_before_coercion(line, expected_line):
    raw = {"imports": {"run": "pkg.alpha.run"},
           "calls": [{"line": line, "chain": ["run"], "caller": "caller"}],
           "scoped_import_receipt": {"version": 1, "count": 1},
           "scoped_import_calls": [{"call_index": 0, "line": expected_line,
                                    "chain": ["run"], "caller": "caller",
                                    "import_target": "pkg.alpha.run"}]}
    canonical = inventory.FileCallGraph.from_dict(raw).to_dict()
    assert canonical.get("scoped_import_loss") is True
    assert canonical["calls"][0]["line"] == expected_line


def test_uncovered_legacy_call_coercion_remains_existing_protocol():
    graph = _build_original_raw_call({"line": "3", "chain": ["run"], "caller": "caller"}, None)
    assert _edges(graph) == [("caller", "pkg/alpha.py", (3,), package.TIER_RESOLVED_STATIC)]
    assert "scoped_import_facts" not in graph.caps_hit


@pytest.mark.parametrize("statement", [
    "local.run = replacement", "del local.run", "local.table[0] = replacement",
    "del local.table[0]", "setattr(local, 'run', replacement)", "delattr(local, 'run')",
])
def test_explicit_imported_root_mutation_does_not_promote_member_call(statement):
    graph = _build("def caller(replacement):\n    import pkg.alpha as local\n    "
                   + statement + "\n    local.run()\n")
    assert not _edges(graph)
    assert any(site.line == 4 for site in graph.unresolved_calls)


@pytest.mark.parametrize("statement", ["other.run = replacement", "getattr(local, 'run')"])
def test_unrelated_store_or_attribute_read_does_not_invalidate_import(statement):
    graph = _build("def caller(other=None, replacement=None):\n    import pkg.alpha as local\n    "
                   + statement + "\n    local.run()\n")
    edges = _edges(graph)
    exact = [edge for edge in edges if edge[3] == package.TIER_RESOLVED_STATIC]
    assert exact == [("caller", "pkg/alpha.py", (4,), package.TIER_RESOLVED_STATIC)]
    speculative = [edge for edge in edges if edge not in exact]
    if statement == "getattr(local, 'run')":
        # The existing dynamic lookup layer still emits heuristic candidates.
        assert speculative
        assert all(edge[3] == package.TIER_HEURISTIC_DYNAMIC for edge in speculative)
    else:
        assert not speculative


def test_nested_local_binding_write_is_not_an_enclosing_module_alias_write():
    graph = _build("def outer():\n    import pkg.alpha as local\n    def inner(replacement):\n"
                   "        local = replacement\n        local.run()\n    local.run()\n")
    assert _edges(graph) == [("outer", "pkg/alpha.py", (6,), package.TIER_RESOLVED_STATIC)]


@pytest.mark.parametrize("operation", [
    "drop-one", "drop-channel", "drop-receipt", "count-only", "version-only",
    "unknown-version", "boolean-version", "boolean-count", "wrong-count", "null-receipt",
])
def test_partial_channel_or_receipt_never_recovers_polluted_module_fallback(operation):
    source = ("from pkg.alpha import run\ndef first():\n    run()\n"
              "def second():\n    from pkg.beta import run\n    run()\n")
    raw = inventory.extract_call_graph_python(source).to_dict()
    assert raw["scoped_import_receipt"] == {"version": 1, "count": 2}
    if operation == "drop-one":
        raw["scoped_import_calls"].pop(0)
    elif operation == "drop-channel":
        raw.pop("scoped_import_calls")
    elif operation == "drop-receipt":
        raw.pop("scoped_import_receipt")
    else:
        raw["scoped_import_receipt"] = {
            "count-only": {"count": 2}, "version-only": {"version": 1},
            "unknown-version": {"version": 2, "count": 2},
            "boolean-version": {"version": True, "count": 2},
            "boolean-count": {"version": 1, "count": True},
            "wrong-count": {"version": 1, "count": 1}, "null-receipt": None,
        }[operation]
    canonical = inventory.FileCallGraph.from_dict(raw).to_dict()
    assert canonical.get("scoped_import_loss") is True
    assert inventory.FileCallGraph.from_dict(canonical).to_dict() == canonical
    payload = {"files": [
        {"path": "pkg/alpha.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/alpha.py", "def run(): pass\n")],
         "call_graph": inventory.extract_call_graph_python("def run(): pass\n").to_dict()},
        {"path": "pkg/beta.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/beta.py", "def run(): pass\n")],
         "call_graph": inventory.extract_call_graph_python("def run(): pass\n").to_dict()},
        {"path": "pkg/consumer.py", "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract("pkg/consumer.py", source)],
         "call_graph": canonical},
    ]}
    graph = package.build_package_callgraph(payload)
    assert not _edges(graph)
    assert "scoped_import_facts" in graph.caps_hit
    assert {site.line for site in graph.unresolved_calls} == {3, 6}


def test_writer_does_not_repair_declared_count_after_partial_observation_loss():
    raw = inventory.extract_call_graph_python(
        "from pkg.alpha import run\ndef caller():\n    run()\n    run()\n")
    assert raw.scoped_import_receipt == {"version": 1, "count": 2}
    raw.scoped_import_calls.pop()
    canonical = raw.to_dict()
    assert canonical["scoped_import_receipt"] == {"version": 1, "count": 2}
    assert len(canonical["scoped_import_calls"]) == 1
    assert canonical.get("scoped_import_loss") is True


def test_cache_budget_grows_with_sideband_rows_and_target_payload():
    charges = []
    for count in (1, 2):
        graph = inventory.extract_call_graph_python(
            "def caller():\n    from pkg.alpha import run\n" + "    run()\n" * count)
        raw = graph.to_dict()
        for key in ("scoped_import_calls", "scoped_import_receipt", "scoped_import_loss"):
            raw.pop(key, None)
        legacy = inventory.FileCallGraph.from_dict(raw)
        charges.append(inventory._estimate_call_graph_bytes(graph)
                       - inventory._estimate_call_graph_bytes(legacy))
    assert charges[0] > 0
    assert charges[1] > charges[0] + 128
    graph = inventory.extract_call_graph_python(
        "def caller():\n    from pkg.alpha import run\n    run()\n")
    larger = copy.deepcopy(graph)
    old = larger.scoped_import_calls[0]["import_target"]
    target = "a" * 1800 + ".run"
    larger.scoped_import_calls[0]["import_target"] = target
    assert larger.calls == graph.calls and larger.imports == graph.imports
    assert (inventory._estimate_call_graph_bytes(larger)
            - inventory._estimate_call_graph_bytes(graph)) >= len(target) - len(old)
