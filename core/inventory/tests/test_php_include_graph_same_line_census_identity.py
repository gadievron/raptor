"""Original PHP include-graph facts API; source text is never executed."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import include_graph as module

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/include_graph.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_INCLUDE_SITE_ROOT"), os.getenv("ANALYSIS_INCLUDE_SITE_SHA"))


def _edge(line, shape, raw, **kw):
    return {"line": line, "keyword": "include", "shape": shape,
            "conditional": False, "position": "file_scope",
            "span_hash": "0" * 12, "raw": raw, **kw}


def _inventory(*, shared=True, reverse=False, dynamic=True, define=True,
               literal=False, conditional=False):
    # Manually declared original source-facts schema, as test_include_graph.
    definition = "if ($flag) define('APP', 'lib/');" if conditional else "define('APP', 'lib/');"
    first = "include 'lib/a.php';" if literal else "include APP . 'a.php';"
    trailing = (" include $dynamic;" if shared else "\ninclude $dynamic;") if dynamic else ""
    source = "<?php\n" + (definition if define else "") + "\n" + first + trailing + "\n"
    edges = [_edge(3, "literal" if literal else "const_prefix", "'lib/a.php'" if literal else "APP . 'a.php'",
                   **({"target": "lib/a.php", "literal_tail": "lib/a.php"} if literal else
                      {"const_name": "APP", "literal_tail": "a.php"}))]
    if dynamic:
        edges.append(_edge(3 if shared else 4, "dynamic", "$dynamic"))
    if reverse:
        edges.reverse()
    defines = [{"line": 2, "name": "APP", "value": "lib/", "conditional": conditional,
                "fallback": False, "position": "file_scope"}] if define else []
    def record(path, inc=(), defs=()):
        return {"path": path, "language": "php", "items": [],
                "call_graph": {"imports": {}, "calls": [], "indirection": [],
                               "includes": list(inc), "defines": list(defs)}}
    inv = {"target_path": "owned-source-facts-only", "parse_fingerprint": "self-authored",
           "files": [record("entry.php", edges, defines), record("lib/a.php"), record("other/a.php")],
           "excluded_files": []}
    return source, inv


def _observe(**kw):
    source, inv = _inventory(**kw)
    graph = module.build_include_graph(inv, recompute_missing=False)
    facts = module.include_facts_for_file(graph, "lib/a.php")
    return source, inv, graph, facts


def test_resolved_include_cannot_erase_same_line_dynamic_source_site():
    source, inv, graph, facts = _observe()
    unresolved_raw = {u["raw"] for u in graph["unresolved_edges"]}
    assert source.splitlines()[2] == "include APP . 'a.php'; include $dynamic;"
    assert facts is not None and facts["census"]["valid"] is True
    assert graph["files"]["lib/a.php"]["role"] == "library"
    assert "$dynamic" in unresolved_raw
    assert facts["census"]["unresolved_edges"] >= 1
    assert graph["tier"] == "hint"


@pytest.mark.parametrize("reverse", [False, True], ids=["source-order", "reverse-fact-order"])
def test_line_identity_never_discharges_an_unidentified_neighbor(reverse):
    _, _, graph, facts = _observe(reverse=reverse)
    assert any(u["raw"] == "$dynamic" and u["line"] == 3 for u in graph["unresolved_edges"])
    assert facts["census"]["unresolved_edges"] == len(graph["unresolved_edges"])
    assert any(r["basis"] == "env_resolved" for r in graph["files"]["lib/a.php"]["included_by"])


def test_single_resolved_site_still_discharges_its_own_census_entry():
    _, _, graph, facts = _observe(dynamic=False)
    assert graph["unresolved_edges"] == []
    assert facts["census"]["unresolved_edges"] == 0
    assert any(r["basis"] == "env_resolved" for r in graph["files"]["lib/a.php"]["included_by"])


def test_separate_line_dynamic_site_stays_unresolved():
    _, _, graph, facts = _observe(shared=False)
    assert [(u["raw"], u["line"]) for u in graph["unresolved_edges"]] == [("$dynamic", 4)]
    assert facts["census"]["unresolved_edges"] == 1


def test_already_literal_site_keeps_same_line_dynamic_census():
    _, _, graph, facts = _observe(literal=True)
    assert [(u["raw"], u["line"]) for u in graph["unresolved_edges"]] == [("$dynamic", 3)]
    assert facts["census"]["unresolved_edges"] == 1


@pytest.mark.parametrize("kw", [{"define": False}, {"conditional": True}], ids=["unbound", "conditional-binding"])
def test_unknown_binding_cannot_discharge_either_source_site(kw):
    _, _, graph, facts = _observe(**kw)
    assert {u["raw"] for u in graph["unresolved_edges"]} == {"APP . 'a.php'", "$dynamic"}
    assert facts["census"]["unresolved_edges"] == 2


def test_derivation_does_not_mutate_original_source_facts():
    _, inv = _inventory()
    saved = copy.deepcopy(inv)
    graph = module.build_include_graph(inv, recompute_missing=False)
    assert inv == saved
    assert any(u["raw"] == "$dynamic" for u in graph["unresolved_edges"])


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)
