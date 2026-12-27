"""An initializer exception can reach its own catch before a local store commits."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder
from core.analysis.dataflow import reaching_defs


@pytest.fixture(autouse=True)
def _original_source_and_grammar():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_RESOURCE_PRESTORE_ROOT", "ANALYSIS_RESOURCE_PRESTORE_CFG_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial resource prestore diagnostics"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert builder._get_parser() is not None, "original Java grammar required"


def _cfg(body):
    source = ('class C { void m(boolean fail) {\n'
              'String value = "old";\n' + body + '\n}\n'
              'static class R implements AutoCloseable { public void close() {} }\n'
              'static R open(String value) { return new R(); }\n'
              'static String next(boolean fail) { if (fail) throw new RuntimeException(); return "new"; }\n'
              'static void use(String value) {} static void body() { throw new RuntimeException(); } }')
    cfg = builder.build_java_intraproc_cfg(source, 'm')
    assert cfg is not None
    return cfg


def _one(cfg, predicate):
    found = [node for node in cfg.nodes() if predicate(node)]
    assert len(found) == 1
    return found[0]


@pytest.mark.parametrize('resources', [
    'R first = open(value = next(fail))',
    'R first = open(value = next(fail)); R second = open("second")',
])
def test_own_catch_preserves_definition_before_first_initializer_store(resources):
    cfg = _cfg('try (' + resources + ') { body(); } catch (RuntimeException own) { use(value); }')
    initial = _one(cfg, lambda node: node.label == 'String value = "old";')
    store = _one(cfg, lambda node: 'next' in node.calls)
    handler = _one(cfg, lambda node: node.label.startswith('catch ') and node.defs == frozenset({'own'}))
    sink = _one(cfg, lambda node: 'use' in node.calls)
    assert handler in cfg.successors(initial)
    assert handler in cfg.successors(store)
    # next(fail) can throw before value=...; success then a later exception
    # can instead expose the new store. These are liberal alternatives.
    assert reaching_defs(cfg).at(sink, 'value') == frozenset({initial, store})


def test_no_embedded_store_keeps_the_original_value_and_initializer_geometry():
    cfg = _cfg('try (R resource = open("literal")) { body(); } catch (RuntimeException own) { use(value); }')
    initial = _one(cfg, lambda node: node.label == 'String value = "old";')
    resource = _one(cfg, lambda node: 'open' in node.calls)
    sink = _one(cfg, lambda node: 'use' in node.calls)
    assert resource.defs == frozenset({'resource'})
    assert reaching_defs(cfg).at(sink, 'value') == frozenset({initial})


def test_ordinary_try_existing_prebody_handler_edge_is_preserved():
    cfg = _cfg('try { value = next(fail); } catch (RuntimeException own) { use(value); }')
    initial = _one(cfg, lambda node: node.label == 'String value = "old";')
    store = _one(cfg, lambda node: 'next' in node.calls)
    sink = _one(cfg, lambda node: 'use' in node.calls)
    assert reaching_defs(cfg).at(sink, 'value') == frozenset({initial, store})
