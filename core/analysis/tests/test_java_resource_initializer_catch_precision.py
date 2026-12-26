"""Resource initialization keeps liberal enclosing-handler edges before body execution."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder

_PINS = ("ANALYSIS_RESOURCE_CATCH_EXPECTED_ROOT", "ANALYSIS_RESOURCE_CATCH_CFG_SHA256")

def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty resource catch diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]

@pytest.fixture(autouse=True)
def _real_original_origin_and_grammar():
    _origin()
    assert builder._get_parser() is not None, 'authentic Java grammar required; unavailable not a pass'


def _cfg(body):
    # Valid public source fixture; no resource, Java compiler, or target process
    # is executed. open() can throw unchecked before the nested body runs.
    source = ('class C { void m() {\n' + body + '\n} '
              'static class R implements AutoCloseable { public void close() {} } '
              'static R open() { throw new RuntimeException(); } '
              'static void body() {} static void after() {} static void recover() {} }')
    cfg = builder.build_java_intraproc_cfg(source, 'm')
    assert cfg is not None
    return cfg


def _resources(cfg):
    return [node for node in cfg.nodes() if 'open' in node.calls]


def _catch(cfg, name):
    entries = [node for node in cfg.nodes() if node.label.startswith('catch ') and node.defs == frozenset({name})]
    assert len(entries) == 1
    return entries[0]


def _catch_names(cfg, node):
    return {name for target in cfg.successors(node) if target.label.startswith('catch ')
            for name in target.defs}


def _can_reach_without(cfg, start, target, forbidden):
    seen, pending = {start}, [start]
    while pending:
        node = pending.pop()
        if node == target:
            return True
        for successor in cfg.successors(node):
            if successor not in forbidden and successor not in seen:
                seen.add(successor)
                pending.append(successor)
    return False


def test_original_resource_initializer_reaches_outer_handler_without_entering_body():
    cfg = _cfg('try {\n try (R resource = open()) { body(); }\n after();\n} catch (RuntimeException outer) { recover(); }')
    resources = _resources(cfg)
    assert len(resources) == 1
    resource = resources[0]
    body_nodes = {node for node in cfg.nodes() if 'body' in node.calls}
    assert len(body_nodes) == 1 and resource.defs == frozenset({'resource'})
    assert _catch(cfg, 'outer') in cfg.successors(resource)
    assert _can_reach_without(cfg, resource, _catch(cfg, 'outer'), body_nodes)


@pytest.mark.parametrize('outer_handlers, expected', [
    ('catch (RuntimeException outer) { recover(); }', {'outer'}),
    ('catch (IllegalArgumentException | IllegalStateException outer) { recover(); }', {'outer'}),
    ('catch (IllegalArgumentException first) { recover(); } catch (RuntimeException second) { recover(); }', {'first', 'second'}),
])
def test_resource_keeps_own_and_all_ambient_handler_entries(outer_handlers, expected):
    cfg = _cfg('try { try (R resource = open()) { body(); } '
               'catch (IllegalStateException own) { recover(); } } ' + outer_handlers)
    resource, = _resources(cfg)
    # Liberal possibilities, not a proof all catches execute or a type binder.
    assert _catch_names(cfg, resource) == expected | {'own'}


def test_nested_resources_keep_all_enclosing_handler_frames():
    cfg = _cfg('try { try { try (R resource = open()) { body(); } } '
               'catch (IllegalArgumentException middle) { recover(); } } '
               'catch (RuntimeException outer) { recover(); }')
    resource, = _resources(cfg)
    assert _catch_names(cfg, resource) == {'middle', 'outer'}


def test_multiple_initializers_keep_source_order_defs_and_handler_paths():
    cfg = _cfg('try { try (R first = open(); R second = open()) { body(); } } '
               'catch (RuntimeException outer) { recover(); }')
    resources = _resources(cfg)
    assert len(resources) == 2
    first, second = resources
    assert first.defs == frozenset({'first'}) and second.defs == frozenset({'second'})
    assert second in cfg.successors(first)
    assert _catch_names(cfg, first) == _catch_names(cfg, second) == {'outer'}
    body_nodes = {node for node in cfg.nodes() if 'body' in node.calls}
    assert body_nodes and _can_reach_without(cfg, first, _catch(cfg, 'outer'), body_nodes)
    assert _can_reach_without(cfg, second, _catch(cfg, 'outer'), body_nodes)


def test_resource_inside_catch_does_not_reenter_that_same_handler():
    cfg = _cfg('try { try { body(); } catch (IllegalArgumentException inner) { '
               'try (R resource = open()) { body(); } } } '
               'catch (RuntimeException outer) { recover(); }')
    resource, = _resources(cfg)
    assert _catch_names(cfg, resource) == {'outer'}
    assert _catch(cfg, 'inner') not in cfg.successors(resource)


def test_resource_inside_finally_keeps_only_active_outer_handler():
    cfg = _cfg('try { try { body(); } catch (IllegalArgumentException inner) { recover(); } '
               'finally { try (R resource = open()) { body(); } } } '
               'catch (RuntimeException outer) { recover(); }')
    resource, = _resources(cfg)
    assert _catch_names(cfg, resource) == {'outer'}
    assert _catch(cfg, 'inner') not in cfg.successors(resource)


def test_sibling_resource_tries_cannot_borrow_previous_handler_frame():
    cfg = _cfg('try (R first = open()) { body(); } catch (RuntimeException left) { recover(); } '
               'try (R second = open()) { body(); } catch (RuntimeException right) { recover(); }')
    first, second = _resources(cfg)
    assert _catch_names(cfg, first) == {'left'}
    assert _catch_names(cfg, second) == {'right'}


@pytest.mark.parametrize('body, expected', [
    ('try (R resource = open()) { body(); }', set()),
    ('try (R resource = open()) { body(); } catch (RuntimeException own) { recover(); }', {'own'}),
])
def test_no_ambient_frame_does_not_create_new_exception_targets(body, expected):
    cfg = _cfg(body)
    resource, = _resources(cfg)
    assert _catch_names(cfg, resource) == expected


def test_ordinary_resource_body_still_has_existing_liberal_catch_union():
    cfg = _cfg('try { try (R resource = open()) { body(); } '
               'catch (IllegalArgumentException own) { recover(); } } '
               'catch (RuntimeException outer) { recover(); }')
    body_node, = [node for node in cfg.nodes() if 'body' in node.calls]
    assert _catch_names(cfg, body_node) == {'own', 'outer'}


def test_optional_diagnostics(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()

@pytest.mark.parametrize('which', [0, 1])
def test_partial_diagnostics_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], 'partial')
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()
