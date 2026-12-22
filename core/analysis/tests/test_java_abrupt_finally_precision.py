"""Explicit abrupt-finally unwind must refuse rather than lose cleanup paths."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder

_PINS = ("ANALYSIS_ABRUPT_FINALLY_EXPECTED_ROOT", "ANALYSIS_ABRUPT_FINALLY_CFG_SHA256")

def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty abrupt finally diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]

@pytest.fixture(autouse=True)
def _real_original_origin_and_grammar():
    _origin()
    assert builder._get_parser() is not None, 'authentic Java grammar required; unavailable not a pass'


def _cfg(body):
    source = ('class C { void m(boolean flag, int n) {\n' + body + '\n} '
              'static void audit() {} static void work() {} }')
    return builder.build_java_intraproc_cfg(source, 'm')


def _reachable(cfg):
    seen, pending = {cfg.entry_node}, [cfg.entry_node]
    while pending:
        for node in cfg.successors(pending.pop()):
            if node not in seen:
                seen.add(node)
                pending.append(node)
    return seen


def _audit_nodes(cfg):
    return [node for node in cfg.nodes() if node.label.startswith('audit(')]


@pytest.mark.parametrize('body', [
    'try { return; } finally { audit(); }',
    'try { throw new RuntimeException(); } finally { audit(); }',
    'while (flag) { try { break; } finally { audit(); } }',
    'while (flag) { try { continue; } finally { audit(); } }',
    'while (flag) { try { work(); } catch (RuntimeException e) { break; } finally { audit(); } }',
    'try { work(); } catch (RuntimeException e) { return; } finally { audit(); }',
    'try { try { work(); } finally { return; } } finally { audit(); }',
    'try { try { return; } finally {} } finally { audit(); }',
    'try { work(); } finally { try { return; } finally { audit(); } }',
])
def test_original_cfg_refuses_missing_explicit_unwind_paths(body):
    cfg = _cfg(body)
    diagnostics = None
    if cfg is not None:
        reachable = _reachable(cfg)
        audits = _audit_nodes(cfg)
        diagnostics = {'audit_nodes': len(audits), 'reachable_audits': sum(n in reachable for n in audits)}
    assert cfg is None, f'unmodelled explicit finally completion admitted: {diagnostics}'


@pytest.mark.parametrize('body', [
    'try { work(); } finally { audit(); }',
    'try { if (flag) { work(); } } finally { audit(); }',
    'try { while (flag) { break; } } finally { audit(); }',
    'try { for (int i=0; i<n; i++) { continue; } } finally { audit(); }',
    'try { for (;;) { break; } } finally { audit(); }',
    'try { switch (n) { case 0: break; default: work(); } } finally { audit(); }',
    'try { for (int i=0; i<n; i++) { switch(n) {case 0: continue; default: break;} } } finally { audit(); }',
    'try { work(); } finally { audit(); return; }',
    'try { work(); } catch (RuntimeException e) { work(); } finally { audit(); }',
    'try { work(); } finally { try { work(); } finally { audit(); } }',
])
def test_ordinary_finally_and_contained_targets_remain_modeled(body):
    cfg = _cfg(body)
    assert cfg is not None
    audits = _audit_nodes(cfg)
    assert audits and all(node in _reachable(cfg) for node in audits)


@pytest.mark.parametrize('body', [
    'try { return; } finally {}',
    'try { return; } finally { /*no statement*/ }',
    'try { return; } catch (RuntimeException e) { work(); }',
    'while(flag) { break; }',
])
def test_empty_finally_or_no_finally_does_not_invent_new_refusal(body):
    cfg = _cfg(body)
    assert cfg is not None and cfg.exit_node in _reachable(cfg)


@pytest.mark.parametrize('body', [
    'try { Runnable r = () -> { return; }; } finally { audit(); }',
    'try { class Local { void nested() { return; } } } finally { audit(); }',
])
def test_existing_nested_callable_refusals_do_not_become_clean_graphs(body):
    # These constructs were already unsupported. Their body returns do not
    # supply a new outer abrupt-completion cause or extra qualification credit.
    assert _cfg(body) is None


def test_no_finally_large_ordinary_method_retains_existing_api():
    assert _cfg(';' * 8300) is not None


def test_refusal_scan_cap_with_finally_is_unknown_not_empty_graph():
    assert _cfg('try {' + 'work();' * 8300 + '} finally { audit(); }') is None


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



def test_selected_nested_method_does_not_borrow_lexical_outer_finally():
    source = ('class C { void m() { try { class Local { void nested() { return; } } } '
              'finally { audit(); } } static void audit() {} }')
    # The original name-selected method API builds this nested method alone.
    # Its return does not complete the lexically outer invocation's try.
    cfg = builder.build_java_intraproc_cfg(source, 'nested')
    assert cfg is not None and cfg.exit_node in _reachable(cfg)
    assert _audit_nodes(cfg) == []
