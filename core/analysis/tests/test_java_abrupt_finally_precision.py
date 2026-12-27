"""Explicit abrupt-finally unwind must refuse rather than lose cleanup paths."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder

def _is_finally_entry(node: builder.JavaCFGNode) -> bool:
    """Match the canonical empty synthetic frame, including collision IDs."""
    label, marker, serial = node.label.partition(" #")
    return (isinstance(node, builder.JavaCFGNode) and node.kind == "stmt"
            and node.lineno == -1 and label == "finally-entry"
            and (not marker or (serial.isascii() and serial.isdecimal()
                                and not serial.startswith("0")))
            and node.defs == frozenset() and node.uses == frozenset()
            and node.calls == frozenset() and node.call_sites == ()
            and node.may_escape is False)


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


def _reachable_from(cfg, start):
    seen, pending = {start}, [start]
    while pending:
        for node in cfg.successors(pending.pop()):
            if node not in seen:
                seen.add(node)
                pending.append(node)
    return seen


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
    # The upstream FinallyFrame contract models these abrupt paths positively.
    # Pin the physical abrupt/audit sites and cleanup edges, not graph presence.
    cfg = _cfg(body)
    assert cfg is not None
    abrupts = [node for node in cfg.nodes()
               if node.label.rstrip(';') in {'return', 'break', 'continue'}
               or node.label.startswith('throw ')]
    audits = _audit_nodes(cfg)
    assert len(abrupts) == 1 and len(audits) == 1
    abrupt, audit = abrupts[0], audits[0]
    # Every unchanged one-line body is inserted on physical source row two.
    assert abrupt.lineno == audit.lineno == 2
    assert abrupt in _reachable(cfg)
    frames = [node for node in cfg.successors(abrupt) if _is_finally_entry(node)]
    assert frames, 'abrupt completion lacks a direct cleanup-entry edge'
    assert any(audit in _reachable_from(cfg, frame) for frame in frames), (
        'abrupt completion cannot reach the actual audit statement through cleanup')
    assert cfg.exit_node in cfg.successors(audit), (
        'cleanup tail lacks its abrupt exit continuation')
    if abrupt.label.rstrip(';') in {'break', 'continue'}:
        headers = [node for node in cfg.nodes() if node.label.startswith('while ')]
        assert len(headers) == 1 and headers[0].lineno == 2
        # Select the actual direct jump continuation, independently of
        # the cleanup-entry edges already checked above.
        targets = [node for node in cfg.successors(abrupt)
                   if node not in frames and node is not cfg.exit_node]
        assert len(targets) == 1
        target = targets[0]
        assert target in cfg.successors(audit), (
            'cleanup tail lost the actual abrupt jump continuation')
        if abrupt.label.rstrip(';') == 'break':
            # The reviewed candidate exits while through its own join;
            # break does not re-evaluate the physical condition node.
            assert target is not headers[0]
            assert target.lineno == -1 and target.label == 'while-join'
            assert target in cfg.successors(headers[0])
            assert headers[0] not in cfg.successors(abrupt)
        else:
            # Continue resumes the same physical while condition.
            assert target is headers[0]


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
    cfg = _cfg(';' * 8300)
    assert cfg is not None
    assert cfg.exit_node in _reachable(cfg)
    assert _audit_nodes(cfg) == []


def test_large_normal_finally_retains_all_work_and_cleanup_edges():
    # The candidate has no method-size refusal scan. Normal completion and
    # the existing liberal exceptional edges must survive beyond 8192 nodes.
    cfg = _cfg('try {' + 'work();' * 8300 + '} finally { audit(); }')
    assert cfg is not None
    reachable = _reachable(cfg)
    work = [node for node in cfg.nodes() if node.label.startswith('work(')]
    audits = _audit_nodes(cfg)
    frames = [node for node in cfg.nodes() if node.label == 'finally-entry']
    assert len(work) == 8300
    assert len(audits) == 1 and len(frames) == 1
    audit, frame = audits[0], frames[0]
    assert all(node in reachable for node in work)
    assert work[0] in cfg.successors(cfg.entry_node)
    assert all(right in cfg.successors(left)
               for left, right in zip(work, work[1:]))
    assert all(frame in cfg.successors(node) for node in work)
    assert audit in cfg.successors(work[-1])
    assert audit in cfg.successors(frame)
    assert cfg.exit_node in cfg.successors(audit)
    assert cfg.exit_node in reachable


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
