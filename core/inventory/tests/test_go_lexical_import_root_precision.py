"""Go value bindings cannot supply a definitive imported package identity."""

import hashlib
import importlib.util
import os
from pathlib import Path

import pytest

from core.analysis import reachability
from core.inventory import call_graph, extractors
from core.testing.reachability_state import isolated_reachability_caches

_PINS = ('ANALYSIS_GO_BINDING_ROOT', 'ANALYSIS_GO_BINDING_PRODUCER_SHA256', 'ANALYSIS_GO_BINDING_CONSUMER_SHA256')
_PREFIX = 'package sample\nimport dep "example/dep"\nvar _ = dep.Run\ntype Handler interface { Run() }\n'
_TARGET = reachability.ExternalFunction('example/dep.Run')


def _origin():
    root = Path(__file__).resolve().parents[3]
    assert Path(call_graph.__file__).resolve() == root / 'core/inventory/call_graph.py'
    assert Path(reachability.__file__).resolve() == root / 'core/analysis/reachability.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty Go binding diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(call_graph.__file__).read_bytes()).hexdigest() == pins[1]
        assert hashlib.sha256(Path(reachability.__file__).read_bytes()).hexdigest() == pins[2]


@pytest.fixture(autouse=True)
def _real_original_modules_and_private_indexes(monkeypatch):
    _origin()
    assert importlib.util.find_spec('tree_sitter_go') is not None, 'actual Go grammar required'
    with isolated_reachability_caches():
        try:
            yield
        finally:
            monkeypatch.undo()


def _inventory(body):
    source = _PREFIX + body
    graph = call_graph.extract_call_graph_go(source)
    assert graph.package_name == 'sample', 'actual Go parser must produce evidence'
    assert call_graph.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    items = [item.to_dict() for item in extractors.GoExtractor().extract('sample.go', source)]
    return source, graph, {'files': [{'path': 'sample.go', 'language': 'go', 'items': items,
                                     'call_graph': graph.to_dict()}]}


def _caller(inventory, name='caller'):
    item = next(item for item in inventory['files'][0]['items'] if item['name'] == name)
    definitions = [definition for definition in inventory['files'][0]['call_graph']['definitions']
                   if definition['kind'] == 'function' and definition['name'] == name
                   and definition['line_start'] == item['line_start']]
    assert len(definitions) == 1, 'caller must have one exact captured declaration'
    definition = definitions[0]
    assert len(definition['id']) == 64
    return reachability.InternalFunction('sample.go', name, item['line_start'],
                                         definition_id=definition['id'])


def _assert_unbound_consumer(inventory, name='caller', *, identity_loss=False, extra_losses=None):
    result = reachability.function_called(inventory, _TARGET.qualified_name)
    assert result.verdict is reachability.Verdict.UNCERTAIN
    assert result.evidence == [] or result.evidence == ()
    assert ('sample.go', 'receiver_unbound') in result.uncertain_reasons
    caller = _caller(inventory, name)
    graph = inventory['files'][0]['call_graph']
    site, = [site for site in graph['calls'] if site['chain'] == ['dep', 'Run']]
    assert site['caller_status'] == 'known'
    assert site['caller_definition_id'] == caller.definition_id
    assert site['callee_status'] == ('unknown' if identity_loss else 'candidate')
    callers = reachability.callers_of(inventory, _TARGET)
    # Go quality graphs retain loss at file scope, not an invented join of
    # every declaration to each unknown target. Keep the physical caller out
    # of both external-caller lanes while checking the actual loss lane below.
    assert caller not in callers.definitive and caller not in callers.uncertain
    callees = reachability.callees_of(inventory, caller)
    assert _TARGET not in callees.definitive
    if identity_loss:
        assert graph['quality_losses'] == {'callee_identity': 1, **(extra_losses or {})}
        assert callers.unresolved_files == callees.unresolved_files == ('sample.go',)
        assert callees.uncertain == () and not callees.has_method_dispatch
    else:
        assert graph['quality_losses'] == {}
        assert callers.unresolved_files == callees.unresolved_files == ()
        assert 'dep.Run' in callees.uncertain and callees.has_method_dispatch
    assert reachability.call_lines_of(inventory, caller, _TARGET) == ()


@pytest.mark.parametrize('declaration', [
    'func caller(dep Handler) { dep.Run() }\n',
    'func caller(dep, other Handler) { dep.Run(); _ = other }\n',
    'func caller() (dep Handler) { dep.Run(); return }\n',
    'func (dep HandlerImpl) caller() { dep.Run() }\n',
])
def test_formal_or_receiver_value_keeps_raw_call_but_not_import_binding(declaration):
    extra = 'type HandlerImpl struct{}\nfunc (h HandlerImpl) Run() {}\n' if 'HandlerImpl' in declaration else ''
    _, graph, inventory = _inventory(extra + declaration)
    site = next(site for site in graph.calls if site.chain == ['dep', 'Run'])
    assert site.caller == 'caller' and site.receiver_unbound is True
    assert graph.imports == {'dep': 'example/dep'}
    # Interface candidates are proved only for ordinary parameters, not named
    # results or concrete receiver types; those retain file-level loss.
    _assert_unbound_consumer(inventory, identity_loss=(
        'HandlerImpl' in declaration or declaration.startswith('func caller()')))


@pytest.mark.parametrize('declaration', [
    'dep := handler', 'var dep Handler = handler',
    'var ( dep Handler = handler )',
])
def test_visible_local_declaration_blocks_import_borrowing(declaration):
    _, graph, inventory = _inventory('func caller(handler Handler) { ' + declaration + '; dep.Run() }\n')
    assert [site.chain for site in graph.calls] == [['dep', 'Run']]
    assert graph.calls[0].receiver_unbound is True
    if declaration.startswith('var ('):
        assert graph.parse_errors and graph.quality_losses.get('parse_error') == 1
    _assert_unbound_consumer(inventory, identity_loss=True, extra_losses=(
        {'parse_error': 1} if declaration.startswith('var (') else {}))


@pytest.mark.parametrize('statement', [
    '{ dep := handler; dep.Run() }',
    'if dep := handler; dep != nil { dep.Run() }',
    'for dep := handler; dep != nil; { dep.Run(); break }',
    'for _, dep := range handlers { dep.Run() }',
])
def test_block_and_control_scope_exit_preserve_later_real_import(statement):
    _, graph, inventory = _inventory('func caller(handler Handler, handlers []Handler) {\n' + statement + '\ndep.Run()\n}\n')
    sites = [site for site in graph.calls if site.chain == ['dep', 'Run']]
    assert [site.receiver_unbound for site in sites] == [True, False]
    result = reachability.function_called(inventory, _TARGET.qualified_name)
    assert result.verdict is reachability.Verdict.CALLED
    assert result.evidence == (('sample.go', sites[1].line),)
    caller = _caller(inventory)
    assert reachability.call_lines_of(inventory, caller, _TARGET) == (sites[1].line,)


@pytest.mark.parametrize('declaration', ['dep := dep.New()', 'var dep = dep.New()'])
def test_initializer_rhs_uses_predeclaration_import_binding(declaration):
    _, graph, inventory = _inventory('func caller() {\n' + declaration + '\ndep.Run()\n}\n')
    assert [(site.chain, site.receiver_unbound) for site in graph.calls] == [
        (['dep', 'New'], False), (['dep', 'Run'], True)]
    assert reachability.function_called(inventory, 'example/dep.New').verdict is reachability.Verdict.CALLED
    assert reachability.function_called(inventory, _TARGET.qualified_name).verdict is reachability.Verdict.UNCERTAIN
    # The later value call deliberately loses callee identity. Its file-level
    # loss cannot prove absence for an unrelated target, despite the precise
    # earlier imported-call positive above.
    assert graph.quality_losses.get('callee_identity') == 1
    unrelated = reachability.function_called(inventory, 'example/dep.Unrelated')
    assert unrelated.verdict is reachability.Verdict.UNCERTAIN
    assert unrelated.evidence == ()
    assert ('sample.go', 'go_graph_identity_loss') in unrelated.uncertain_reasons


def test_sibling_functions_do_not_erase_the_unshadowed_import_call():
    _, graph, inventory = _inventory('func shadowed(dep Handler) { dep.Run() }\nfunc direct() { dep.Run() }\n')
    sites = [site for site in graph.calls if site.chain == ['dep', 'Run']]
    assert [site.receiver_unbound for site in sites] == [True, False]
    result = reachability.function_called(inventory, _TARGET.qualified_name)
    assert result.verdict is reachability.Verdict.CALLED and result.evidence == (('sample.go', sites[1].line),)
    callers = reachability.callers_of(inventory, _TARGET)
    assert {caller.name for caller in callers.definitive} == {'direct'}
    shadowed = _caller(inventory, 'shadowed')
    assert shadowed not in callers.definitive and shadowed not in callers.uncertain
    shadowed_callees = reachability.callees_of(inventory, shadowed)
    assert 'dep.Run' in shadowed_callees.uncertain and shadowed_callees.has_method_dispatch
    assert _TARGET not in reachability.callees_of(inventory, _caller(inventory, 'shadowed')).definitive


def test_function_literal_parameter_is_negative_binding_without_new_caller_identity():
    source, graph, inventory = _inventory('func caller() { callback := func(dep Handler) { dep.Run() }; _ = callback }\n')
    assert graph.calls == []
    unresolved, = graph.unresolved_calls
    assert unresolved.chain == ['dep', 'Run']
    assert unresolved.caller is None and unresolved.caller_unknown
    assert unresolved.reasons == ['caller_identity']
    observation, = graph.unresolved_call_observations
    assert source.encode()[observation['start_byte']:observation['end_byte']] == b'dep.Run()'
    assert observation['caller_status'] == 'unknown'
    result = reachability.function_called(inventory, _TARGET.qualified_name)
    assert result.verdict is reachability.Verdict.UNCERTAIN and result.evidence == ()
    assert ('sample.go', 'unresolved_call') in result.uncertain_reasons
    caller = _caller(inventory)
    callers = reachability.callers_of(inventory, _TARGET)
    callees = reachability.callees_of(inventory, caller)
    assert callers.definitive == callers.uncertain == ()
    assert callers.unresolved_files == callees.unresolved_files == ('sample.go',)
    assert _TARGET not in callees.definitive
    assert reachability.call_lines_of(inventory, caller, _TARGET) == ()


def test_nonshadowing_generic_function_keeps_original_import_observation():
    _, graph, inventory = _inventory('func caller[T any]() { dep.Run() }\n')
    assert [site.chain for site in graph.calls] == [['dep', 'Run']]
    assert graph.calls[0].receiver_unbound is False
    assert 'receiver_unbound' not in graph.to_dict()['calls'][0]
    assert reachability.function_called(inventory, _TARGET.qualified_name).verdict is reachability.Verdict.CALLED
    # The regex item extractor's generic declaration support is not claimed.


@pytest.mark.parametrize('marker', [None, 0, 'malformed', {}])
def test_malformed_explicit_negative_marker_cannot_supply_exact_import_ownership(marker):
    _, _, inventory = _inventory('func caller(dep Handler) { dep.Run() }\n')
    inventory['files'][0]['call_graph']['calls'][0]['receiver_unbound'] = marker
    _assert_unbound_consumer(inventory)


def test_binding_cap_keeps_raw_call_and_makes_ownership_unknown():
    declarations = ''.join(f'var local_{i} int; _ = local_{i}\n' for i in range(2001))
    _, graph, inventory = _inventory('func caller() {\n' + declarations + 'dep.Run()\n}\n')
    assert [site.chain for site in graph.calls] == [['dep', 'Run']]
    assert graph.calls[0].receiver_unbound is True
    _assert_unbound_consumer(inventory, identity_loss=True)


def test_scope_depth_cap_does_not_make_an_exact_or_absent_claim():
    _, graph, inventory = _inventory('func caller() {' + '{' * 65 + ' dep.Run() ' + '}' * 65 + '}\n')
    assert [site.chain for site in graph.calls] == [['dep', 'Run']]
    assert graph.calls[0].receiver_unbound is True
    _assert_unbound_consumer(inventory, identity_loss=True)


def test_negative_binding_cannot_load_old_persistent_fingerprint(monkeypatch):
    from core.analysis import _reach_cache
    _, _, inventory = _inventory('func caller(dep Handler) { dep.Run() }\n')
    # Test the consumer boundary independently: this is the existing negative
    # fact shape, not an attestation that a legacy graph carried fresh facts.
    inventory['files'][0]['call_graph']['calls'][0]['receiver_unbound'] = True
    def no_old_source_only_fingerprint(_inventory):
        raise AssertionError('new Go negative facts must bypass source-only old persistent cache')
    monkeypatch.setattr(_reach_cache, 'compute_fingerprint', no_old_source_only_fingerprint)
    _assert_unbound_consumer(inventory)


def test_absent_negative_field_on_unshadowed_neighbor_keeps_legacy_roundtrip():
    _, graph, inventory = _inventory('func caller() { dep.Run() }\n')
    raw = graph.to_dict()
    assert 'receiver_unbound' not in raw['calls'][0]
    assert call_graph.FileCallGraph.from_dict(raw).to_dict() == raw
    assert reachability.function_called(inventory, _TARGET.qualified_name).verdict is reachability.Verdict.CALLED
    caller = _caller(inventory)
    assert caller in reachability.callers_of(inventory, _TARGET).definitive
    assert _TARGET in reachability.callees_of(inventory, caller).definitive


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('which', [0, 1, 2])
def test_partial_diagnostic_pins_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], 'partial')
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()


def test_name_byte_cap_retains_call_as_unproved_binding():
    long_name = 'x' * 4097
    _, graph, inventory = _inventory('func caller(' + long_name + ' Handler) { dep.Run() }\n')
    assert [site.chain for site in graph.calls] == [['dep', 'Run']]
    assert graph.calls[0].receiver_unbound is True
    _assert_unbound_consumer(inventory, identity_loss=True)


def test_local_type_alias_cannot_borrow_the_import_namespace():
    body = ('type HandlerImpl struct{}\nfunc (h HandlerImpl) Run() {}\n'
            'func caller(handler HandlerImpl) { type dep = HandlerImpl; dep.Run(handler) }\n')
    _, graph, inventory = _inventory(body)
    site = next(site for site in graph.calls if site.chain == ['dep', 'Run'])
    assert site.receiver_unbound is True
    assert graph.quality_losses.get('registration_identity') == 1
    _assert_unbound_consumer(inventory, identity_loss=True,
                             extra_losses={'registration_identity': 1})


@pytest.mark.parametrize(('body', 'expected'), [
    ('func caller(handler Handler) { dep.Run(); dep := handler; dep.Run() }\n',
     [('known', False), ('unknown', True)]),
    ('func caller(handler Handler) { { dep := handler; dep.Run() }; dep.Run() }\n',
     [('unknown', True), ('known', False)]),
    ('func caller(handler Handler) { if dep := handler; dep != nil { dep.Run() }; dep.Run() }\n',
     [('unknown', True), ('known', False)]),
    ('func caller() { var dep = dep.New(); dep.Run() }\n',
     [('known', False), ('unknown', True)]),
    ('func caller(dep Handler) { dep.Run() }\n', [('candidate', True)]),
    ('func caller(dep func()) { dep() }\n', [('unknown', False)]),
    ('func caller() {' + '{' * 65 + ' dep.Run() ' + '}' * 65 + '}\n',
     [('unknown', True)]),
    ('func caller(handler Handler) { type dep = Handler; dep.Run(handler) }\n',
     [('unknown', True)]),
])
def test_callee_status_uses_current_lexical_import_binding(body, expected):
    _, graph, _ = _inventory(body)
    sites = [site for site in graph.calls if site.chain and site.chain[0] == 'dep']
    assert [(site.callee_status, site.receiver_unbound) for site in sites] == expected
    assert all(site.caller == 'caller' and site.caller_status == 'known'
               and site.caller_definition_id for site in sites)
