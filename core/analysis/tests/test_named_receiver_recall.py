"""One cause: a regular Python method receiver need not be named self."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package

_PIN_NAMES = ('ANALYSIS_NAMED_RECEIVER_ROOT', 'ANALYSIS_NAMED_RECEIVER_PRODUCER_SHA',
              'ANALYSIS_NAMED_RECEIVER_CONSUMER_SHA')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(m.__file__).resolve() for m in (inventory, package)]
    assert actual == [root / 'core/inventory/call_graph.py',
                      root / 'core/analysis/package_callgraph.py']
    pins = tuple(os.environ.get(key) for key in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty named receiver diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(p.read_bytes()).hexdigest() for p in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _build(body='this.run()', *, signature='this, replacement=None, condition=False',
           decorator='', method='caller', prefix='', suffix='', wire_edit=None, items_edit=None):
    source = (prefix + 'class Other:\n    def run(self): pass\n'
              'class C:\n    def run(self): pass\n'
              + ('    ' + decorator + '\n' if decorator else '')
              + '    def ' + method + '(' + signature + '):\n'
              + '\n'.join('        ' + line for line in body.splitlines()) + '\n' + suffix)
    return _assemble(source, wire_edit, items_edit)


def _assemble(source, wire_edit=None, items_edit=None):
    raw = inventory.extract_call_graph_python(source)
    wire = raw.to_dict()
    assert inventory.FileCallGraph.from_dict(wire).to_dict() == wire
    if wire_edit is not None:
        wire_edit(wire)
    items = [item.to_dict() for item in PythonExtractor().extract('pkg/model.py', source)]
    if items_edit is not None:
        items_edit(items)
    payload = {'files': [{'path': 'pkg/model.py', 'language': 'python',
        'items': items, 'call_graph': wire}]}
    original = copy.deepcopy(payload)
    graph = package.build_package_callgraph(payload)
    assert payload == original
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    return raw, graph


def _targets(graph, method='caller'):
    nodes = {n.node_id: n for n in graph.nodes}
    callers = {n.node_id for n in graph.nodes
               if n.class_name == 'C' and n.name == 'C.' + method}
    assert len(callers) == 1, 'fixture must contain the actual qualified method caller'
    assert any(n.class_name == 'C' and n.name == 'C.run' for n in graph.nodes)
    return [(nodes[e.dst].class_name, nodes[e.dst].name, e.tier, e.lines)
            for e in graph.edges if e.src in callers and nodes[e.dst].name.endswith('.run')]


@pytest.mark.parametrize('name', ['this', 'instance', 'obj', 'receiver', 'é', 'str', 'C'])
def test_first_positional_parameter_recovers_original_package_method_edge(name):
    raw, graph = _build(name + '.run()', signature=name + ', replacement=None, condition=False')
    site = next(s for s in raw.calls if s.chain == [name, 'run'])
    # Primary package behavior first: no metadata assertion can hide a missed edge.
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]
    assert site.receiver_class == 'C'
    assert getattr(site, 'receiver_parameter', None) == name
    assert not site.receiver_unbound


@pytest.mark.parametrize('signature', ['this, /', 'this=None'])
def test_positional_only_and_defaulted_receiver_have_same_binding(signature):
    raw, graph = _build(signature=signature)
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]


def test_module_import_with_same_spelling_does_not_replace_method_parameter():
    raw, graph = _build(prefix='import pkg.worker as this\n')
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]
    assert not any(c.line == site.line and c.target == 'pkg.worker.run' for c in graph.external_calls)
    assert raw.imports == {'this': 'pkg.worker'}


@pytest.mark.parametrize('body', [
    'this = Other()\nthis.run()',
    'if condition:\n    this = Other()\nthis.run()',
    'del this\nthis.run()',
    'this.run = replacement\nthis.run()',
    'del this.run\nthis.run()',
    'setattr(this, "run", replacement)\nthis.run()',
    'delattr(this, "run")\nthis.run()',
    'this.__class__ = Other\nthis.run()',
    'this.__dict__.update(run=replacement)\nthis.run()',
    'this.__dict__["run"] = replacement\nthis.run()',
    'this.__dict__ = {"run": replacement}\nthis.run()',
])
def test_visible_ownership_changes_never_promote_the_written_parameter(body):
    raw, graph = _build(body)
    assert _targets(graph) == []
    sites = [s for s in raw.calls if s.chain == ['this', 'run']]
    assert sites
    assert all(getattr(s, 'receiver_parameter', None) is None for s in sites)
    assert any(c.chain == ('this', 'run') for c in graph.unresolved_calls)


@pytest.mark.parametrize('decorator,signature,method', [
    ('@staticmethod', 'this', 'caller'),
    ('@classmethod', 'this', 'caller'),
    ('@unknown_decorator', 'this', 'caller'),
    ('', '*this', 'caller'),
    ('', '*, this', 'caller'),
    ('', 'this', '__new__'),
    ('', 'this', '__init_subclass__'),
    ('', 'this', '__class_getitem__'),
])
def test_unproved_receiver_contexts_keep_original_unknown(decorator, signature, method):
    raw, graph = _build(decorator=decorator, signature=signature, method=method)
    assert _targets(graph, method) == []
    assert all(getattr(s, 'receiver_parameter', None) is None
               for s in raw.calls if s.chain == ['this', 'run'])


def test_nested_nonlocal_receiver_call_is_not_an_outer_method_body_site():
    raw, graph = _build('def inner():\n    nonlocal this\n    this.run()')
    assert _targets(graph) == []
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert site.caller == 'inner'
    assert getattr(site, 'receiver_parameter', None) is None
    assert any(c.line == site.line and c.chain == ('this', 'run') for c in graph.unresolved_calls)


@pytest.mark.parametrize('value', [None, False, True, 1, '', 'other', 'class', [], {}, 'x' * 513])
def test_missing_or_malformed_positive_parameter_never_upgrades_legacy_hint(value):
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['this', 'run']:
                call['receiver_class'] = 'C'
                call.pop('receiver_parameter', None)
                if value is not None:
                    call['receiver_parameter'] = value
    _raw, graph = _build(wire_edit=mutate)
    assert _targets(graph) == []
    assert any(c.chain == ('this', 'run') for c in graph.unresolved_calls)


def test_positive_parameter_without_source_class_hint_is_partial_not_evidence():
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['this', 'run']:
                call['receiver_parameter'] = 'this'
                call.pop('receiver_class', None)
    _raw, graph = _build(wire_edit=mutate)
    assert _targets(graph) == []


def test_legacy_self_positive_keeps_default_wire_shape_and_tier():
    raw, graph = _build('self.run()', signature='self')
    site = next(s for s in raw.calls if s.chain == ['self', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]
    assert all('receiver_parameter' not in c for c in raw.to_dict()['calls'])


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PIN_NAMES:
        monkeypatch.delenv(key, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for key in _PIN_NAMES:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match='partial or empty'):
        _assert_original_origins()


@pytest.mark.parametrize('source', [
    'if condition:\n class C:\n  def run(self): pass\n  def caller(this): this.run()\n',
    'class C:\n def run(self): pass\n if condition:\n  def caller(this): this.run()\n',
    'def outer():\n class C:\n  def run(self): pass\n  def caller(this): this.run()\n',
    '@unknown_class_decorator\nclass C:\n def run(self): pass\n def caller(this): this.run()\n',
    'class C(metaclass=unknown_metaclass):\n def run(self): pass\n def caller(this): this.run()\n',
    'class Base: pass\nclass C(Base):\n def run(self): pass\n def caller(this): this.run()\n',
    'class C:\n def run(self): pass\ndef caller(this): this.run()\n',
])
def test_non_direct_or_unproved_class_context_has_no_fresh_parameter_evidence(source):
    raw, graph = _assemble(source)
    sites = [s for s in raw.calls if s.chain == ['this', 'run']]
    assert sites, 'original producer must retain the actual call observation'
    targets = {n.node_id for n in graph.nodes
               if n.class_name == 'C' and n.name.endswith('.run')}
    assert targets, 'original inventory must retain the actual target method'
    assert not [e for e in graph.edges if e.dst in targets]
    assert all(getattr(s, 'receiver_parameter', None) is None for s in sites)


def test_homonymous_class_owners_cannot_acquire_a_parameter_proof():
    raw, graph = _build(suffix='class C:\n    def run(self): pass\n')
    assert _targets(graph) == []
    assert all(getattr(s, 'receiver_parameter', None) is None
               for s in raw.calls if s.chain == ['this', 'run'])


def test_duplicate_target_methods_are_ambiguous_not_convention_fanout():
    source = ('class C:\n def run(self): pass\n def run(self): pass\n'
              ' def caller(this): this.run()\n')
    _raw, graph = _assemble(source)
    assert _targets(graph) == []


def test_global_root_without_receiver_parameter_is_not_a_method_receiver():
    _raw, graph = _build('global this\nthis.run()', signature='other')
    assert _targets(graph) == []


def test_contradictory_class_hint_does_not_override_source_caller_class():
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['this', 'run']:
                call['receiver_parameter'] = 'this'
                call['receiver_class'] = 'Other'
    _raw, graph = _build(wire_edit=mutate)
    assert _targets(graph) == []


@pytest.mark.parametrize('negative', [True, None, 1, 'false'])
def test_negative_or_malformed_ownership_evidence_wins_over_parameter(negative):
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['this', 'run']:
                call['receiver_parameter'] = 'this'
                call['receiver_class'] = 'C'
                call['receiver_unbound'] = negative
    _raw, graph = _build(wire_edit=mutate)
    assert _targets(graph) == []


def test_sticky_import_channel_loss_cannot_be_bypassed_by_parameter():
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['this', 'run']:
                call['receiver_parameter'] = 'this'
                call['receiver_class'] = 'C'
        wire['scoped_import_calls'] = []
        wire['scoped_import_receipt'] = {'version': 1, 'count': 1}
    _raw, graph = _build(wire_edit=mutate)
    assert _targets(graph) == []


def _site_targets(graph, line):
    targets = {n.node_id for n in graph.nodes
               if n.class_name == 'C' and n.name == 'C.run'}
    assert targets, 'actual qualified target must exist even for rejected evidence'
    return [edge for edge in graph.edges if edge.dst in targets and line in edge.lines]


@pytest.mark.parametrize('piece', ['parameter', 'row', 'receipt'])
def test_each_required_positive_evidence_piece_is_mandatory(piece):
    def mutate(wire):
        if piece == 'parameter':
            for call in wire['calls']:
                if call['chain'] == ['this', 'run']:
                    call.pop('receiver_parameter', None)
                    call['receiver_class'] = 'C'
        elif piece == 'row':
            wire['scoped_import_calls'] = []
        else:
            wire.pop('scoped_import_receipt', None)
    _raw, graph = _build(wire_edit=mutate)
    assert _targets(graph) == []


@pytest.mark.parametrize('change', ['caller', 'line', 'root', 'nonempty_target'])
def test_coherent_but_contradictory_matched_rows_remain_unknown(change):
    def mutate(wire):
        for index, call in enumerate(wire['calls']):
            if call['chain'] != ['this', 'run']:
                continue
            call['receiver_parameter'] = 'this'
            call['receiver_class'] = 'C'
            rows = wire.setdefault('scoped_import_calls', [])
            site = next((row for row in rows if row['call_index'] == index), None)
            if site is None:
                site = {'call_index': index, 'line': call['line'],
                        'caller': call.get('caller'), 'chain': list(call['chain']),
                        'import_target': ''}
                rows.append(site)
            if change == 'caller':
                call['caller'] = site['caller'] = 'run'
            elif change == 'line':
                call['line'] = site['line'] = 1
            elif change == 'root':
                call['chain'][0] = site['chain'][0] = 'class'
                call['receiver_parameter'] = 'class'
            else:
                site['import_target'] = 'pkg.elsewhere.run'
            wire['scoped_import_receipt'] = {'version': 1, 'count': len(rows)}
    raw, graph = _build(wire_edit=mutate)
    line = 1 if change == 'line' else next(s.line for s in raw.calls if s.chain == ['this', 'run'])
    assert _site_targets(graph, line) == []
    assert not [call for call in graph.external_calls if call.line == line]
    assert any(call.line == line for call in graph.unresolved_calls)


@pytest.mark.parametrize('decorator,signature,method', [
    ('@staticmethod', 'C', 'caller'), ('@classmethod', 'C', 'caller'),
    ('@unknown_decorator', 'C', 'caller'), ('', '*C', 'caller'),
    ('', '*, C', 'caller'), ('', 'C', '__new__'),
    ('', 'C', '__init_subclass__'), ('', 'C', '__class_getitem__'),
])
def test_excluded_formal_parameter_cannot_fall_back_to_class_namespace(decorator, signature, method):
    raw, graph = _build('C.run()', signature=signature, decorator=decorator, method=method)
    site = next(s for s in raw.calls if s.chain == ['C', 'run'])
    assert _targets(graph, method) == []
    assert getattr(site, 'receiver_parameter', None) is None
    assert any(call.line == site.line and call.chain == ('C', 'run') for call in graph.unresolved_calls)


@pytest.mark.parametrize('binding', [
    'caller = staticmethod(caller)', 'caller = classmethod(caller)',
    'caller = property(caller)', 'caller = replacement', 'del caller',
    'from helpers import caller', 'import helpers as caller',
    'if condition:\n    caller = staticmethod(caller)',
])
def test_direct_class_namespace_descriptor_changes_disprove_fresh_parameter(binding):
    source = ('class C:\n def run(self): pass\n'
              ' def caller(this): this.run()\n'
              + '\n'.join(' ' + line for line in binding.splitlines()) + '\n')
    raw, graph = _assemble(source)
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert _targets(graph) == []
    assert getattr(site, 'receiver_parameter', None) is None


def test_conditional_redefinition_is_not_a_unique_class_method_binding():
    source = ('class C:\n def run(self): pass\n def caller(this): this.run()\n'
              ' if condition:\n  def caller(other): pass\n')
    raw, graph = _assemble(source)
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert _site_targets(graph, site.line) == []
    assert getattr(site, 'receiver_parameter', None) is None


def test_unrelated_class_attribute_does_not_change_direct_method_descriptor():
    source = ('class C:\n sentinel = 1\n def run(self): pass\n'
              ' def caller(this): this.run()\n')
    raw, graph = _assemble(source)
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]


@pytest.mark.parametrize('body', [
    'this.data.update(run=replacement)\nthis.run()',
    'this.__dict__.get("run")\nthis.run()',
    'this.__dict__["cache"]["run"] = replacement\nthis.run()',
])
def test_unrelated_nested_data_and_read_only_namespace_neighbors_preserve_receiver(body):
    raw, graph = _build(body)
    site = next(s for s in raw.calls if s.chain == ['this', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]


def test_ordinary_class_qualified_call_without_parameter_shadow_keeps_static_tier():
    raw, graph = _build('C.run(self)', signature='self')
    site = next(s for s in raw.calls if s.chain == ['C', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_static', (site.line,))]
    assert getattr(site, 'receiver_parameter', None) is None


def test_named_receiver_row_cap_degrades_without_legacy_fallback(monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.setattr(inventory, '_SCOPED_IMPORT_CALL_CAP', 1)
        raw, graph = _build('this.run()\nthis.run()')
    assert _targets(graph) == []
    assert raw.scoped_import_loss


def test_new_parameter_storage_is_charged_byte_aware():
    import sys
    first = 'α' * 512
    separate = (' ' + first)[1:]
    assert separate == first and separate is not first
    call = inventory.CallSite(line=1, chain=[first, 'run'], caller='caller',
                              receiver_class='C', receiver_parameter=separate)
    owned = [call, call.chain, call.argument_identifiers, call.line,
             *call.chain, call.caller, call.receiver_class, separate]
    unique = {id(value): value for value in owned}
    minimum = sum(sys.getsizeof(value) for value in unique.values())
    assert inventory._est_call_sites([call]) >= minimum


def _all_run_edges_at_line(graph, line):
    targets = {node.node_id for node in graph.nodes if node.name.endswith('.run')}
    assert targets, 'fixture must contain actual qualified run targets'
    return [edge for edge in graph.edges if edge.dst in targets and line in edge.lines]


def test_other_existing_class_with_same_bare_caller_cannot_supply_a_hint_proof():
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['this', 'run']:
                call['receiver_parameter'] = 'this'
                call['receiver_class'] = 'D'
    raw, graph = _build(suffix='class D:\n def run(self): pass\n def caller(other): pass\n',
                        wire_edit=mutate)
    site = next(site for site in raw.calls if site.chain == ['this', 'run'])
    assert any(node.class_name == 'D' and node.name == 'D.caller' for node in graph.nodes)
    assert _all_run_edges_at_line(graph, site.line) == []
    assert any(call.line == site.line for call in graph.unresolved_calls)


def test_same_bare_nested_caller_cannot_be_chosen_by_receiver_hint():
    source = ('class C:\n def run(self): pass\n def caller(this):\n'
              '  def caller(inner):\n   this.run()\n')
    def mutate(wire):
        rows = []
        for index, call in enumerate(wire['calls']):
            if call['chain'] == ['this', 'run']:
                call['receiver_parameter'] = 'this'
                call['receiver_class'] = 'C'
                rows.append({'call_index': index, 'line': call['line'],
                             'caller': call.get('caller'), 'chain': list(call['chain']),
                             'import_target': ''})
        wire['scoped_import_calls'] = rows
        wire['scoped_import_receipt'] = {'version': 1, 'count': len(rows)}
    raw, graph = _assemble(source, mutate)
    site = next(site for site in raw.calls if site.chain == ['this', 'run'])
    candidates = [node for node in graph.nodes
                  if node.name.rsplit('.', 1)[-1] == 'caller'
                  and node.line <= site.line <= (node.end_line or node.line)]
    assert len(candidates) >= 2, 'real inventory must expose the physical span ambiguity'
    assert _all_run_edges_at_line(graph, site.line) == []
    assert any(call.line == site.line for call in graph.unresolved_calls)


@pytest.mark.parametrize('field,value', [
    ('line_end', None), ('line_end', '999'), ('line_end', True), ('line_end', -1),
    ('line_start', None), ('line_start', '1'), ('line_start', True), ('line_start', -1),
])
def test_unavailable_or_coerced_definition_span_cannot_prove_named_receiver(field, value):
    def mutate(items):
        selected = [item for item in items if item['name'] == 'caller'
                    and item.get('metadata', {}).get('class_name') == 'C']
        assert len(selected) == 1
        selected[0][field] = value
    raw, graph = _build(items_edit=mutate)
    site = next(site for site in raw.calls if site.chain == ['this', 'run'])
    assert _all_run_edges_at_line(graph, site.line) == []
    assert any(call.line == site.line for call in graph.unresolved_calls)


def test_class_shadowing_receiver_parameter_also_requires_its_positive_field():
    def mutate(wire):
        for call in wire['calls']:
            if call['chain'] == ['C', 'run']:
                call['receiver_class'] = 'C'
                call.pop('receiver_parameter', None)
    raw, graph = _build('C.run()', signature='C', wire_edit=mutate)
    site = next(site for site in raw.calls if site.chain == ['C', 'run'])
    assert _all_run_edges_at_line(graph, site.line) == []


@pytest.mark.parametrize('bad', [None, False, True, 1, [], {}, '', 'other'])
def test_new_malformed_parameter_field_roundtrip_stays_negative(bad):
    raw, _graph = _build()
    wire = raw.to_dict()
    for call in wire['calls']:
        if call['chain'] == ['this', 'run']:
            call['receiver_parameter'] = bad
            call['receiver_class'] = 'C'
    restored = inventory.FileCallGraph.from_dict(wire)
    site = next(site for site in restored.calls if site.chain == ['this', 'run'])
    assert getattr(site, 'receiver_parameter', None) is None
    assert site.receiver_unbound
    row = next(row for row in restored.to_dict()['calls'] if row['chain'] == ['this', 'run'])
    assert row['receiver_unbound'] is True
    assert 'receiver_parameter' not in row


def test_regular_async_method_parameter_uses_same_convention_binding():
    source = ('class C:\n def run(self): pass\n'
              ' async def caller(this):\n  this.run()\n')
    raw, graph = _assemble(source)
    site = next(site for site in raw.calls if site.chain == ['this', 'run'])
    assert _targets(graph) == [('C', 'C.run', 'resolved_convention', (site.line,))]


def test_local_alias_of_parameter_is_not_inferred_without_a_separate_identity_fact():
    raw, graph = _build('alias = this\nalias.run()')
    site = next(site for site in raw.calls if site.chain == ['alias', 'run'])
    assert _all_run_edges_at_line(graph, site.line) == []
    assert getattr(site, 'receiver_parameter', None) is None


def test_oversized_positive_parameter_input_is_sticky_loss_not_one_lucky_row():
    def mutate(wire):
        call = next(row for row in wire['calls'] if row['chain'] == ['this', 'run'])
        call = dict(call, receiver_parameter='this', receiver_class='C')
        wire['calls'] = [copy.deepcopy(call) for _ in range(inventory._SCOPED_IMPORT_CALL_CAP + 1)]
        wire['scoped_import_calls'] = [{'call_index': 0, 'line': call['line'],
            'caller': call.get('caller'), 'chain': list(call['chain']), 'import_target': ''}]
        wire['scoped_import_receipt'] = {'version': 1, 'count': 1}
    raw, graph = _build(wire_edit=mutate)
    site = next(site for site in raw.calls if site.chain == ['this', 'run'])
    assert _all_run_edges_at_line(graph, site.line) == []


@pytest.mark.parametrize('source', [
    'if condition:\n class C:\n  def run(self): pass\n  def caller(C): C.run()\n',
    'class C:\n def run(self): pass\n if condition:\n  def caller(C): C.run()\n',
    'def outer():\n class C:\n  def run(self): pass\n  def caller(C): C.run()\n',
])
def test_excluded_class_context_formals_still_block_global_class_fallback(source):
    raw, graph = _assemble(source)
    site = next(site for site in raw.calls if site.chain == ['C', 'run'])
    assert _all_run_edges_at_line(graph, site.line) == []
    assert getattr(site, 'receiver_parameter', None) is None
    assert any(call.line == site.line for call in graph.unresolved_calls)
