"""One cause: visible namespace dictionary writes invalidate callee identity."""

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import package_callgraph as package
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor

_PIN_NAMES = ('ANALYSIS_NAMESPACE_ROOT', 'ANALYSIS_NAMESPACE_INVENTORY_SHA',
              'ANALYSIS_NAMESPACE_PACKAGE_SHA')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve() for module in (inventory, package)]
    assert actual == [root / 'core/inventory/call_graph.py',
                      root / 'core/analysis/package_callgraph.py']
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty namespace diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest()
                for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _build_sources(sources):
    raw, records = {}, []
    for path, content in sources.items():
        observed = inventory.extract_call_graph_python(content)
        wire = observed.to_dict()
        assert inventory.FileCallGraph.from_dict(wire).to_dict() == wire
        raw[path] = observed
        records.append({'path': path, 'language': 'python',
                        'items': [item.to_dict() for item in
                                  PythonExtractor().extract(path, content)],
                        'call_graph': wire})
    payload = {'files': records}
    original = copy.deepcopy(payload)
    result = package.build_package_callgraph(payload)
    assert payload == original
    assert package.PackageCallGraph.from_dict(result.to_dict()).edges == result.edges
    return raw, result


def _node(graph, path, name):
    matches = [node for node in graph.nodes
               if node.file_path == path and node.name == name]
    assert len(matches) == 1, (path, name, [(n.file_path, n.name) for n in graph.nodes])
    return matches[0]


def _edges(graph, caller_path, caller_name, target_path, target_name):
    # Guard the actual qualified caller/target identities before an absence
    # check, so a bare-name mistake cannot vacuously pass a negative.
    caller = _node(graph, caller_path, caller_name)
    target = _node(graph, target_path, target_name)
    return [(edge.tier, edge.lines) for edge in graph.edges
            if edge.src == caller.node_id and edge.dst == target.node_id]


def _import_fixture(statement):
    source = ('def caller(replacement=None):\n'
              '    import pkg.worker as local\n'
              + '\n'.join('    ' + line for line in statement.splitlines())
              + '\n    local.run()\n')
    raw, graph = _build_sources({
        'pkg/worker.py': "cache = {}\ndata = {}\ndef run(): return 1\n",
        'pkg/consumer.py': source,
    })
    observed = raw['pkg/consumer.py']
    sites = [site for site in observed.calls
             if site.caller == 'caller' and site.chain == ['local', 'run']]
    assert len(sites) == 1
    assert observed.imports == {'local': 'pkg.worker'}
    return observed, graph, sites[0]


def _receiver_fixture(statement):
    source = ('class C:\n    data = {}\n    def run(self): pass\n'
              '    def caller(self, replacement=None):\n'
              + '\n'.join('        ' + line for line in statement.splitlines())
              + '\n        self.run()\n')
    raw, graph = _build_sources({'pkg/model.py': source})
    observed = raw['pkg/model.py']
    sites = [site for site in observed.calls
             if site.caller == 'caller' and site.chain == ['self', 'run']]
    assert len(sites) == 1
    assert sites[0].receiver_class == 'C'  # raw lexical hint stays intact.
    return observed, graph, sites[0]


_MUTATORS = (
    'update(run=replacement)',
    '__setitem__("run", replacement)',
    '__ior__({"run": replacement})',
    'pop("run", None)',
    '__delitem__("run")',
    'clear()',
    'popitem()',
    'setdefault("run", replacement)',
)


@pytest.mark.parametrize('operation', _MUTATORS)
def test_import_namespace_mutation_cannot_originate_old_imported_target(operation):
    raw, graph, site = _import_fixture('local.__dict__.' + operation)
    # The original package API is the primary behavioral oracle. In
    # particular update(run=replacement) must not retain worker.run.
    assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == []
    scoped = [row for row in raw.scoped_import_calls
              if row['line'] == site.line and row['chain'] == ['local', 'run']]
    assert len(scoped) == 1 and scoped[0]['import_target'] == ''
    assert any(call.file_path == 'pkg/consumer.py' and call.line == site.line
               and call.chain == ('local', 'run') for call in graph.unresolved_calls)


@pytest.mark.parametrize('statement', (
    *('self.__dict__.' + operation for operation in _MUTATORS),
    'self.__dict__["run"] = replacement',
    'del self.__dict__["run"]',
    'self.__dict__ = {"run": replacement}',
    'del self.__dict__',
))
def test_receiver_namespace_mutation_cannot_originate_old_convention_target(statement):
    _, graph, site = _receiver_fixture(statement)
    assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == []
    assert site.receiver_unbound is True
    assert any(call.file_path == 'pkg/model.py' and call.line == site.line
               and call.chain == ('self', 'run') for call in graph.unresolved_calls)


@pytest.mark.parametrize('statement', (
    'local.__dict__.get("run")',
    'local.__dict__.copy()',
    'local.data.update(value=replacement)',
    'local.__dict__["cache"].update(value=replacement)',
    'def dormant():\n    local.__dict__.update(run=replacement)',
    'def inner(local):\n    local.__dict__.update(run=replacement)',
))
def test_import_reads_nested_data_and_unexecuted_body_keep_real_static_edge(statement):
    raw, graph, site = _import_fixture(statement)
    assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == [
        (package.TIER_RESOLVED_STATIC, (site.line,)),
    ]
    scoped = [row for row in raw.scoped_import_calls
              if row['line'] == site.line and row['chain'] == ['local', 'run']]
    assert len(scoped) == 1 and scoped[0]['import_target'] == 'pkg.worker.run'


@pytest.mark.parametrize('statement', (
    'self.__dict__.get("run")',
    'self.__dict__.copy()',
    'self.data.update(value=replacement)',
    'self.__dict__["cache"].update(value=replacement)',
    'self.__dict__["cache"]["run"] = replacement',
    'self.data["run"] = replacement',
    'def dormant():\n    self.__dict__.update(run=replacement)',
))
def test_receiver_reads_nested_data_and_unexecuted_body_keep_real_convention_edge(statement):
    _, graph, site = _receiver_fixture(statement)
    assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == [
        (package.TIER_RESOLVED_CONVENTION, (site.line,)),
    ]
    assert site.receiver_unbound is False


@pytest.mark.parametrize('header', (
    'def inner(value={effect}):',
    'def inner(*, value={effect}):',
))
def test_import_header_namespace_write_is_part_of_enclosing_scope(header):
    _, graph, site = _import_fixture(
        header.format(effect='local.__dict__.update(run=replacement)') + '\n    pass')
    assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == []
    assert any(call.line == site.line and call.chain == ('local', 'run')
               for call in graph.unresolved_calls)


@pytest.mark.parametrize('header', (
    'def inner(value={effect}):',
    'def inner(*, value={effect}):',
))
def test_receiver_header_namespace_write_is_part_of_enclosing_scope(header):
    _, graph, site = _receiver_fixture(
        header.format(effect='self.__dict__.update(run=replacement)') + '\n    pass')
    assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == []
    assert site.receiver_unbound is True


def test_sibling_local_namespace_mutation_does_not_poison_other_import_scope():
    source = ('def alpha(replacement):\n    import pkg.worker as local\n'
              '    local.__dict__.update(run=replacement)\n    local.run()\n'
              'def beta():\n    import pkg.other as local\n    local.run()\n')
    _, graph = _build_sources({'pkg/worker.py': 'def run(): return 1\n',
                              'pkg/other.py': 'def run(): return 2\n',
                              'pkg/consumer.py': source})
    assert _edges(graph, 'pkg/consumer.py', 'alpha', 'pkg/worker.py', 'run') == []
    assert _edges(graph, 'pkg/consumer.py', 'beta', 'pkg/other.py', 'run') == [
        (package.TIER_RESOLVED_STATIC, (7,)),
    ]


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


def test_partial_diagnostic_pins_refuse(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
    with pytest.raises(AssertionError, match='partial or empty'):
        _assert_original_origins()


def _eager_class_import_fixture(body, header='class Eager:'):
    source = ('def caller(replacement=None):\n'
              '    import pkg.worker as local\n    import pkg.other as other\n'
              '    ' + header + '\n'
              + '\n'.join('        ' + line for line in body.splitlines())
              + '\n    local.run()\n')
    raw, graph = _build_sources({
        'pkg/worker.py': 'cache = {}\ndata = {}\ndef run(): return 1\n',
        'pkg/other.py': 'data = {}\ndef run(): return 2\n',
        'pkg/consumer.py': source,
    })
    observed = raw['pkg/consumer.py']
    sites = [site for site in observed.calls
             if site.caller == 'caller' and site.chain == ['local', 'run']]
    assert len(sites) == 1
    return observed, graph, sites[0]


def _eager_class_receiver_fixture(body, header='class Eager:'):
    source = ('class C:\n    data = {}\n    def run(self): pass\n'
              '    def caller(self, replacement=None):\n'
              '        import pkg.other as other\n'
              '        ' + header + '\n'
              + '\n'.join('            ' + line for line in body.splitlines())
              + '\n        self.run()\n')
    raw, graph = _build_sources({
        'pkg/other.py': 'data = {}\ndef run(): return 2\n',
        'pkg/model.py': source,
    })
    observed = raw['pkg/model.py']
    sites = [site for site in observed.calls
             if site.caller == 'caller' and site.chain == ['self', 'run']]
    assert len(sites) == 1 and sites[0].receiver_class == 'C'
    return observed, graph, sites[0]


@pytest.mark.parametrize('body', (
    'local.__dict__.update(run=replacement)',
    'lazy = (x for x in (local.__dict__.update(run=replacement), ())[1])',
    '[local.__dict__.update(run=replacement) for _ in (0,)]',
    '{local.__dict__.update(run=replacement) for _ in (0,)}',
    '{0: local.__dict__.update(run=replacement) for _ in (0,)}',
    'lazy = lambda value=local.__dict__.update(run=replacement): value',
    'local.__dict__["run"] = replacement',
    'def inner(value=local.__dict__.update(run=replacement)):\n    pass',
    'def inner(*, value=local.__dict__.update(run=replacement)):\n    pass',
    'class Inner:\n    local.__dict__.update(run=replacement)',
    '(lambda: local.__dict__.update(run=replacement))()',
    'alias = local\nalias.__dict__.update(run=replacement)',
    'local = other\nlocal.__dict__.update(run=replacement)',
))
def test_eager_class_import_namespace_effect_cannot_originate_outer_target(body):
    raw, graph, site = _eager_class_import_fixture(body)
    assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == []
    scoped = [row for row in raw.scoped_import_calls
              if row['line'] == site.line and row['chain'] == ['local', 'run']]
    assert len(scoped) == 1 and scoped[0]['import_target'] == ''
    assert any(call.file_path == 'pkg/consumer.py' and call.line == site.line
               and call.chain == ('local', 'run') for call in graph.unresolved_calls)


@pytest.mark.parametrize('body', (
    'self.__dict__.update(run=replacement)',
    'lazy = (x for x in (self.__dict__.update(run=replacement), ())[1])',
    '[self.__dict__.update(run=replacement) for _ in (0,)]',
    '{self.__dict__.update(run=replacement) for _ in (0,)}',
    '{0: self.__dict__.update(run=replacement) for _ in (0,)}',
    'lazy = lambda value=self.__dict__.update(run=replacement): value',
    'self.__dict__["run"] = replacement',
    'self.__dict__ = {"run": replacement}',
    'def inner(value=self.__dict__.update(run=replacement)):\n    pass',
    'def inner(*, value=self.__dict__.update(run=replacement)):\n    pass',
    'class Inner:\n    self.__dict__.update(run=replacement)',
    '(lambda: self.__dict__.update(run=replacement))()',
    'alias = self\nalias.__dict__.update(run=replacement)',
    'self = other\nself.__dict__.update(run=replacement)',
))
def test_eager_class_receiver_namespace_effect_cannot_originate_outer_target(body):
    _, graph, site = _eager_class_receiver_fixture(body)
    assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == []
    assert site.receiver_unbound is True
    assert any(call.file_path == 'pkg/model.py' and call.line == site.line
               and call.chain == ('self', 'run') for call in graph.unresolved_calls)


@pytest.mark.parametrize('body', (
    'local = 0',
    'alias = local',
    'import pkg.other as local',
    'def dormant():\n    local.__dict__.update(run=replacement)',
    'lazy = lambda: local.__dict__.update(run=replacement)',
    'lazy = (local.__dict__.update(run=replacement) for _ in ())',
    'lazy = (local.__dict__.update(run=replacement) for _ in (0,))',
    'local.__dict__["cache"]["run"] = replacement',
    'other.__dict__.update(run=replacement)',
    'local.data.update(value=replacement)',
))
def test_class_local_bindings_and_separate_effects_keep_outer_import_edge(body):
    raw, graph, site = _eager_class_import_fixture(body)
    assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == [
        (package.TIER_RESOLVED_STATIC, (site.line,)),
    ]
    scoped = [row for row in raw.scoped_import_calls
              if row['line'] == site.line and row['chain'] == ['local', 'run']]
    assert len(scoped) == 1 and scoped[0]['import_target'] == 'pkg.worker.run'


@pytest.mark.parametrize('body', (
    'self = 0',
    'alias = self',
    'def dormant():\n    self.__dict__.update(run=replacement)',
    'lazy = lambda: self.__dict__.update(run=replacement)',
    'lazy = (self.__dict__.update(run=replacement) for _ in ())',
    'lazy = (self.__dict__.update(run=replacement) for _ in (0,))',
    'self.__dict__["cache"]["run"] = replacement',
    'other.__dict__.update(run=replacement)',
    'self.data.update(value=replacement)',
))
def test_class_local_bindings_and_separate_effects_keep_outer_receiver_edge(body):
    _, graph, site = _eager_class_receiver_fixture(body)
    assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == [
        (package.TIER_RESOLVED_CONVENTION, (site.line,)),
    ]
    assert site.receiver_unbound is False


@pytest.mark.parametrize('kind', ('import', 'receiver'))
def test_class_header_namespace_write_still_refuses_outer_identity(kind):
    if kind == 'import':
        _, graph, site = _eager_class_import_fixture(
            'pass', 'class Eager(local.__dict__.update(run=replacement) or object):')
        assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == []
        assert any(call.line == site.line and call.chain == ('local', 'run')
                   for call in graph.unresolved_calls)
    else:
        _, graph, site = _eager_class_receiver_fixture(
            'pass', 'class Eager(self.__dict__.update(run=replacement) or object):')
        assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == []
        assert site.receiver_unbound is True


@pytest.mark.parametrize('kind', ('import', 'receiver'))
def test_class_header_namespace_read_keeps_outer_identity(kind):
    if kind == 'import':
        _, graph, site = _eager_class_import_fixture(
            'pass', 'class Eager(local.__dict__.get("BASE", object)):')
        assert _edges(graph, 'pkg/consumer.py', 'caller', 'pkg/worker.py', 'run') == [
            (package.TIER_RESOLVED_STATIC, (site.line,)),
        ]
    else:
        _, graph, site = _eager_class_receiver_fixture(
            'pass', 'class Eager(self.__dict__.get("BASE", object)):')
        assert _edges(graph, 'pkg/model.py', 'C.caller', 'pkg/model.py', 'C.run') == [
            (package.TIER_RESOLVED_CONVENTION, (site.line,)),
        ]
        assert site.receiver_unbound is False
