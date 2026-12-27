"""Lazy TypeAlias calls are not named-body structural link proof."""
import functools
import hashlib
import os
from pathlib import Path
import pytest
from core.dataflow import structural_validator as validator
from core.testing.module_state import isolated_module_state


@pytest.fixture(autouse=True)
def _origins_and_owned_caches():
    root = Path(__file__).resolve().parents[3]
    actual = Path(validator.__file__).resolve()
    assert actual == root / 'core/dataflow/structural_validator.py'
    values = tuple(os.environ.get(key) for key in ('ANALYSIS_ALIAS_STRUCTURAL_ROOT', 'ANALYSIS_ALIAS_STRUCTURAL_STRUCTURAL_SHA'))
    if any(value is not None for value in values):
        assert all(values), 'partial or empty diagnostic pins'
        assert Path(values[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == values[1]
    names = ('_extract_functions_cached', '_python_default_call_owners',
             '_python_deferred_call_owners', '_python_parameter_call_owners',
             '_python_local_call_owners', '_python_declared_call_owners')
    replacements = {}
    for name in names:
        original = getattr(validator, name, None)
        if original is not None:
            replacements[name] = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(validator, replacements):
        yield


def _line(source, marker):
    rows = [line for line, text in enumerate(source.splitlines(),1) if marker in text]
    assert len(rows) == 1
    return rows[0]


def _validate(tmp_path, source, caller='caller'):
    path = tmp_path / 'sample.py'
    path.write_text(source, encoding='utf-8')
    graph = validator._extract_graph(source, 'python')
    assert graph is not None, 'original Python producer required'
    observed = [call for call in graph.calls if call.line == _line(source,'# observed')
                and call.chain == ['sink_side']]
    assert observed and all(call.caller == caller for call in observed)
    result = validator.validate_structurally({
        'source':{'file':'sample.py','line':_line(source,'# source')},
        'sink':{'file':'sample.py','line':_line(source,'# sink')},
    }, tmp_path, language='python')
    assert len(result.evidence) == 2
    assert result.evidence[0]['line'] == _line(source,'# source')
    assert result.evidence[1]['line'] == _line(source,'# sink')
    assert all(row['file']=='sample.py' and row['exists'] for row in result.evidence)
    assert path.read_text(encoding='utf-8') == source
    return result


def _unknown(result):
    assert result.verdict == 'inconclusive'
    assert 'call_link_to_next' not in result.evidence[0]
    assert not result.refuted


@pytest.mark.parametrize('async_prefix', ['', 'async '])
@pytest.mark.parametrize('statement', [
    '    type Alias = sink_side(value) # observed\n',
    '    type Alias = (lambda ignored=sink_side(value): ignored)() # observed\n',
    '    type Alias = (\n        item for item in sink_side(value) # observed\n    )\n',
])
def test_original_structural_api_does_not_confirm_lazy_alias_rhs_as_body(tmp_path, async_prefix, statement):
    source = ('def sink_side(value):\n    return value # sink\n'
              + async_prefix + 'def caller():\n    value=input() # source\n'
              + statement + '    return Alias\n')
    _unknown(_validate(tmp_path, source))


def test_lazy_alias_module_site_is_unknown_not_confirmed_or_refuted(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'type Alias = sink_side(input()) # observed # source\n')
    _unknown(_validate(tmp_path, source, caller=None))


def test_lazy_type_parameter_bound_and_default_cannot_supply_body_link(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n'
              '    type Alias[T: sink_side(value) = sink_side(value)] = int # observed\n'
              '    return Alias\n')
    _unknown(_validate(tmp_path, source))


def test_current_producer_empty_import_rows_do_not_replace_structural_local_proof(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n'
              '    type Alias = sink_side(value) # observed\n    return Alias\n')
    # The original structural API must reject its raw samefile observation,
    # independently of packagegraph's additive import-sideband refusal.
    _unknown(_validate(tmp_path, source))


def test_nested_function_owns_its_alias_without_borrowing_outer_body(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\ndef outer():\n'
              '    def caller():\n        value=input() # source\n'
              '        type Alias = sink_side(value) # observed\n        return Alias\n')
    _unknown(_validate(tmp_path, source))


@pytest.mark.parametrize('neighbor', [
    '',
    '    type Alias = sink_side(value)\n',
    '    type Alias = int\n',
    '    type Alias[T] = T\n',
])
def test_ordinary_eager_neighbor_retains_existing_structural_positive(tmp_path, neighbor):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n' + neighbor
              + '    sink_side(value) # observed\n')
    result = _validate(tmp_path, source)
    assert result.evidence[0]['call_link_to_next'] is True
    assert not result.refuted


def test_eager_lambda_default_outside_alias_remains_supported(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n'
              '    lazy=lambda ignored=sink_side(value): ignored # observed\n')
    assert _validate(tmp_path, source).evidence[0]['call_link_to_next'] is True


def test_alias_call_endpoint_itself_is_unknown_without_wrong_absence(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    type Alias = sink_side(input()) # observed # source\n'
              '    return Alias\n')
    _unknown(_validate(tmp_path, source))


def test_existing_deferred_row_budget_remains_fail_closed(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n'
              '    type First = sink_side(value)\n    type Second = sink_side(value)\n'
              '    sink_side(value) # observed\n')
    validator._python_deferred_call_owners.cache_clear()
    with isolated_module_state(validator, {'_PYTHON_DEFERRED_CALL_SCOPE_CAP':1}):
        _unknown(_validate(tmp_path, source))
