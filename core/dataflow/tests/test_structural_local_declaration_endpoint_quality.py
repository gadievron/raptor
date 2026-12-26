"""Local named declarations cannot prove a different same-named endpoint."""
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
    values = tuple(os.environ.get(key) for key in ('ANALYSIS_DECL_ROOT', 'ANALYSIS_DECL_STRUCTURAL_SHA'))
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
@pytest.mark.parametrize('declaration', [
    '    def sink_side(value):\n        return value\n',
    '    async def sink_side(value):\n        return value\n',
    '    class sink_side:\n        pass\n',
    '    if value:\n        def sink_side(item):\n            return item\n',
])
def test_local_definition_or_class_cannot_confirm_module_endpoint(tmp_path, async_prefix, declaration):
    source = ('def sink_side(value):\n    return value # sink\n'
              + async_prefix + 'def caller():\n    value=input() # source\n'
              + declaration + '    sink_side(value) # observed\n')
    _unknown(_validate(tmp_path, source))


def test_actual_unique_nested_function_target_stays_positive_even_with_module_namesake(tmp_path):
    source = ('def sink_side(value):\n    return value\ndef caller():\n'
              '    def sink_side(value):\n        return value # sink\n'
              '    value=input() # source\n    sink_side(value) # observed\n')
    assert _validate(tmp_path, source).evidence[0]['call_link_to_next'] is True


def test_original_unique_nested_function_positive_without_module_duplicate_stays(tmp_path):
    source = ('def caller():\n    def sink_side(value):\n        return value # sink\n'
              '    value=input() # source\n    sink_side(value) # observed\n')
    assert _validate(tmp_path, source).evidence[0]['call_link_to_next'] is True


@pytest.mark.parametrize('between', [
    '',
    '    def sibling():\n        def sink_side(value):\n            return value\n',
    '    class Sibling:\n        def sink_side(self,value):\n            return value\n',
])
def test_other_named_bodies_do_not_bind_current_caller(tmp_path, between):
    source = ('def sink_side(value):\n    return value # sink\ndef caller():\n'
              '    value=input() # source\n' + between
              + '    sink_side(value) # observed\n')
    assert _validate(tmp_path, source).evidence[0]['call_link_to_next'] is True


@pytest.mark.parametrize('declarations', [
    '    def sink_side(value):\n        return value # sink\n'
    '    def sink_side(other):\n        return other\n',
    '    if value:\n        def sink_side(value):\n            return value # sink\n',
    '    @decorate\n    def sink_side(value):\n        return value # sink\n',
])
def test_repeated_conditional_or_decorated_local_target_is_not_new_exactness(tmp_path, declarations):
    source = ('def caller():\n    value=input() # source\n' + declarations
              + '    sink_side(value) # observed\n')
    _unknown(_validate(tmp_path, source))


def test_call_before_unique_local_declaration_is_not_proved_by_later_span(tmp_path):
    source = ('def caller():\n    value=input() # source\n'
              '    sink_side(value) # observed\n'
              '    def sink_side(value):\n        return value # sink\n')
    _unknown(_validate(tmp_path, source))


def test_unavailable_declaration_metadata_keeps_unknown_not_false(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n    sink_side(value) # observed\n')
    if not hasattr(validator, '_python_declared_call_owners'):
        assert _validate(tmp_path, source).evidence[0]['call_link_to_next'] is True
        return
    with isolated_module_state(validator, {'_python_declared_call_owners':lambda _source:None}):
        _unknown(_validate(tmp_path, source))


def test_shared_scan_cap_never_supplies_absence_or_borrowed_exactness(tmp_path):
    source = ('def sink_side(value):\n    return value # sink\n'
              'def caller():\n    value=input() # source\n    sink_side(value) # observed\n')
    helper = getattr(validator, '_python_declared_call_owners', None)
    if helper is None:
        assert _validate(tmp_path, source).evidence[0]['call_link_to_next'] is True
        return
    helper.cache_clear()
    with isolated_module_state(validator, {'_PYTHON_LOCAL_CALL_SCOPE_CAP':0}):
        _unknown(_validate(tmp_path, source))
