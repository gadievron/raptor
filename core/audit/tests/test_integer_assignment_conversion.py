"""Standalone writes retain the conversion oracle's source and path contract."""

import pytest

from core.audit.integer_conversion import check_integer_conversion, conversion_candidates


@pytest.fixture(autouse=True)
def native_dependencies():
    pytest.importorskip('z3')
    pytest.importorskip('tree_sitter_c')


def probe(source, *, language='c', abi='lp64'):
    return check_integer_conversion(
        source, 'Potential non-representable unsigned conversion in `Small = Value`.',
        language=language, integer_abi=abi,
    )


def test_standalone_write_replays_the_value_lost_at_the_actual_assignment():
    source = 'int Read(unsigned Value){unsigned char Small;Small=Value;return Small;}'
    result = probe(source)
    assert result['conversion_status'] == 'checked', result
    assert result['entry_feasible'] is True and result['value_loss'] is True
    assert result['witness_validated'] and result['source_value'] > 255
    assert result['converted_value'] == result['source_value'] % 256
    assert result['source_types'] == {'Value': 'unsigned'}
    assert result['checked_property'] == 'nonrepresentable-unsigned-assignment'
    operation = result['source_operation']
    assert source[operation['byte_start']:operation['byte_end']] == 'Small=Value;'


@pytest.mark.parametrize('language', ['c', 'cpp'])
@pytest.mark.parametrize('storage', ['unsigned char Small;', 'unsigned char Small=0;'], ids=['uninitialised', 'initialised'])
@pytest.mark.parametrize('guard,expected', [('Value<=255', False), ('Value>255', True)], ids=['bounded', 'losing'])
def test_dominating_guard_controls_an_ordinary_local_write(language, storage, guard, expected):
    if language == 'cpp':
        pytest.importorskip('tree_sitter_cpp')
    source = f'int Read(unsigned Value){{{storage}if({guard}){{Small=(Value);return Small;}}return 0;}}'
    result = probe(source, language=language)
    assert result['entry_feasible'] is True and result['value_loss'] is expected, result
    assert result['witness_validated'] is expected


@pytest.mark.parametrize('abi,expected', [('lp64', True), ('llp64', False)])
def test_assignment_uses_the_selected_abi_not_the_host(abi, expected):
    result = probe('int Read(unsigned long Value){unsigned Small;Small=Value;return 0;}', abi=abi)
    assert result['value_loss'] is expected, result
    assert result['integer_abi']['name'] == abi


def test_infeasible_assignment_entry_is_not_refuted_as_safe():
    result = probe('int Read(unsigned Value){unsigned char Small;if(Value<0){Small=Value;}return 0;}')
    assert result['entry_feasible'] is False and result['value_loss'] is None, result


@pytest.mark.parametrize('body', [
    pytest.param('unsigned char Small;Value=0;Small=Value;', id='input-write'),
    pytest.param('unsigned char Small;Before();Small=Value;', id='prior-call'),
    pytest.param('unsigned char Small;if(Value<=255){Value+=256;Small=Value;}', id='guard-invalidated'),
    pytest.param('unsigned char Small;Small=Value+1;', id='computed-input'),
    pytest.param('unsigned char Small;Small=(unsigned)Value;', id='cast-input'),
    pytest.param('unsigned char Small;Small=Other(Value);', id='call-input'),
    pytest.param('unsigned char Small;Small+=Value;', id='compound-write'),
    pytest.param('unsigned char Small;return Small=Value;', id='nested-return'),
    pytest.param('unsigned char Small;if(Small=Value)return 1;', id='nested-condition'),
    pytest.param('unsigned char Small;Small=Value,Value=0;', id='comma-expression'),
    pytest.param('unsigned char Small;Small=Small=Value;', id='nested-write'),
    pytest.param('unsigned char Small;*(&Small)=Value;', id='indirect-destination'),
    pytest.param('unsigned char Small;((Small))=Value;', id='nonplain-destination'),
    pytest.param('unsigned char *Small;Small=Value;', id='pointer-destination'),
    pytest.param('volatile unsigned char Small;Small=Value;', id='volatile-destination'),
    pytest.param('const unsigned char Small=0;Small=Value;', id='const-destination'),
    pytest.param('static unsigned char Small;Small=Value;', id='static-destination'),
    pytest.param('extern unsigned char Small;Small=Value;', id='extern-destination'),
    pytest.param('unsigned char Small,Other;Small=Value;', id='multiple-declarators'),
    pytest.param('unsigned char Small;{unsigned *Small;Small=Value;}', id='shadowed-destination'),
    pytest.param('unsigned char Small;{unsigned Value=1;Small=Value;}', id='local-source'),
    pytest.param('unsigned char Small;unsigned Copy=Value;Small=Copy;', id='source-alias'),
    pytest.param('unsigned char Small;if(Value){Small=Value;}else{Small=Value;}', id='duplicate-sites'),
    pytest.param('unsigned char Small;Before(&Small);Small=Value;', id='address-escape'),
    pytest.param('unsigned char Small;int Prior=Small;Small=Value;', id='indeterminate-prefix-read'),
    pytest.param('unsigned char Small;if(Small){Small=Value;}', id='indeterminate-guard-read'),
    pytest.param('unsigned char Small;Small=0;Small=Value;', id='prior-assignment'),
    pytest.param('unsigned char Small;int Prior=1/0;Small=Value;', id='undefined-prefix'),
    pytest.param('signed char Small;Small=Value;', id='signed-destination'),
    pytest.param('_Bool Small;Small=Value;', id='boolean-destination'),
    pytest.param('typedef unsigned char Narrow;Narrow Small;Small=Value;', id='typedef-destination'),
    pytest.param('unsigned char Small;while(Value){Small=Value;}', id='loop-context'),
    pytest.param('Small=Value;unsigned char Small;', id='later-declaration'),
    pytest.param('{unsigned char Small;}Small=Value;', id='sibling-scope'),
], ids=None)
def test_unmodelled_assignment_frames_get_no_value_loss_verdict(body):
    result = probe('int Read(unsigned Value){' + body + 'return 0;}')
    assert result['conversion_status'] == 'unavailable' and result['value_loss'] is None, result
    assert not result['witness_validated']


def test_parameter_destination_is_not_local_storage():
    result = probe('int Read(unsigned Value,unsigned char Small){Small=Value;return Small;}')
    assert result['value_loss'] is None and not result['witness_validated']


def test_plain_local_destination_shadowing_a_parameter_is_not_admitted():
    result = probe('int Read(unsigned Value,unsigned char Small){{unsigned char Small;Small=Value;}return 0;}')
    assert result['value_loss'] is None and not result['witness_validated']


def test_assignment_extension_does_not_admit_a_redeclared_initializer():
    result = probe('int Read(unsigned Value){unsigned char Small=0;unsigned char Small=Value;return 0;}')
    assert result['value_loss'] is None and not result['witness_validated']


@pytest.mark.parametrize('storage,write', [
    pytest.param('unsigned char Cell=0;unsigned char &Small=Cell;', 'Small=Value;', id='reference'),
    pytest.param('struct {unsigned char Small;} Cell;', 'Cell.Small=Value;', id='member'),
    pytest.param('unsigned char Small[2]={0};', 'Small[0]=Value;', id='subscript'),
])
def test_cpp_destination_requires_plain_builtin_local_storage(storage, write):
    pytest.importorskip('tree_sitter_cpp')
    result = probe('int Read(unsigned Value){' + storage + write + 'return 0;}', language='cpp')
    assert result['value_loss'] is None and not result['witness_validated']


def test_source_bound_witness_replay_still_rejects_an_invented_guard_value():
    from core.audit import integer_conversion
    from core.testing.module_views import module_function_view

    view = module_function_view(integer_conversion, bindings={'format_vars': lambda *a, **kw: {'Value': 0}})
    result = view.check_integer_conversion(
        'int Read(unsigned Value){unsigned char Small;if(Value>255){Small=Value;}return 0;}',
        'non-representable unsigned conversion in `Small = Value`', language='c', integer_abi='lp64',
    )
    assert result['value_loss'] is None and not result['witness_validated']


def test_candidate_discovery_does_not_turn_an_unmodelled_prefix_into_proof():
    source = 'int Read(unsigned Value){unsigned char Small;Before();Small=Value;return 0;}'
    candidates = conversion_candidates(source, language='c', integer_abi='lp64')
    assert len(candidates) == 1 and candidates[0]['destination_type'] == 'unsigned char'
    assert probe(source)['value_loss'] is None
