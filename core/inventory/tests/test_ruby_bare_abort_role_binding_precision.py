"""Bare Ruby abort words need a call role and no visible prior binding."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import lexical_view
from core.inventory import module_load_abort as aborts


@pytest.fixture(autouse=True)
def _original_source_and_native_grammar():
    root = Path(__file__).resolve().parents[3]
    actual = Path(aborts.__file__).resolve()
    assert actual == root / 'core/inventory/module_load_abort.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_RUBY_ABORT_ROOT', 'ANALYSIS_RUBY_ABORT_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial Ruby abort diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert lexical_view._language_for('ruby') is not None, 'original retained Ruby grammar required'
    assert lexical_view._parser_for('ruby') is not None


def _detect(source):
    # Genuine tokenizer-grade source admission, not a fake blanker/backend.
    view = lexical_view.blank_noncode('ruby', source)
    assert view is not None and view.count('\n') == source.count('\n')
    return aborts.detect_module_load_abort('ruby', source)


@pytest.mark.parametrize('name', ['exit', 'abort', 'raise', 'fail'])
def test_plain_local_assignment_is_not_an_abort_invocation(name):
    source = name + ' = 0\ndef live; 1; end\n'
    assert source.split('\n')[0] == name + ' = 0'
    assert _detect(source) is None


@pytest.mark.parametrize('name', ['exit', 'abort', 'raise', 'fail'])
def test_prior_local_binding_keeps_later_bare_read_from_becoming_abort(name):
    source = name + ' = 0\n' + name + '\ndef live; 1; end\n'
    assert _detect(source) is None


@pytest.mark.parametrize('name', ['exit', 'abort', 'raise', 'fail', 'exit!'])
def test_prior_direct_method_definition_prevents_builtin_abort_claim(name):
    source = 'def ' + name + '(*args); nil; end\n' + name + "('ordinary')\ndef live; 1; end\n"
    assert _detect(source) is None


def test_explicit_parent_counterexample_bare_shadowed_exit():
    assert _detect('def exit; nil; end\nexit\ndef live; 1; end\n') is None


@pytest.mark.parametrize('prefix', [
    'exit ||= 0\n', 'exit += 1\n', 'exit, other = 0, 1\n',
    'other, exit = 0, 1\n', '0 => exit\n',
    'if condition\n exit = 0\nend\n',
    'if condition\n def exit; nil; end\nend\n',
    'alias exit puts\n',
])
def test_compound_multiple_rightward_and_conditional_binding_is_unknown(prefix):
    assert _detect(prefix + 'exit\ndef live; 1; end\n') is None


@pytest.mark.parametrize('source,line,summary', [
    ('exit\ndef later; end\n', 1, 'exit'),
    ('exit!\ndef later; end\n', 1, 'exit!'),
    ("abort 'disabled'\ndef later; end\n", 1, 'abort'),
    ("raise 'disabled'\ndef later; end\n", 1, 'raise'),
    ("fail 'disabled'\ndef later; end\n", 1, 'fail'),
    ("value = 0\nexit\n", 2, 'exit'),
    ("def early; exit = 0; end\nexit\n", 2, 'exit'),
    ("class Other\n def exit; nil; end\nend\nexit\n", 4, 'exit'),
    ("def early = 42\nraise 'disabled'\n", 2, 'raise'),
    ("Kernel.exit\n", 1, 'exit'),
    ("exit = 0\nKernel.abort 'disabled'\n", 2, 'abort'),
])
def test_true_unshadowed_calls_kernel_and_nested_scope_neighbors(source,line,summary):
    result = _detect(source)
    assert isinstance(result, aborts.ModuleLoadAbort)
    assert (result.line, result.summary) == (line, summary)


@pytest.mark.parametrize('source', [
    "exit if condition\n", "raise 'x' rescue nil\n",
    "begin\n raise 'x'\nrescue\n nil\nend\n",
    "def early\n exit\nend\n", "if condition\n exit\nend\n",
    "# exit = 0\nmessage = 'def exit; nil; end'\n",
])
def test_existing_conditional_nested_and_noncode_refusals(source):
    assert _detect(source) is None


def test_noncode_binding_words_do_not_hide_a_genuine_abort():
    result = _detect("# exit = 0\nmessage = 'exit = 0'\nexit\n")
    assert result is not None and result.line == 3


def test_source_caps_decline_only_new_bare_proof():
    assert _detect('#' + 'x' * 65537 + '\nexit\n') is None


def test_other_language_python_raise_contract_is_unchanged():
    result = aborts.detect_module_load_abort('python', "raise RuntimeError('disabled')\ndef later(): pass\n")
    assert result is not None and result.line == 1 and result.summary == 'raise RuntimeError'


@pytest.mark.parametrize('owner', ['module ::Kernel', 'class ::Object', 'module Kernel', 'class Object'])
def test_explicit_root_namespace_reopening_never_proves_builtin_abort(owner):
    source = owner + '\n def exit; nil; end\nend\nexit\ndef live; 1; end\n'
    assert _detect(source) is None


@pytest.mark.parametrize('owner', ['module ::Kernel', 'class ::Object'])
def test_eager_nested_root_reopening_is_not_a_passive_class_body(owner):
    source = 'class Box\n ' + owner + '\n  def exit; nil; end\n end\nend\nexit\ndef live; 1; end\n'
    assert _detect(source) is None


@pytest.mark.parametrize('body', [
    'puts 1', 'Kernel.send(:define_method, :exit) { nil }',
    'if condition\n  value = 1\n end',
    'VALUE = Object', 'def self.method_added(name); nil; end',
])
def test_executable_or_unknown_class_body_declines_bare_abort_proof(body):
    assert _detect('class Box\n ' + body + '\nend\nexit\n') is None


def test_constant_alias_cannot_hide_a_later_root_reopening():
    assert _detect('Box = Object\nclass Box\n def exit; nil; end\nend\nexit\n') is None


def test_earlier_executable_prefix_is_not_a_builtin_binding_proof():
    assert _detect('change_methods()\nexit\n') is None


@pytest.mark.parametrize('prefix,line', [
    ('class Box\n def exit; nil; end\nend\n', 4),
    ('module Box\n def exit; nil; end\nend\n', 4),
    ('class Box\n module Inner\n  def exit; nil; end\n end\nend\n', 6),
    ('def early\n exit = 0\nend\n', 4),
])
def test_proved_passive_declaration_bodies_preserve_true_bare_abort(prefix,line):
    result = _detect(prefix + 'exit\n')
    assert result is not None and (result.line, result.summary) == (line, 'exit')


_CONFIGURE = 'def configure\n Object.class_eval do\n  def exit; nil; end\n end\n 0\nend\n'


@pytest.mark.parametrize('effect', [
    'configure', 'value = configure', 'value = (configure)',
    'value = !configure', 'value = +configure',
    'value = "#{configure}"', '"#{configure}"',
    'def (configure).other; nil; end',
])
def test_unknown_eager_identifier_wrappers_and_interpolation_cannot_vouch_for_exit(effect):
    assert _detect(_CONFIGURE + effect + '\nexit\ndef live; 1; end\n') is None


def test_superclass_header_is_eager_and_cannot_be_skipped_as_a_declaration():
    source = 'def configure\n Object.class_eval do\n  def exit; nil; end\n end\n Object\nend\nclass Box < configure\nend\nexit\n'
    assert _detect(source) is None


def test_singleton_method_prefix_is_unknown_even_with_different_method_name():
    assert _detect('def self.other; nil; end\nexit\n') is None


def test_unknown_candidate_argument_evaluation_also_declines():
    assert _detect(_CONFIGURE + 'exit(configure)\n') is None


def test_exact_old_unknown_class_condition_fixture_is_retained_as_unknown():
    source = "class C\n  if x\n    y = 1\n  end\nend\nraise 'disabled'\n"
    assert _detect(source) is None


@pytest.mark.parametrize('prefix,line', [
    ('message = "configure"\n', 2),
    ("message = 'configure'\n", 2),
    ('def early(value=configure); nil; end\n', 2),
    ('class C\n  def value\n    y = 1\n  end\nend\n', 6),
    ('banner = <<~EOT\nconfigure\nEOT\n', 4),
])
def test_passive_literal_children_method_defaults_and_body_neighbors(prefix,line):
    result = _detect(prefix + "raise 'disabled'\n")
    assert result is not None and (result.line, result.summary) == (line, 'raise')


def test_explicit_core_method_hook_namespace_is_not_passive():
    source = 'class Class\n def inherited(other)\n  Object.class_eval do\n   def exit; nil; end\n  end\n end\nend\nclass Box; end\nexit\n'
    assert _detect(source) is None


@pytest.mark.parametrize('head,expected_abort', [
    ('exit = 0', None),
    ('exit', {'line': 1, 'summary': 'exit'}),
])
def test_original_builder_serializes_assignment_vs_real_exit_abort_flag(tmp_path,head,expected_abort):
    import json
    from core.inventory import builder

    root = Path(__file__).resolve().parents[3]
    assert Path(builder.__file__).resolve() == root / 'core/inventory/builder.py'
    target = tmp_path / 'target'
    target.mkdir()
    source = head + '\ndef live; 1; end\n'
    path = target / 'owned.rb'
    path.write_bytes(source.encode('utf-8'))
    output = tmp_path / 'inventory'
    inventory = builder.build_inventory(
        str(target), str(output), exclude_patterns=[], extensions={'.rb'},
        skip_generated=False, parallel=False, allow_unreachable=True,
        treat_exports_as_entries=False,
    )
    persisted = json.loads((output / 'checklist.json').read_text(encoding='utf-8'))
    for result in (inventory, persisted):
        records = [record for record in result['files'] if record['path'] == 'owned.rb']
        assert len(records) == 1
        record = records[0]
        assert record['language'] == 'ruby'
        assert record['sha256'] == hashlib.sha256(source.encode('utf-8')).hexdigest()
        methods = [item for item in record['items'] if item.get('kind') == 'function'
                   and item.get('name') == 'live']
        assert len(methods) == 1 and methods[0]['line_start'] == 2
        assert source.split('\n')[methods[0]['line_start'] - 1] == 'def live; 1; end'
        if expected_abort is None:
            assert 'module_aborts_on_load' not in record
        else:
            assert record['module_aborts_on_load'] == expected_abort
    assert path.read_bytes() == source.encode('utf-8')
