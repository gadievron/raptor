"""Cross-file literal values require the shared raw-Java source admission profile."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import java_xfile_const as stage
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_XFILE_UNICODE_EXPECTED_ROOT", "ANALYSIS_XFILE_UNICODE_STAGE_SHA256", "ANALYSIS_XFILE_UNICODE_FOLDER_SHA256")
_CALLER = 'class Caller {}\n'
_ASCII = 'class Constants { static final String VALUE = "known"; static String token() { return "known"; } }\n'
_HIDDEN = ('class Constants {\n'
           r' static final String VALUE = "wrong" //\u000a + "actual"' '\n'
           ' ;\n'
           r' static String token() { return "wrong" //\u000a + "actual"' '\n'
           ' ; }\n}\n')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(stage.__file__).resolve()
    actual_folder = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/java_xfile_const.py"
    assert actual_folder == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty xfile Unicode diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
        assert hashlib.sha256(actual_folder.read_bytes()).hexdigest() == pins[2]

@pytest.fixture(autouse=True)
def _real_original_origin_and_grammar():
    _origin()
    assert stage._parser() is not None, 'authentic Java grammar required; unavailable not a pass'


def _write(tmp_path, caller=_CALLER, files=None):
    caller_path = tmp_path / 'Caller.java'
    caller_path.write_text(caller, encoding='utf-8')
    for name, source in (files or {}).items():
        (tmp_path / name).write_text(source, encoding='utf-8')
    return caller_path


def _resolver(tmp_path, caller=_CALLER, files=None):
    path = _write(tmp_path, caller, files)
    resolver = stage.make_xfile_resolver(str(path), str(tmp_path))
    assert resolver is not None
    return resolver


@pytest.mark.parametrize('abstract', [False, True])
@pytest.mark.parametrize('api', ['field', 'method'])
def test_original_xfile_refuses_preprocessed_initializer_or_return_identity(tmp_path, api, abstract):
    resolver = _resolver(tmp_path, files={'Constants.java': _HIDDEN})
    result = (resolver.resolve_field('Constants', 'VALUE', abstract) if api == 'field'
              else resolver.resolve_method('Constants', 'token', 0, abstract))
    assert result is folder.REFUSE
    assert resolver.source_class_may_exist('Constants') is True
    assert (tmp_path / 'Constants.java').read_text(encoding='utf-8') == _HIDDEN


def test_original_index_branch_consumer_cannot_use_unverified_dependency_value(tmp_path):
    source = ('class Caller { void m() {\n'
              'String result = Constants.VALUE.equals("wrong") ? "selected" : "other";\n} }')
    path = _write(tmp_path, source, {'Constants.java': _HIDDEN})
    index = folder.JavaConstIndex(source, (1, 3), java_file_path=str(path), repo_root=str(tmp_path))
    assert index.ok
    rhs = index.rhs_at(2, 'result')
    assert rhs is not None
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


@pytest.mark.parametrize('caller', [
    'class Caller {} // raw\\u0041\n',
    r'class Caller { String literal = "\\u0041"; }',
])
def test_current_source_profile_refuses_before_value_or_jdk_cache(tmp_path, caller):
    resolver = _resolver(tmp_path, caller, {'Constants.java': _ASCII})
    assert resolver.resolve_field('Constants', 'VALUE', False) is folder.REFUSE
    assert resolver.resolve_method('Constants', 'token', 0, False) is folder.REFUSE
    assert resolver.resolve_field('java.lang.Integer', 'MAX_VALUE', True) is folder.REFUSE
    assert resolver.source_class_may_exist('String') is True
    assert resolver.covered_identifiers('Object r = java.lang.Integer.MAX_VALUE;', 1) == set()
    assert resolver._field_cache == {} and resolver._method_cache == {}


def test_guarded_declaring_file_is_not_a_javax_namespace_miss(tmp_path):
    source = 'package javax.owned;\n' + _HIDDEN
    resolver = _resolver(tmp_path, 'import javax.owned.Constants;\nclass Caller {}', {'Constants.java': source})
    assert resolver.resolve_field('Constants', 'VALUE', True) is folder.REFUSE
    assert resolver.source_class_may_exist('Constants') is True


@pytest.mark.parametrize('literal, expected', [('known', 'known'), ('é', 'é'), (r'line\nvalue', 'line\nvalue')])
def test_ascii_and_direct_unicode_or_nonunicode_escape_neighbors_keep_values(tmp_path, literal, expected):
    source = 'class Constants { static final String VALUE = "' + literal + '"; static String token() { return "' + literal + '"; } }'
    resolver = _resolver(tmp_path, files={'Constants.java': source})
    for _ in range(2):
        assert resolver.resolve_field('Constants', 'VALUE', False) == expected
        assert resolver.resolve_method('Constants', 'token', 0, False) == expected


def test_ascii_field_aliases_still_resolve_with_cached_contexts(tmp_path):
    resolver = _resolver(tmp_path, files={
        'Constants.java': 'class Constants { static final String VALUE = Other.VALUE; }',
        'Other.java': 'class Other { static final String VALUE = "known"; }',
    })
    assert resolver.resolve_field('Constants', 'VALUE', False) == 'known'
    assert resolver.resolve_field('Constants', 'VALUE', False) == 'known'


def test_unverified_transitive_alias_never_becomes_a_known_value(tmp_path):
    resolver = _resolver(tmp_path, files={
        'Alias.java': 'class Alias { static final String VALUE = Constants.VALUE; }',
        'Constants.java': _HIDDEN,
    })
    assert resolver.resolve_field('Alias', 'VALUE', False) is folder.REFUSE


def test_alias_cycle_preserves_unknown_and_terminates(tmp_path):
    resolver = _resolver(tmp_path, files={
        'A.java': 'class A { static final String VALUE = B.VALUE; }',
        'B.java': 'class B { static final String VALUE = A.VALUE; }',
    })
    assert resolver.resolve_field('A', 'VALUE', False) is folder.REFUSE
    assert resolver.resolve_field('B', 'VALUE', True) is folder.REFUSE


def test_unavailable_declaring_candidate_cannot_supply_a_constant_or_miss(tmp_path):
    resolver = _resolver(tmp_path)
    (tmp_path / 'Constants.java').mkdir()
    assert resolver.resolve_field('Constants', 'VALUE', False) is folder.REFUSE
    assert resolver.source_class_may_exist('Constants') is True


def test_oversized_source_bound_still_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(stage, '_MAX_SOURCE_BYTES', 256)
    resolver = _resolver(tmp_path, files={'Constants.java': _ASCII + '//' + 'x' * 257})
    assert resolver.resolve_field('Constants', 'VALUE', False) is folder.REFUSE
    assert resolver.source_class_may_exist('Constants') is True


def test_unavailable_current_source_does_not_fall_back_to_jdk_authority(tmp_path):
    (tmp_path / 'Constants.java').write_text(_ASCII, encoding='utf-8')
    resolver = stage.make_xfile_resolver(str(tmp_path / 'Missing.java'), str(tmp_path))
    assert resolver is not None
    assert resolver.resolve_field('Constants', 'VALUE', False) is folder.REFUSE
    assert resolver.resolve_field('java.lang.Integer', 'MAX_VALUE', True) is folder.REFUSE


def test_shared_profile_blocks_covered_facts_for_supplied_unverified_source(tmp_path):
    resolver = _resolver(tmp_path)
    source = 'Object result = java.lang.Integer.MAX_VALUE; // raw\\u0041'
    assert resolver.covered_identifiers(source, 1) == set()


def test_readable_rootless_ascii_caller_keeps_existing_jdk_tier(tmp_path):
    path = _write(tmp_path, 'import java.sql.ResultSet;\nclass Caller {}')
    resolver = stage.make_xfile_resolver(str(path), None)
    assert resolver is not None
    assert resolver.resolve_field('ResultSet', 'X', True) is folder.TAINT_FREE
    assert resolver.resolve_field('ResultSet', 'X', False) is folder.REFUSE


def test_unverified_caller_without_grammar_cannot_enter_jdk_tier(tmp_path, monkeypatch):
    path = _write(tmp_path, 'class Caller {} // raw\\u0041')
    # Genuine optional-backend absence branch, restored by monkeypatch; no
    # fake parser output or claim that the installed grammar is absent.
    monkeypatch.setattr(stage, '_parser', lambda: None)
    resolver = stage.XFileConst(str(path), str(tmp_path))
    assert resolver.resolve_field('java.lang.Integer', 'X', True) is folder.REFUSE


def test_optional_diagnostics(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()

@pytest.mark.parametrize('which', [0, 1, 2])
def test_partial_diagnostics_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], 'partial')
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()



def test_conservative_profile_also_declines_declaring_even_backslash_literal(tmp_path):
    source = r'class Constants { static final String VALUE = "\\u0041"; }'
    resolver = _resolver(tmp_path, files={'Constants.java': source})
    assert resolver.resolve_field('Constants', 'VALUE', False) is folder.REFUSE
    assert resolver.source_class_may_exist('Constants') is True


def test_oversized_current_source_cannot_supply_jdk_profile(tmp_path, monkeypatch):
    monkeypatch.setattr(stage, '_MAX_SOURCE_BYTES', 256)
    resolver = _resolver(tmp_path, _CALLER + '//' + 'x' * 257, {'Constants.java': _ASCII})
    assert resolver.resolve_field('Constants', 'VALUE', False) is folder.REFUSE
    assert resolver.resolve_field('java.lang.Integer', 'X', True) is folder.REFUSE


@pytest.mark.parametrize('source', [None, b'Object x = java.lang.Integer.X;', ()])
def test_malformed_covered_source_retains_empty_unknown_result(tmp_path, source):
    resolver = _resolver(tmp_path)
    assert resolver.covered_identifiers(source, 1) == set()
