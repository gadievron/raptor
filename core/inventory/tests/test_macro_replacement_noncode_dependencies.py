"""Original macro-context API: ordinary noncode is not a dependency token."""
from pathlib import Path

import pytest

from core.inventory import macro_resolve as macros


def _names(body, *, source='MESSAGE', max_depth=3):
    table = {'MESSAGE': ('', body), 'LIMIT': ('', '999'),
             'A': ('', '1'), 'B': ('', '2'), 'AB': ('', '3')}
    return [name for name, _body in macros.resolve_macros(
        Path('.'), source, max_depth=max_depth, table=table)]


@pytest.mark.parametrize('body', [
    '"LIMIT"', "'LIMIT'", '"escaped \\" LIMIT"', '"/* LIMIT */"',
    '/* LIMIT */ 1', '// LIMIT', '// LIMIT\n1',
    '"LIMIT" "LIMIT"', '"LIMIT" /* LIMIT */ 1',
])
def test_original_resolver_omits_nonexpanding_replacement_text(body):
    assert _names(body) == ['MESSAGE']


@pytest.mark.parametrize('body', [
    'LIMIT', '"LIMIT" + LIMIT', '/* LIMIT */ LIMIT',
    '// LIMIT\nLIMIT', "'L' + LIMIT",
])
def test_actual_outside_reference_keeps_transitive_display_and_depth(body):
    assert _names(body) == ['LIMIT', 'MESSAGE']
    assert _names(body, max_depth=0) == ['MESSAGE']


def test_comments_separate_tokens_without_inventing_concatenated_name():
    assert _names('A/**/B') == ['A', 'B', 'MESSAGE']


@pytest.mark.parametrize('body', [
    'L"LIMIT"', 'u8"LIMIT"', 'R"(LIMIT)"', '"LIMIT"_suffix',
    '"LIMIT', '/* LIMIT', '"LIMIT" \\u0041', '"LIMIT" ??/',
    '"LIMIT"\\\n1', '"LIMIT" é', '"LIMIT"' + ' ' * 65537,
])
def test_unproved_replacement_translation_keeps_legacy_dependency_view(body):
    assert _names(body) == ['LIMIT', 'MESSAGE']


def test_direct_source_roots_formal_bindings_and_table_content_stay_unchanged():
    table = {'MESSAGE': ('(LIMIT)', '"LIMIT" + LIMIT'), 'LIMIT': ('', '999')}
    snapshot = dict(table)
    assert macros.resolve_macros(Path('.'), 'MESSAGE(3)', table=table) == [
        ('MESSAGE(LIMIT)', '"LIMIT" + LIMIT')]
    assert macros.resolve_macros(Path('.'), 'LIMIT', table=table) == [('LIMIT', '999')]
    assert table == snapshot


def test_real_file_table_and_cached_replacement_body_use_same_original_api(tmp_path):
    header = tmp_path / 'macros.h'
    header.write_text('#define LIMIT 999\n#define MESSAGE "LIMIT"\n', encoding='utf-8')
    table = macros._build_macro_table(tmp_path)
    assert table['MESSAGE'] == ('', '"LIMIT"')
    assert macros.resolve_macros(tmp_path, 'MESSAGE') == [('MESSAGE', '"LIMIT"')]
    assert macros._build_macro_table(tmp_path) is table
