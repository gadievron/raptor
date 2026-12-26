"""Switch matching preserves Java char/int promotion without String coercion."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as builder
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_SWITCH_CHAR_EXPECTED_ROOT", "ANALYSIS_SWITCH_CHAR_CFG_SHA256", "ANALYSIS_SWITCH_CHAR_FOLDER_SHA256")

def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    actual_folder = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/cfg_builder_java.py"
    assert actual_folder == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty switch char diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
        assert hashlib.sha256(actual_folder.read_bytes()).hexdigest() == pins[2]

@pytest.fixture(autouse=True)
def _real_original_origin_and_grammar():
    _origin()
    assert builder._get_parser() is not None, 'authentic Java grammar required; unavailable not a pass'


def _cfg(discriminant, cases, *, prefix='', members=''):
    source = ('class C { ' + members + ' void m(int unknown) {\n' + prefix + '\n'
              'switch (' + discriminant + ') {\n' + cases + '\n}\n} '
              'static void audit() {} static void other() {} static void fallback() {} }')
    return builder.build_java_intraproc_cfg(source, 'm')


def _reachable_calls(cfg):
    seen, pending = {cfg.entry_node}, [cfg.entry_node]
    while pending:
        for node in cfg.successors(pending.pop()):
            if node not in seen:
                seen.add(node)
                pending.append(node)
    return {name for name in ('audit', 'other', 'fallback')
            if any(node.label.startswith(name + '(') for node in seen)}


@pytest.mark.parametrize('discriminant, matching_label, other_label', [
    ('97', "'a'", "'b'"),
    ("'a'", '97', '98'),
    ('97', "('a')", "'b'"),
    ('10', "'\\n'", "'a'"),
    ('97', "'\\141'", "'b'"),
    ('"😀".charAt(0)', '55357', '55358'),
])
def test_original_cfg_keeps_actual_promoted_case_and_prunes_wrong_default(discriminant, matching_label, other_label):
    cases = ('case ' + matching_label + ': audit(); break;\n'
             'case ' + other_label + ': other(); break;\n'
             'default: fallback(); break;')
    cfg = _cfg(discriminant, cases)
    assert cfg is not None and 'switch:constant-resolved' in cfg.build_notes
    assert _reachable_calls(cfg) == {'audit'}


@pytest.mark.parametrize('prefix, discriminant, label', [
    ("char key = 'a';", 'key', '97'),
    ('int key = 97;', 'key', "'a'"),
])
def test_authentic_constant_index_and_reaching_defs_preserve_char_identity(prefix, discriminant, label):
    cfg = _cfg(discriminant, 'case ' + label + ': audit(); break; default: fallback(); break;', prefix=prefix)
    assert cfg is not None and _reachable_calls(cfg) == {'audit'}


def test_character_promotion_keeps_existing_fallthrough_edges():
    cfg = _cfg('97', "case 'a': audit(); case 'b': other(); break; default: fallback(); break;")
    assert cfg is not None and _reachable_calls(cfg) == {'audit', 'other'}


@pytest.mark.parametrize('discriminant,cases,expected', [
    ('"a"', 'case "a": audit(); break; default: fallback(); break;', {'audit'}),
    ('"a"', 'case "97": other(); break; default: audit(); break;', {'audit'}),
    ('97', 'case 97: audit(); break; default: fallback(); break;', {'audit'}),
    ('98', "case 'a': other(); break; default: audit(); break;", {'audit'}),
    ('"😀".codePointAt(0)', 'case 55357: other(); break; case 128512: audit(); break; default: fallback(); break;', {'audit'}),
])
def test_plain_string_integer_and_nonbmp_codepoint_neighbors_stay_distinct(discriminant, cases, expected):
    cfg = _cfg(discriminant, cases)
    assert cfg is not None and _reachable_calls(cfg) == expected


@pytest.mark.parametrize('discriminant', ['unknown', 'Integer.valueOf(97)', '(int)97L', "true ? 'a' : 97", 'String.valueOf("a") == "a" ? 97 : 98'])
def test_unproved_value_width_or_reference_identity_does_not_prune(discriminant):
    cfg = _cfg(discriminant, "case 'a': audit(); break; default: fallback(); break;")
    assert cfg is not None and 'switch:all-branches' in cfg.build_notes
    assert _reachable_calls(cfg) == {'audit', 'fallback'}


def test_unresolved_constant_variable_label_keeps_original_refusal_policy():
    cfg = _cfg('97', 'case KEY: audit(); break; default: fallback(); break;', members="static final char KEY='a';")
    assert cfg is not None and 'switch:all-branches' in cfg.build_notes
    assert _reachable_calls(cfg) == {'audit', 'fallback'}


def test_duplicate_promoted_entries_are_untrusted_not_unique_match():
    # Syntax-only Java parsing admits duplicate constants; Java compilation
    # validity is not claimed. Analyzer must refuse or keep both possible rows.
    cfg = _cfg('97', "case 'a': audit(); break; case 97: other(); break; default: fallback(); break;")
    if cfg is not None:
        assert 'switch:all-branches' in cfg.build_notes
        assert _reachable_calls(cfg) == {'audit', 'other', 'fallback'}


def test_unfaithful_nonbmp_character_literal_cannot_supply_a_char_unit():
    # This is deliberately not a legal Java char literal. No compiler/value
    # qualification: syntax admission must not become a fabricated code unit.
    cfg = _cfg('97', "case '😀': audit(); break; default: fallback(); break;")
    if cfg is not None:
        assert 'switch:all-branches' in cfg.build_notes
        assert _reachable_calls(cfg) == {'audit', 'fallback'}


def test_no_default_branch_control_does_not_drop_the_matched_case():
    cfg = _cfg('97', "case 'a': audit(); break; case 'b': other(); break;")
    assert cfg is not None and _reachable_calls(cfg) == {'audit'}
    # Existing conservative cond->join edge is not a new dominance proof.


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
