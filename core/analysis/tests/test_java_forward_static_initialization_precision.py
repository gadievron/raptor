"""Prospective original resolver cases; Java fixtures are never executed."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import java_xfile_const as subject
from core.analysis.const_fold_java import REFUSE

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, digest=None):
    assert Path(subject.__file__).resolve() == SRC / 'core/analysis/java_xfile_const.py'
    if root is not None or digest is not None:
        assert root is not None and digest is not None, 'partial origin pin'
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(subject.__file__).read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _source_origin():
    _origin(os.getenv('ANALYSIS_XFILE_INIT_ROOT'), os.getenv('ANALYSIS_XFILE_INIT_SHA'))


def _resolver(root, fields, caller='Caller.java'):
    source = ('public class A {\n' + fields + '\n'
              'public static String pick(){return "safe";}\n}\n')
    (root / 'A.java').write_text(source, encoding='utf-8')
    (root / 'Caller.java').write_text('public class Caller { String read(){return A.X;} }\n', encoding='utf-8')
    resolver = subject.make_xfile_resolver(str(root / caller), str(root))
    assert resolver is not None
    assert resolver.ok
    return resolver


def test_forward_runtime_initializer_is_not_a_known_field_constant(tmp_path):
    resolver = _resolver(tmp_path, 'public static final String X=A.Y;\n'
                                  'public static final String Y=A.pick();')
    first = resolver.resolve_field('A', 'X', False)
    later = resolver.resolve_field('A', 'Y', False)
    ordinary_method = resolver.resolve_method('A', 'pick', 0, False)
    assert first is REFUSE
    assert later == 'safe'
    assert ordinary_method == 'safe'


@pytest.mark.parametrize('first', ['X', 'Y'], ids=['forward-first', 'later-first'])
def test_query_cache_cannot_supply_a_forward_initializer_value(tmp_path, first):
    resolver = _resolver(tmp_path, 'public static final String X=A.Y;\n'
                                  'public static final String Y=A.pick();', caller='A.java')
    values = {first: resolver.resolve_field('A', first, False)}
    other = 'Y' if first == 'X' else 'X'
    values[other] = resolver.resolve_field('A', other, False)
    assert values['X'] is REFUSE
    assert values['Y'] == 'safe'


@pytest.mark.parametrize('initializer', ['"safe"', '"sa"+"fe"'], ids=['literal', 'constant-expression'])
def test_true_compile_time_forward_constant_remains_known(tmp_path, initializer):
    resolver = _resolver(tmp_path, 'public static final String X=A.Y;\n'
                                  'public static final String Y=' + initializer + ';')
    value = resolver.resolve_field('A', 'X', False)
    assert value == 'safe'


def test_earlier_runtime_initialized_field_remains_known(tmp_path):
    resolver = _resolver(tmp_path, 'public static final String Y=A.pick();\n'
                                  'public static final String X=A.Y;')
    value = resolver.resolve_field('A', 'X', False)
    assert value == 'safe'


def test_ordinary_literal_constant_field_still_folds(tmp_path):
    resolver = _resolver(tmp_path, 'public static final String X="safe";')
    value = resolver.resolve_field('A', 'X', False)
    assert value == 'safe'


def test_ordinary_environment_origin():
    _origin()


@pytest.mark.parametrize('pins', [(str(SRC), None), (None, '0')], ids=['root-only', 'digest-only'])
def test_partial_origin_pins_refuse(pins):
    with pytest.raises(AssertionError, match='partial origin pin'):
        _origin(*pins)
