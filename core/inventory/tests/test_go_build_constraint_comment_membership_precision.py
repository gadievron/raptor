"""Only authentic leading line comments declare Go build exclusion."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import build_membership as membership
from core.inventory.builder import build_inventory


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(membership.__file__).resolve()
    assert actual == root / 'core/inventory/build_membership.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_BUILD_MEMBERSHIP_ROOT', 'ANALYSIS_BUILD_MEMBERSHIP_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial build-membership diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.mark.parametrize('marker', ['//go:build ignore', '// +build ignore'])
@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_block_comment_text_cannot_supply_a_build_exclusion(marker, newline):
    source = newline.join(['/*', marker, '*/', 'package p', 'func live() {}', ''])
    assert membership.detect_build_excluded('go', source) is None


@pytest.mark.parametrize('marker', ['//go:build ignore', '// +build ignore'])
def test_real_directive_after_closed_block_comment_retains_own_row(marker):
    source = '/* docs\npackage misleading\n*/\n' + marker + '\n\npackage p\n'
    witness = membership.detect_build_excluded('go', source)
    assert witness == membership.BuildExcluded(line=4, summary=marker)


@pytest.mark.parametrize('prefix', ['/* docs */\n', '/* first */ /* second */\n', '// ordinary comment\n'])
def test_original_whole_line_constraint_stays_positive(prefix):
    source = prefix + '//go:build ignore\n\npackage p\n'
    witness = membership.detect_build_excluded('go', source)
    assert witness == membership.BuildExcluded(line=2, summary='//go:build ignore')


@pytest.mark.parametrize('source', [
    '/* unclosed\n//go:build ignore\npackage p\n',
    '/* docs */ //go:build ignore\npackage p\n',
    'package p\n//go:build ignore\n',
    'var unknown = 1\n//go:build ignore\n',
    '//go:build ignore || linux\npackage p\n',
    '// +build ignore linux\n\npackage p\n',
])
def test_unknown_or_non_constraint_context_does_not_infer_exclusion(source):
    assert membership.detect_build_excluded('go', source) is None


def test_original_builder_has_no_block_comment_build_excluded_flag(tmp_path):
    target = tmp_path / 'target'
    target.mkdir()
    (target / 'app.go').write_text('/*\n//go:build ignore\n*/\npackage p\nfunc live() {}\n')
    inventory = build_inventory(str(target), str(tmp_path / 'inventory'))
    record, = [file for file in inventory['files'] if file['path'] == 'app.go']
    assert record['language'] == 'go'
    assert 'build_excluded' not in record
    assert any(item['name'] == 'live' for item in record['items'])


def test_original_builder_retains_real_constraint_surface_witness(tmp_path):
    target = tmp_path / 'target'
    target.mkdir()
    (target / 'app.go').write_text('//go:build ignore\n\npackage p\nfunc live() {}\n')
    inventory = build_inventory(str(target), str(tmp_path / 'inventory'))
    record, = [file for file in inventory['files'] if file['path'] == 'app.go']
    assert record['build_excluded']['summary'] == '//go:build ignore'
    assert record['build_excluded']['line'] == 1
