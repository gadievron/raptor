"""Directory study discovery admits bounded source hints without certifying them."""
import os

import pytest

from core.concepts import lang_resolve as resolve
from core.inventory.extractors import _ts_parser_for


_PYTHON = '#!/usr/bin/env python3\ndef helper():\n    return 1\n'
_JAVASCRIPT = '#!/usr/bin/env node\nfunction helper() { return 1; }\n'
_PHP = '<?php\nfunction helper() { return 1; }\n'


@pytest.mark.parametrize('name,source,language', [
    ('launcher', _PYTHON, 'python'),
    ('runner', _JAVASCRIPT, 'javascript'),
    ('module.blob', _PHP, 'php'),
    ('module.inc', _PHP, 'php'),
])
def test_directory_identifiers_use_content_routing(tmp_path, name, source, language):
    if language != 'python' and _ts_parser_for(language) is None:
        pytest.skip(f'{language} grammar unavailable')
    (tmp_path / name).write_text(source)
    assert resolve.has_study_sources(tmp_path)
    result = resolve.resolve_identifiers(tmp_path, ['helper'])
    assert not result.unresolved
    item, = result.items
    assert item.file == name and item.name == 'helper'
    assert 'helper' in item.definition


def test_safe_resolve_inherits_actual_directory_discovery(tmp_path):
    from core.audit.knowledge_study import _safe_resolve

    (tmp_path / 'launcher').write_text(_PYTHON)
    result = _safe_resolve(tmp_path, ['helper'])
    item, = result.items
    assert item.name == 'helper' and item.file == 'launcher'
    assert not result.unresolved


@pytest.mark.parametrize('name,source', [
    ('notes.txt', _PYTHON),
    ('owned.rb', _PHP),
    ('unknown', '#!/usr/bin/not-an-interpreter\ndef helper(): pass\n'),
    ('quoted.txt', 'An example:\n<?php\nfunction helper() {}\n'),
])
def test_directory_probe_preserves_language_and_document_limits(tmp_path, name, source):
    (tmp_path / name).write_text(source)
    assert resolve._iter_source_files(tmp_path) == []
    result = resolve.resolve_identifiers(tmp_path, ['helper'])
    assert not result.items and result.unresolved


def test_binary_head_is_not_a_source_hint(tmp_path):
    (tmp_path / 'launcher').write_bytes(_PYTHON.encode() + b'\x00')
    assert resolve._iter_source_files(tmp_path) == []


def test_explicit_c_suffix_scope_does_not_admit_non_c_content(tmp_path):
    (tmp_path / 'launcher').write_text(_PYTHON)
    (tmp_path / 'module.blob').write_text(_PHP)
    native = tmp_path / 'owned.c'
    native.write_text('void helper(void) {}\n')
    assert resolve._iter_source_files(tmp_path, suffixes=frozenset({'.c', '.h'})) == [native]


def test_known_unsupported_languages_are_not_content_probed(tmp_path, monkeypatch):
    import core.source

    (tmp_path / 'owned.rb').write_text(_PHP)

    def forbidden(*args, **kwargs):
        raise AssertionError('recognised unsupported language must not be read')

    monkeypatch.setattr(core.source, 'read_contained_bytes', forbidden)
    assert resolve._iter_source_files(tmp_path) == []


def test_discovery_reads_only_a_bounded_head_and_retains_vendor_exclusions(tmp_path, monkeypatch):
    import core.source

    (tmp_path / 'launcher').write_text(_PYTHON + '# tail\n' * 1000)
    vendor = tmp_path / 'vendor'
    vendor.mkdir()
    (vendor / 'hidden').write_text(_PYTHON)
    native = core.source.read_contained_bytes
    reads = []

    def observe(root, path, max_bytes):
        reads.append((path, max_bytes))
        return native(root, path, max_bytes)

    monkeypatch.setattr(core.source, 'read_contained_bytes', observe)
    assert resolve._iter_source_files(tmp_path) == [tmp_path / 'launcher']
    assert reads == [(type(tmp_path)('launcher'), 1024)]


def test_captured_resolution_reclassifies_a_changed_discovery_hint(tmp_path, monkeypatch):
    import core.source

    path = tmp_path / 'launcher'
    path.write_text(_PYTHON)
    native = core.source.read_contained_bytes

    def change_after_probe(root, relative, max_bytes):
        captured = native(root, relative, max_bytes)
        path.write_text('This is no longer source.\n')
        return captured

    monkeypatch.setattr(core.source, 'read_contained_bytes', change_after_probe)
    result = resolve.resolve_identifiers(tmp_path, ['helper'])
    assert not result.items and result.unresolved


def test_file_and_directory_symlinks_are_not_discovered(tmp_path):
    root = tmp_path / 'target'
    root.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'launcher').write_text(_PYTHON)
    (root / 'linked').symlink_to(outside / 'launcher')
    (root / 'linked-directory').symlink_to(outside, target_is_directory=True)
    assert resolve._iter_source_files(root) == []


@pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason='FIFO fixtures require POSIX')
def test_fifo_is_not_probed(tmp_path, monkeypatch):
    import core.source

    os.mkfifo(tmp_path / 'launcher')

    def forbidden(*args, **kwargs):
        raise AssertionError('a FIFO is not a regular source candidate')

    monkeypatch.setattr(core.source, 'read_contained_bytes', forbidden)
    assert resolve._iter_source_files(tmp_path) == []


def test_probe_work_overflow_refuses_the_whole_scope(tmp_path, monkeypatch):
    from core.audit.knowledge_study import _safe_resolve

    (tmp_path / 'a.py').write_text('def helper():\n    return 1\n')
    (tmp_path / 'b.txt').write_text('not source')
    (tmp_path / 'c.txt').write_text('not source')
    monkeypatch.setattr(resolve, '_SOURCE_CONTENT_PROBE_BOUND', 1)
    for result in (resolve.resolve_identifiers(tmp_path, ['helper']), _safe_resolve(tmp_path, ['helper'])):
        assert not result.items
        assert result.unresolved == [{'name': 'helper', 'language': '',
                                      'reason': 'source discovery content-probe limit exceeded'}]


def test_entry_work_overflow_is_explicit_and_does_not_disable_startup(tmp_path, monkeypatch):
    (tmp_path / 'one.txt').write_text('not source')
    (tmp_path / 'two.txt').write_text('not source')
    monkeypatch.setattr(resolve, '_SOURCE_SCAN_ENTRY_BOUND', 1)
    assert resolve.has_study_sources(tmp_path) is True
    result = resolve.resolve_identifiers(tmp_path, ['helper'])
    assert not result.items
    assert result.unresolved == [{'name': 'helper', 'language': '',
                                  'reason': 'source discovery entry limit exceeded'}]


def test_accepted_file_overflow_does_not_hide_an_ambiguous_definition(tmp_path):
    (tmp_path / 'one.py').write_text('def helper():\n    return 1\n')
    (tmp_path / 'two.py').write_text('def helper():\n    return 2\n')
    result = resolve.resolve_identifiers(tmp_path, ['helper'], max_files=1)
    assert not result.items
    assert result.unresolved == [{'name': 'helper', 'language': '',
                                  'reason': 'directory source candidate limit exceeded'}]
