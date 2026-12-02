"""Explicit study files use their captured content without wider discovery."""

import os

import pytest

from core.concepts.lang_resolve import language_for_path, resolve_identifiers
from core.inventory import languages
from core.inventory.extractors import _ts_parser_for


_PYTHON = '#!/usr/bin/env python3\ndef helper():\n    return 1\n'
_PHP = '<?php\nfunction helper() { return 1; }\n'
_CPP = 'namespace Api {\nclass Context { public: int helper() { return 1; } };\n}\n'


@pytest.mark.parametrize('file,source,subject,include_c,language', [
    pytest.param('launcher', _PYTHON, 'helper', False, 'python', id='python-script'),
    pytest.param('launcher', _PHP, 'helper', False, 'php', id='php-script'),
    pytest.param('helpers.inc', _PHP, 'helper', False, 'php', id='php-include'),
    pytest.param('helpers.h', _CPP, 'Context.helper', True, 'cpp', id='cpp-header'),
])
def test_explicit_source_uses_content_routing(tmp_path, file, source, subject, include_c, language):
    if language != 'python' and _ts_parser_for(language) is None:
        pytest.skip(f'{language} grammar unavailable')
    path = tmp_path / file
    path.write_text(source)
    result = resolve_identifiers(tmp_path, [subject], files=[path], include_c=include_c)
    assert not result.unresolved
    assert len(result.items) == 1
    item = result.items[0]
    assert item.name == 'helper'
    assert item.file == file
    assert 'helper' in item.definition
    if language == 'cpp':
        assert item.related_items == ['Context']


def test_captured_language_does_not_probe_the_path(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError('captured source classification must not reread a path')

    monkeypatch.setattr(languages, '_read_probe_head', refuse)
    missing = tmp_path / 'not-on-disk'
    assert not missing.exists()
    assert language_for_path(missing, content=_PYTHON) == 'python'
    assert language_for_path(missing) is None


@pytest.mark.parametrize('file,source,include_c', [
    ('notes.txt', _PYTHON, False),
    ('owned.rb', '#!/usr/bin/ruby\ndef helper\nend\n', False),
    ('owned.lua', 'function helper() end\n', False),
    ('helpers.h', _CPP, False),
    ('unknown', '#!/usr/bin/unknown-interpreter\ndef helper(): pass\n', False),
])
def test_explicit_content_keeps_existing_language_limits(tmp_path, file, source, include_c):
    path = tmp_path / file
    path.write_text(source)
    result = resolve_identifiers(tmp_path, ['helper'], files=[path], include_c=include_c)
    assert not result.items
    assert result.unresolved


@pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason='FIFO fixtures require POSIX')
def test_explicit_fifo_is_not_read_as_source(tmp_path):
    path = tmp_path / 'owned.py'
    os.mkfifo(path)
    result = resolve_identifiers(tmp_path, ['helper'], files=[path])
    assert not result.items and result.unresolved


def test_explicit_candidate_limit_precedes_content_reads(tmp_path, monkeypatch):
    import core.source

    notes, source = tmp_path / 'notes.txt', tmp_path / 'owned.py'
    notes.write_text('not source\n')
    source.write_text(_PYTHON)
    native_read = core.source.read_text_capped
    reads = []

    def read(path, *args, **kwargs):
        reads.append(path)
        return native_read(path, *args, **kwargs)

    monkeypatch.setattr(core.source, 'read_text_capped', read)
    result = resolve_identifiers(tmp_path, ['helper'], files=[notes, source], max_files=2)
    assert len(result.items) == 1 and result.items[0].name == 'helper'
    assert reads == [notes, source]
    reads.clear()
    refused = resolve_identifiers(tmp_path, ['helper'], files=[notes, source], max_files=1)
    assert not refused.items
    assert refused.unresolved == [{'name': 'helper', 'language': '',
                                   'reason': 'explicit source candidate limit exceeded'}]
    assert not reads


def test_explicit_source_symlink_is_not_read(tmp_path):
    source = tmp_path / 'owned.py'
    source.write_text(_PYTHON)
    link = tmp_path / 'linked.py'
    try:
        link.symlink_to(source)
    except (NotImplementedError, OSError):
        pytest.skip('symlink fixture unavailable')
    result = resolve_identifiers(tmp_path, ['helper'], files=[link])
    assert not result.items and result.unresolved


def test_known_unsupported_explicit_paths_do_not_read_content(tmp_path, monkeypatch):
    import core.source

    files = [tmp_path / 'owned.rb', tmp_path / 'owned.lua', tmp_path / 'owned.h']
    for path in files:
        path.write_text('not a supported study input in this mode\n')

    def refuse(*args, **kwargs):
        raise AssertionError('unsupported filename language must not trigger a read')

    monkeypatch.setattr(core.source, 'read_text_capped', refuse)
    result = resolve_identifiers(tmp_path, ['helper'], files=files)
    assert not result.items and result.unresolved
