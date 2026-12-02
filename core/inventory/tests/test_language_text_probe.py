"""Immutable source probing and filesystem discovery share one classifier."""

import pytest

from core.inventory import languages


@pytest.mark.parametrize('text,allow_shebang,expected', [
    ('#!/usr/bin/env -S python3.12 -u\nprint(1)\n', True, 'python'),
    ('#!/usr/bin/env -S python3.12 -u\nprint(1)\n', False, None),
    ('#!/usr/bin/unknown-interpreter\n', True, None),
    ('<?php\necho 1;\n', False, 'php'),
    ('\ufeff  <?php\necho 1;\n', True, 'php'),
    ('plain prose quotes <?php later', True, None),
    ('\x00<?php\necho 1;\n', True, None),
    ('', True, None),
])
def test_text_and_file_probes_agree(tmp_path, text, allow_shebang, expected):
    file = tmp_path / 'input'
    file.write_text(text, encoding='utf-8')
    assert languages.detect_language_from_text(text, allow_shebang=allow_shebang) == expected
    assert languages.detect_language_from_content(str(file), allow_shebang=allow_shebang) == expected


def test_text_probe_never_reads_a_path(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError('captured text must not trigger another filesystem read')
    monkeypatch.setattr(languages, '_read_probe_head', forbidden)
    assert languages.detect_language_from_text('#!/usr/bin/python3\n') == 'python'


def test_text_probe_uses_the_existing_byte_bound(tmp_path):
    text = ' ' * languages._CONTENT_PROBE_BYTES + '<?php\n'
    file = tmp_path / 'input'
    file.write_text(text)
    assert languages.detect_language_from_content(str(file)) is None
    assert languages.detect_language_from_text(text) is None


def test_text_probe_rejects_unencodable_source():
    assert languages.detect_language_from_text('<?php\ud800') is None
