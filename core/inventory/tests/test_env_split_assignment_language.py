"""GNU env -S assignment values are not interpreter-name hints."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import languages

_PINS = ("ANALYSIS_ENV_SPLIT_EXPECTED_ROOT", "ANALYSIS_ENV_SPLIT_LANGUAGES_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(languages.__file__).resolve()
    assert actual == root / "core/inventory/languages.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty env split diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


_POSITIVES = [
    ("FOO=bar python3", "python"),
    ("FOO= python3.12", "python"),
    ("FIRST=one SECOND=two /usr/bin/python3 -O", "python"),
    ("FOO=/usr/bin/python3 perl", "perl"),
    ("FOO=/usr/bin/perl ruby", "ruby"),
    ("FOO=bar node", "javascript"),
]


@pytest.mark.parametrize("tail,expected", _POSITIVES)
def test_original_parser_selects_literal_command_after_assignments(tail, expected):
    head = ("#!/usr/bin/env -S " + tail + "\n# source\n").encode()
    assert languages._parse_shebang(head) == expected


@pytest.mark.parametrize("detector", ["detect_language_from_shebang", "detect_language_from_content"])
@pytest.mark.parametrize("tail,expected", _POSITIVES)
def test_genuine_file_probe_reads_owned_source_and_returns_command_hint(tmp_path, detector, tail, expected):
    # File bytes are inert: no env/interpreter/process execution or PATH lookup.
    source = ("#!/usr/bin/env -S " + tail + "\n# self-authored source\n").encode()
    path = tmp_path / "launcher"
    path.write_bytes(source)
    assert getattr(languages, detector)(str(path)) == expected
    assert path.read_bytes() == source


@pytest.mark.parametrize("tail", [
    "FOO=bar", "FOO=/usr/bin/python3", "FOO=bar -unknown python3",
    "FOO=bar ${INTERPRETER}", 'FOO="space value" python3',
    "FOO=space\\ value python3", "FOO=${VALUE} python3", "FOO=bar # python3",
    "FOO=é python3", "9BAD=value python3", "FOO=a=b python3",
])
def test_unsupported_assignment_split_options_expansion_and_missing_command_refuse(tail):
    assert languages._parse_shebang(("#!/usr/bin/env -S " + tail + "\n").encode()) is None


@pytest.mark.parametrize("head,expected", [
    ("#!/usr/bin/env python3\n", "python"),
    ("#!/usr/bin/env -S python3\n", "python"),
    ("#!/usr/bin/python3.12\n", "python"),
    ("#!/bin/sh\n", "shell"),
    ("#!/usr/bin/env unrecognized\n", None),
    ("plain source\n", None),
])
def test_ordinary_existing_interpreter_hint_contract_is_retained(head, expected):
    assert languages._parse_shebang(head.encode()) == expected


def test_assignment_token_cap_declines_before_new_selection():
    head = "#!/usr/bin/env -S " + " ".join("A%d=x" % i for i in range(31)) + " python3\n"
    assert languages._parse_shebang(head.encode()) is None


def test_content_probe_shebang_admission_flag_stays_authoritative(tmp_path):
    path = tmp_path / "named.txt"
    path.write_text("#!/usr/bin/env -S FOO=bar python3\n")
    assert languages.detect_language_from_content(str(path), allow_shebang=False) is None


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("api", ["parse", "detect_language_from_shebang", "detect_language_from_content"])
@pytest.mark.parametrize("raw_line", [
    b'/usr/bin/env -S FOO=x python3\xa0',
    b'/usr/bin/env -S FOO=x python3\x85',
    b'\xa0/usr/bin/env -S FOO=x python3',
    b'\x85/usr/bin/env -S FOO=x python3',
    b'/usr/bin/env -S FOO=x python3\x1c',
])
def test_raw_nonascii_or_control_edges_cannot_be_erased_into_known_command(tmp_path, api, raw_line):
    source = b'#!' + raw_line + b'\n# inertsource\n'
    if api == 'parse':
        assert languages._parse_shebang(source) is None
    else:
        path = tmp_path / 'launcher'
        path.write_bytes(source)
        assert getattr(languages, api)(str(path)) is None
        assert path.read_bytes() == source


@pytest.mark.parametrize("api", ["parse", "detect_language_from_shebang", "detect_language_from_content"])
@pytest.mark.parametrize("raw_line", [
    b'/usr/bin/env -S FOO=x python3 ',
    b'\t/usr/bin/env -S FOO=x python3\t',
    b'/usr/bin/env -S FOO=x python3\r',
])
def test_closed_ascii_layout_retains_interpreter_name_hint(tmp_path, api, raw_line):
    source = b'#!' + raw_line + b'\n# inertsource\n'
    if api == 'parse':
        assert languages._parse_shebang(source) == 'python'
    else:
        path = tmp_path / 'launcher'
        path.write_bytes(source)
        assert getattr(languages, api)(str(path)) == 'python'
        assert path.read_bytes() == source


@pytest.mark.parametrize("api", ["parse", "file-probe"])
@pytest.mark.parametrize("detector,constant,limit", [
    ('detect_language_from_shebang', '_SHEBANG_PROBE_BYTES', 160),
    ('detect_language_from_content', '_CONTENT_PROBE_BYTES', 1024),
])
def test_exact_probe_cut_cannot_turn_long_command_basename_into_python(tmp_path, api, detector, constant, limit):
    assert getattr(languages, constant) == limit
    prefix, suffix = b'#!/usr/bin/env -S FOO=x ', b'/python3'
    head = prefix + b'/' + b'x' * (limit - len(prefix) - len(suffix) - 1) + suffix
    assert len(head) == limit and b'\n' not in head
    source = head + b'unknown\n# inertsource\n'
    if api == 'parse':
        assert languages._parse_shebang(source[:limit]) is None
        assert languages._parse_shebang(source) is None
    else:
        path = tmp_path / 'launcher'
        path.write_bytes(source)
        assert getattr(languages, detector)(str(path)) is None
        assert path.read_bytes() == source


@pytest.mark.parametrize("api", ["parse", "file-probe"])
@pytest.mark.parametrize("detector,constant,limit", [
    ('detect_language_from_shebang', '_SHEBANG_PROBE_BYTES', 160),
    ('detect_language_from_content', '_CONTENT_PROBE_BYTES', 1024),
])
def test_lf_inside_exact_probe_bound_retains_complete_command_hint(tmp_path, api, detector, constant, limit):
    assert getattr(languages, constant) == limit
    prefix, suffix = b'#!/usr/bin/env -S FOO=x ', b'/python3'
    head = prefix + b'/' + b'x' * (limit - len(prefix) - len(suffix) - 2) + suffix + b'\n'
    assert len(head) == limit and head.endswith(b'python3\n')
    # Static command-token/probe geometry only, not PATH/existence/kernel proof.
    if api == 'parse':
        assert languages._parse_shebang(head) == 'python'
    else:
        path = tmp_path / 'launcher'
        path.write_bytes(head + b'# inertsource\n')
        assert getattr(languages, detector)(str(path)) == 'python'


def test_unterminated_new_assignment_branch_has_no_eof_proof():
    assert languages._parse_shebang(b'#!/usr/bin/env -S FOO=x python3') is None
