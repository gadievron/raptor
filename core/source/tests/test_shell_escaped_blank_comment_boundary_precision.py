"""Shell source text only: no shell interpreter or target program execution."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.source import strip as module

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/source/strip.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_SHELL_BLANK_ROOT"), os.getenv("ANALYSIS_SHELL_BLANK_SHA"))


def test_original_dispatch_preserves_hash_after_escaped_word_blank():
    source = "printf '%s\\n' word\\ #payload\n"
    dispatched = module.strip_comments(source, "owned.sh")
    direct = module.strip_shell_comments(source)
    assert dispatched == source
    assert direct == source


@pytest.mark.parametrize("count,preserved", [(1, True), (2, False), (3, True), (4, False)],
                         ids=["one-quotes", "two-paired", "three-quotes", "four-paired"])
@pytest.mark.parametrize("blank", [" ", "\t"], ids=["space", "tab"])
def test_inline_blank_backslash_parity_defines_hash_word_membership(count, preserved, blank):
    prefix = 'echo word' + '\\' * count + blank
    source = prefix + '#payload\n'
    expected = source if preserved else prefix + '\n'
    dispatched = module.strip_comments(source, "owned.sh")
    direct = module.strip_shell_comments(source)
    assert dispatched == expected and direct == expected


@pytest.mark.parametrize("source,expected", [
    ('echo word #real\n', 'echo word \n'),
    ('echo word\t#real\n', 'echo word\t\n'),
    ('#real\necho kept\n', '\necho kept\n'),
    ('echo word\\  #real\n', 'echo word\\  \n'),
    ('echo word\\\t #real\n', 'echo word\\\t \n'),
    ('{ #real\n echo kept\n}\n', '{ \n echo kept\n}\n'),
], ids=["space-comment", "tab-comment", "line-comment", "second-space-boundary",
        "space-after-escaped-tab", "brace-group-comment"])
def test_actual_unquoted_word_boundaries_still_start_comments(source, expected):
    assert module.strip_comments(source, "owned.sh") == expected


@pytest.mark.parametrize("source,expected", [
    ('echo "word #data" #real\n', 'echo "word #data" \n'),
    ("echo 'word #data' #real\n", "echo 'word #data' \n"),
    ('echo "word"\\ #payload #real\n', 'echo "word"\\ #payload \n'),
    ('echo word\\#payload #real\n', 'echo word\\#payload \n'),
    ('echo word#payload #real\n', 'echo word#payload \n'),
    ('echo ${#value} #real\n', 'echo ${#value} \n'),
], ids=["double-quote", "single-quote", "quote-then-escaped-blank", "escaped-hash",
        "ordinary-word-hash", "length-expansion"])
def test_quote_hash_and_existing_parameter_neighbors(source, expected):
    assert module.strip_comments(source, "owned.sh") == expected


@pytest.mark.parametrize("suffix", ["sh", "bash", "zsh"], ids=["shell", "bash", "zsh"])
def test_existing_shell_suffix_dispatch_and_line_count(suffix):
    source = 'echo word\\ #payload\necho next #real\n'
    result = module.strip_comments(source, 'owned.' + suffix)
    assert result == 'echo word\\ #payload\necho next \n'
    assert result.count('\n') == source.count('\n') == 2


def test_unknown_suffix_keeps_exact_source_and_long_run_has_no_new_cap():
    source = 'echo word' + '\\' * 1001 + ' #payload\n'
    shell = module.strip_comments(source, 'owned.sh')
    unknown = module.strip_comments(source, 'owned.unknown')
    assert shell == source and unknown == source


def test_plain_origin_contract():
    _origin()


def test_partial_diagnostic_pins_refuse():
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(str(SRC), None)
