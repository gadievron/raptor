"""Shell source spans only: no shell/Perl program or interpreter executes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.extractors as module
from core.inventory.extractors import FunctionInfo, PerlExtractor, ShellExtractor, extract_items

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/extractors.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_SHELL_ESCAPE_ROOT"), os.getenv("ANALYSIS_SHELL_ESCAPE_SHA"))


def _observe(source):
    direct = ShellExtractor().extract("owned.sh", source)
    selected = module._REGEX_EXTRACTORS["shell"]
    factory = extract_items("owned.sh", "shell", source)
    return direct, selected, factory


def _project(items):
    return [i.to_dict() for i in items if i.kind == "function"]


def test_escaped_closing_brace_is_not_the_function_compound_end():
    source = "work() {\n printf '%s\\n' \\}\n echo retained\n}\n"
    direct, selected, factory = _observe(source)
    assert isinstance(selected, ShellExtractor)
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("work", 1, 4)]
    assert _project(factory) == _project(direct)
    assert FunctionInfo.from_dict(direct[0].to_dict()).to_dict() == direct[0].to_dict()


@pytest.mark.parametrize("argument", [r"\}", r"\{", r"\\\}", r"\\\{"],
                         ids=["close", "open", "odd-slashes-close", "odd-slashes-open"])
def test_unquoted_escaped_brace_arguments_do_not_change_body_depth(argument):
    source = "work() {\n printf '%s\\n' " + argument + "\n echo retained\n}\n"
    direct, selected, factory = _observe(source)
    assert isinstance(selected, ShellExtractor)
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("work", 1, 4)]
    assert _project(factory) == _project(direct)


@pytest.mark.parametrize("statement", [
    r" printf '%s\n' \\",
    r" printf '%s\n' \"}",
    r" printf '%s\n' \'{",
    r" printf '%s\n' \#",
], ids=["backslash-pair", "immediate-double-quote", "immediate-single-quote", "escaped-hash"])
def test_existing_escape_and_quote_neighbors_keep_real_body_end(statement):
    source = "work() {\n" + statement + "\n echo retained\n}\n"
    direct, _selected, factory = _observe(source)
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("work", 1, 4)]
    assert _project(factory) == _project(direct)


def test_even_slashes_do_not_escape_a_later_real_closing_operator():
    source = "work() {\n printf '%s\\n' \\\\ ; }\n"
    direct, _selected, factory = _observe(source)
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("work", 1, 2)]
    assert _project(factory) == _project(direct)


def test_following_function_and_physical_redefinition_are_preserved():
    source = "work() {\n printf '%s\\n' \\}\n echo retained\n}\nwork() {\n echo second\n}\n"
    direct, _selected, factory = _observe(source)
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("work", 1, 4), ("work", 5, 7)]
    assert _project(factory) == _project(direct)


@pytest.mark.parametrize("source,expected", [
    ("work() {\n # } in comment\n echo retained\n}\n", 4),
    ("work() {\n echo '${#value}'\n echo retained\n}\n", 4),
    ("work() {\n echo ${#value}\n echo retained\n}\n", 4),
    ("work() {\n printf '%s\\n' \"first\nsecond\"\n echo retained\n}\n", 5),
], ids=["comment", "quoted-expansion", "unquoted-expansion", "legacy-multiline-quote"])
def test_unchanged_supported_comment_expansion_and_multiline_controls(source, expected):
    direct, _selected, factory = _observe(source)
    assert direct[0].line_end == expected
    assert _project(factory) == _project(direct)


def test_shared_perl_default_keeps_existing_string_comment_and_body_spans():
    source = 'sub work {\n print "escaped \\} and {";\n # ignored }\n return 1;\n}\n'
    direct = PerlExtractor().extract("owned.pl", source)
    factory = extract_items("owned.pl", "perl", source)
    assert [(f.name, f.line_start, f.line_end) for f in direct] == [("work", 1, 5)]
    assert _project(factory) == _project(direct)


def test_existing_per_function_scan_bound_still_returns_unknown_beyond_cap():
    source = "work() {\n" + " echo retained\n" * 3999 + "}\n"
    direct, _selected, factory = _observe(source)
    assert direct[0].name == "work" and direct[0].line_start == 1
    assert direct[0].line_end is None
    assert _project(factory) == _project(direct)


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
