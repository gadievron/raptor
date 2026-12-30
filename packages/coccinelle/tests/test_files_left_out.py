"""A file that spatch left out of a folder does not count as examined."""

import os
from pathlib import Path

import pytest

from packages.coccinelle.runner import is_available, run_rule, run_rules, run_rules_batched

pytestmark = [pytest.mark.skipif(not is_available(), reason="spatch not installed"),
              pytest.mark.fresh_process]

_RULE = "@df@\nexpression E;\nposition p;\n@@\nfree(E);\n* free@p(E);\n"
_MATCH = "void f(char *p) {\n    free(p);\n    free(p);\n}\n"


def _single(folder: Path, rule: Path):
    return run_rule(folder, rule, allow_scripting=True, no_includes=True, timeout=60)


def _batched(folder: Path, rule: Path):
    return run_rules_batched(
        folder, [rule], allow_scripting=True, no_includes=True, timeout=60)[rule.stem]


def _several_workers(folder: Path, rule: Path):
    [result] = run_rules(folder, rule.parent, allow_scripting=True, no_includes=True,
                         timeout_per_rule=60, jobs=2)
    return result


@pytest.fixture(params=[_single, _batched, _several_workers])
def run(request, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "df.cocci").write_text(_RULE)
    folder = tmp_path / "source"
    folder.mkdir()
    (folder / "a.c").write_text(_MATCH)
    return folder, lambda: request.param(folder, rules / "df.cocci")


def _names(result):
    return {os.path.basename(name) for name in result.files_examined}


@pytest.mark.parametrize("parts_exist", [False, True])
def test_a_name_with_a_line_break(run, parts_exist):
    folder, scan = run
    (folder / "b\nc.c").write_text(_MATCH)
    if parts_exist:  # Then spatch says nothing about it.
        (folder / "b").write_text("")
        (folder / "c.c").write_text("")
    result = scan()
    assert not result.ok
    assert any("file not examined" in error and "\n" not in error for error in result.errors)
    assert "a.c" in _names(result)
    assert "b\nc.c" not in _names(result)
    assert [Path(match.file).name for match in result.matches] == ["a.c"]


@pytest.mark.parametrize("scan", [_single, _batched, _several_workers])
def test_a_line_break_in_the_folders_own_path(tmp_path, scan):
    rules, folder = tmp_path / "rules", tmp_path / "a\nb" / "source"
    rules.mkdir()
    folder.mkdir(parents=True)
    (rules / "df.cocci").write_text(_RULE)
    (folder / "a.c").write_text(_MATCH)
    result = scan(folder, rules / "df.cocci")
    assert result.errors == []
    assert result.files_examined == [str(folder / "a.c")]
    assert [match.file for match in result.matches] == [str(folder / "a.c")]


def test_a_file_on_which_spatch_fails(run):
    folder, scan = run
    name = os.fsdecode(b"b\xe9.c")
    try:
        (folder / name).write_text(_MATCH)
    except OSError:
        pytest.skip("this file system takes only UTF-8 names")
    result = scan()
    assert not result.ok
    assert any("file not examined" in error for error in result.errors)
    assert name not in _names(result)


def test_a_link_is_not_examined(run):
    folder, scan = run
    (folder / "notes.txt").write_text(_MATCH)
    (folder / "to_text.c").symlink_to("notes.txt")
    (folder / "to_source.c").symlink_to("a.c")
    result = scan()
    assert result.errors == []  # A link is no fault.
    assert _names(result) == {"a.c"}
    assert [Path(match.file).name for match in result.matches] == ["a.c"]


def test_other_names_are_examined(run):
    folder, scan = run
    names = {"a.c", "b\tx.c", "b\x1b[31mx.c", " b x .c", "b'\"$x.c", "-b.c"}
    for name in names:
        (folder / name).write_text(_MATCH)
    result = scan()
    assert result.errors == []
    assert {Path(match.file).name for match in result.matches} == names
    assert _names(result) == names
