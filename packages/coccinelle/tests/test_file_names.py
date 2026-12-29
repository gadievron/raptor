"""Every file is searched, whatever its name and folder. Real spatch."""

import textwrap

import pytest

from packages.coccinelle import runner
from packages.coccinelle.runner import is_available, run_rule, run_rules, run_rules_batched

pytestmark = [pytest.mark.skipif(not is_available(), reason="spatch not installed"),
              pytest.mark.fresh_process]

_RULE = textwrap.dedent("""\
    @r@
    expression E;
    position p;
    @@
    free(E);
    * free@p(E);
""")
_SOURCE = "void f(char *q) {\n    free(q);\n    free(q);\n}\n"
_QUIET = "void g(void) { }\n"


def _single(_folder, files, rule):
    return run_rule(files[0], rule, timeout=60)


def _list(folder, files, rule):
    return run_rule(folder, rule, file_set=files, timeout=60)


def _folder(folder, _files, rule):
    return run_rule(folder, rule, timeout=60)


def _batched(folder, _files, rule):
    return run_rules_batched(folder, [rule], timeout=60)[rule.stem]


def _workers(folder, _files, rule):
    [result] = run_rules(folder, rule.parent, timeout_per_rule=60, jobs=2)
    return result


def _search(tmp_path, monkeypatch, run, folder, names):
    """The names of the files with a match, and the lines that spatch printed."""
    rules, source, lines = tmp_path / "rules", tmp_path / folder, []
    rules.mkdir()
    source.mkdir()
    rule = rules / "twice.cocci"
    rule.write_text(_RULE)
    files = [source / name for name in names]
    for path in files:
        path.write_text(_SOURCE)
    (source / "quiet.c").write_text(_QUIET)
    real = runner._sandboxed_run

    def recorded(*args, **kwargs):
        done = real(*args, **kwargs)
        lines.extend((done.stdout + done.stderr).splitlines())
        return done

    monkeypatch.setattr(runner, "_sandboxed_run", recorded)
    result = run(source, [*files, source / "quiet.c"], rule)
    assert result.errors == []
    assert {match.line for match in result.matches} == {3}
    return {match.file.rpartition("/")[2] for match in result.matches}, lines


@pytest.mark.parametrize("folder", ["source", "my source", "it's; one"])
def test_a_list_of_files_in_any_folder(tmp_path, monkeypatch, folder):
    names = {"a.c", "b.c"}
    assert _search(tmp_path, monkeypatch, _list, folder, sorted(names))[0] == names


@pytest.mark.parametrize("run", [_single, _list, _folder, _batched, _workers])
def test_special_characters_are_part_of_the_name(tmp_path, monkeypatch, run):
    name = "a$(echo other >&2);b 'c.c"
    found, lines = _search(tmp_path, monkeypatch, run, "source", [name])
    assert found == {name}
    assert "other" not in lines
