"""Real spatch finds the files of a folder, whatever the folder is called."""

from pathlib import Path

import pytest

from packages.coccinelle.runner import is_available, run_rule, run_rules, run_rules_batched

pytestmark = [pytest.mark.skipif(not is_available(), reason="spatch not installed"),
              pytest.mark.fresh_process]

_OPTIONS = {"allow_scripting": True, "no_includes": True}


def _single(folder: Path, rule: Path):
    return run_rule(folder, rule, timeout=60, **_OPTIONS)


def _batched(folder: Path, rule: Path):
    return run_rules_batched(folder, [rule], timeout=60, **_OPTIONS)[rule.stem]


def _several_workers(folder: Path, rule: Path):
    [result] = run_rules(folder, rule.parent, timeout_per_rule=60, jobs=2, **_OPTIONS)
    return result


@pytest.mark.parametrize("run", [_single, _batched, _several_workers])
@pytest.mark.parametrize("name", ["plain", "my project", "a;b", "it's (new) $5", "link"])
def test_a_folder_is_searched(tmp_path, run, name):
    rule = tmp_path / "rules" / "df.cocci"
    rule.parent.mkdir()
    rule.write_text("@df@\nexpression E;\nposition p;\n@@\nfree(E);\n* free@p(E);\n")
    folder = tmp_path / name
    if name == "link":
        (tmp_path / "real").mkdir()
        folder.symlink_to(tmp_path / "real")
    else:
        folder.mkdir()
    (folder / "sub").mkdir()
    files = [folder / "a.c", folder / "sub" / "b.c"]
    for file in files:
        file.write_text("void f(char *p) {\n    free(p);\n    free(p);\n}\n")
    result = run(folder, rule)
    assert result.errors == []
    assert sorted(match.file for match in result.matches) == [str(file) for file in files]
    assert result.files_examined == [str(file) for file in files]
