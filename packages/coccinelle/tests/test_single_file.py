"""What the sandbox shows when Coccinelle examines a single file."""

import shutil

import pytest

from core.sandbox import python_paths
from packages.coccinelle import runner

RULE = "@r@\nexpression E;\nposition p;\n@@\n* free(E);\n* free@p(E);\n"
SOURCE = "void f(char *p) {\n    free(p);\n    free(p);\n}\n"
PLACES = [("", True), (".ssh", True), (".ssh/more", True), (".config/raptor", True),
          (".local", True), ("work", False), ("work/project", False)]


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(python_paths, "_home_roots", lambda: (tmp_path / "home",))
    return tmp_path / "home"


def _source(home, place):
    folder = home / place
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "a.c").write_text(SOURCE)
    return folder / "a.c"


@pytest.mark.parametrize("place, alone", PLACES)
def test_a_folder_with_other_things_is_not_shown(home, monkeypatch, tmp_path, place, alone):
    source, seen = _source(home, place), {}
    monkeypatch.setattr(runner, "_sandboxed_run", lambda _cmd, **options: seen.update(options))
    runner._confined_default_runner(None, runner.shown_source(source), tmp_path)(["spatch"])
    assert (seen["target"], seen["tool_paths"]) == (
        (None, [str(source)]) if alone else (str(source.parent), []))
    assert runner.shown_source(source.parent) == source.parent


@pytest.mark.skipif(shutil.which("spatch") is None, reason="spatch is not installed")
@pytest.mark.parametrize("run", ["run_rule", "run_rules_batched"])
@pytest.mark.parametrize("place", ["", "work"])
@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
def test_a_match_is_found_in_every_place(home, tmp_path, place, run):
    source, rule = _source(home, place), tmp_path / "r.cocci"
    rule.write_text(RULE)
    if run == "run_rule":
        result = runner.run_rule(source, rule, timeout=60)
    else:
        result = runner.run_rules_batched(source, [rule], timeout=60)["r"]
    assert result.errors == []
    assert [(match.file, match.line) for match in result.matches][-1] == (str(source), 3)
