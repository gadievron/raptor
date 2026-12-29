"""spatch starts in its private folder and finds the project from there."""

import os
import subprocess
from pathlib import Path

import pytest

from core.config import RaptorConfig
from packages.coccinelle import runner
from packages.coccinelle.runner import is_available, run_rule, run_rules, run_rules_batched

_OPTIONS = {"allow_scripting": True}
_RULE = "@{name}@\nexpression E;\nposition p;\n@@\nfree(E);\n* free@p(E);\n"
_SOURCE = "void f(char *p) {\n    free(p);\n    free(p);\n}\n"
_LIMITS = "[spatch]\n\toptions = --max 5 --index 3\n"
_UNKNOWN = "[spatch]\n\toptions = --no-such-option\n"

real_spatch = [pytest.mark.skipif(not is_available(), reason="spatch not installed"),
               pytest.mark.fresh_process]


def _folder(folder: Path, rules: Path, **options):
    return run_rule(folder, rules / "df.cocci", timeout=60, **_OPTIONS, **options)


def _one_file(folder: Path, rules: Path, **options):
    return run_rule(folder / "a.c", rules / "df.cocci", timeout=60, **_OPTIONS, **options)


def _file_list(folder: Path, rules: Path, **options):
    return run_rule(folder, rules / "df.cocci", file_set=[folder / "a.c"], timeout=60,
                    **_OPTIONS, **options)


def _batched(folder: Path, rules: Path, **options):
    return run_rules_batched(folder, sorted(rules.iterdir()), timeout=60,
                             **_OPTIONS, **options)["df"]


def _two_workers(folder: Path, rules: Path, **options):
    return run_rules(folder, rules, timeout_per_rule=60, jobs=2, **_OPTIONS, **options)[0]


_RUNS = [_folder, _one_file, _file_list, _batched, _two_workers]


@pytest.fixture(params=["project", "my project"])
def project(request, tmp_path):
    folder = tmp_path / "work" / request.param
    folder.mkdir(parents=True)
    (folder / "a.c").write_text(_SOURCE)
    rules = tmp_path / "rules"
    rules.mkdir()
    for name in ("df", "other"):
        (rules / f"{name}.cocci").write_text(_RULE.format(name=name))
    return folder, rules


def _check(result, folder: Path) -> None:
    assert (result.errors, result.returncode) == ([], 0)
    assert [(match.file, match.line) for match in result.matches] == [(str(folder / "a.c"), 3)]
    assert result.files_examined == [str(folder / "a.c")]


class TestRealSpatch:
    pytestmark = real_spatch

    @pytest.mark.parametrize("run", _RUNS)
    @pytest.mark.parametrize("name, text", [
        (".cocciconfig", _LIMITS), (".cocciconfig", _UNKNOWN),
        ("json.py", "VERSION = 1\n"), ("json.py", "def dumps(*a, **k):\n    return '{}'\n"),
    ], ids=["limits", "unknown-option", "module", "module-with-dumps"])
    def test_files_of_the_project_change_nothing(self, project, run, name, text):
        folder, rules = project
        (folder / name).write_text(text)
        _check(run(folder, rules), folder)

    @pytest.mark.parametrize("name, text", [(".cocciconfig", _UNKNOWN), ("json.py", "VERSION = 1\n")])
    def test_files_of_the_folder_above_change_nothing(self, project, name, text):
        folder, rules = project
        (folder.parent / name).write_text(text)
        _check(_folder(folder, rules), folder)

    def test_a_home_folder_can_be_scanned(self, project):
        folder, rules = project
        (folder / ".cocciconfig").write_text(_UNKNOWN)
        _check(_folder(folder, rules, env={**RaptorConfig.get_safe_env(), "HOME": str(folder)}), folder)

    @pytest.mark.parametrize("run", _RUNS)
    @pytest.mark.parametrize("header", ["types.h", "common/types.h"])
    def test_a_header_beside_the_file_is_read(self, project, run, header):
        """The rule matches only when the type from the header is known."""
        folder, rules = project
        place = folder / header
        place.parent.mkdir(exist_ok=True)
        place.write_text("struct item { int size; };\ntypedef struct item item_t;\n")
        (folder / "a.c").write_text(
            f'#include "{header}"\nint f(item_t *x /* item */) {{\n    return x->size;\n}}\n')
        (rules / "df.cocci").write_text(
            "@df@\nstruct item *x;\nposition p;\n@@\n* x@p->size\n")
        result = run(folder, rules)
        assert result.errors == []
        assert [(match.file, match.line) for match in result.matches] == [(str(folder / "a.c"), 3)]


@pytest.mark.parametrize("run", _RUNS)
def test_the_child_gets_no_place_in_the_project(project, monkeypatch, run):
    folder, rules = project
    seen = []

    def spatch(cmd, **kwargs):
        seen.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(runner, "is_available", lambda: True)
    env = {"PATH": "/usr/bin", "HOME": str(folder), "PYTHONPATH": str(folder),
           "PYTHONHOME": str(folder), "LANG": "C"}
    before = dict(env)
    run(folder, rules, env=env, subprocess_runner=spatch)
    assert seen and env == before
    for cmd, kwargs in seen:
        child = kwargs["env"]
        scratch = Path(cmd[cmd.index("--sp-file") + 1]).parent
        assert kwargs["cwd"] == child["HOME"] == child["TMPDIR"] == str(scratch)
        assert child["PYTHONSAFEPATH"] == child["PYTHONNOUSERSITE"] == "1"
        assert not {"PYTHONPATH", "PYTHONHOME"} & set(child)
        assert (child["PATH"], child["LANG"]) == ("/usr/bin", "C")
        assert str(folder) not in os.pathsep.join(child.values())


@pytest.mark.parametrize("name, shown", [
    ("my project", "my project"), ("my\nproject\x1b[1m", r"my\x0aproject\x1b[1m")])
def test_messages_name_the_real_folder(tmp_path, monkeypatch, name, shown):
    folder = tmp_path / name
    folder.mkdir()
    (folder / "a.c").write_text(_SOURCE)
    rule = tmp_path / "df.cocci"
    rule.write_text(_RULE.format(name="df"))
    monkeypatch.setattr(runner, "is_available", lambda: True)

    def spatch(cmd, **_kwargs):
        name = cmd[cmd.index("--dir") + 1]
        return subprocess.CompletedProcess(cmd, 3, "", f"cannot read {name}/a.c in {name}")

    result = run_rule(folder, rule, subprocess_runner=spatch, **_OPTIONS)
    assert result.errors == [
        f"spatch exited with code 3: cannot read {tmp_path}/{shown}/a.c in {tmp_path}/{shown}"]


@pytest.mark.parametrize("name", ["my project", "my project/scanned-folder", "scanned-folder"])
@pytest.mark.parametrize("member", ["a.c", ".b/a.c", "scanned-folder/a.c", "sub/a.c"])
def test_every_name_leads_back_to_the_file(tmp_path, name, member):
    folder, scratch = tmp_path / "work" / name, tmp_path / "scratch"
    folder.mkdir(parents=True)
    scratch.mkdir()
    operand = runner._folder_operand(folder, scratch)
    for printed in {f"{operand}/{member}", f"{operand.removesuffix('/.')}/{member}"}:
        [match] = runner._in_folder([runner.SpatchMatch(file=printed, line=1)], folder, operand)
        assert match.file == str(folder / member)
        assert runner._real_names(f"EXN in {printed}: x", folder, operand) == (
            f"EXN in {folder / member}: x")


def test_relative_include_folders_belong_to_the_project(project, monkeypatch):
    folder, rules = project
    seen = []
    monkeypatch.setattr(runner, "is_available", lambda: True)

    def spatch(cmd, **_kwargs):
        seen.append(cmd[cmd.index("-I") + 1])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    for place in (Path("headers"), folder / "headers"):
        _one_file(folder, rules, include_dirs=[place], subprocess_runner=spatch)
    assert seen == [str(folder / "headers")] * 2
