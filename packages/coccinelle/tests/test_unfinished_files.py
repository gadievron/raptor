"""After a scan that failed, only files that spatch finished count as examined."""

import subprocess

import pytest

from core.coverage.record import build_from_cocci
from packages.coccinelle import runner
from packages.coccinelle.coverage import to_coverage_record
from packages.coccinelle.models import SpatchMatch, SpatchResult

_RULE = "@df@\nexpression E;\nposition p;\n@@\n* free@p(E);\n"


@pytest.fixture
def scan(tmp_path, monkeypatch):
    folder, rule = tmp_path / "source in use", tmp_path / "df.cocci"
    folder.mkdir()
    rule.write_text(_RULE)
    for name in ("a.c", "b.c", "quiet.c"):
        (folder / name).write_text("void f(char *p) { free(p); }\n")
    matches = [SpatchMatch(file=str(folder / name), line=1, rule="df") for name in ("a.c", "b.c")]
    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "_spatch_path", lambda: "/usr/bin/spatch")
    monkeypatch.setattr(runner, "_dedup_matches", lambda _matches: matches)

    def run(stderr="", returncode=0, timeout=False):
        def spatch(command, **options):
            text = stderr.replace("FOLDER", str(folder))
            if timeout:
                raise subprocess.TimeoutExpired(command, 1, output="", stderr=text)
            return subprocess.CompletedProcess(command, returncode, "", text)

        result = runner.run_rule(
            folder, rule, subprocess_runner=spatch, allow_scripting=True, no_includes=True)
        assert result.matches == matches
        return ([name.rsplit("/", 1)[1] for name in result.files_examined],
                [name.rsplit("/", 1)[1] for name in result.files_unfinished])

    return run


def test_a_complete_scan_examines_every_file(scan):
    assert scan() == (["a.c", "b.c", "quiet.c"], [])


@pytest.mark.parametrize("stderr, examined", [
    ("EXN: Failure(\"no\") in FOLDER/a.c\n", ["b.c"]),
    ("EXN: Failure(\"no\") in FOLDER/quiet.c\n", ["a.c", "b.c"]),
    ("Skipping unreadable file: FOLDER/gone.c\n", ["a.c", "b.c"]),
    ("EXN: Failure(\"no\") in FOLDER/a.c\nEXN: Failure(\"no\") in FOLDER/b.c\n", []),
    ("EXN: Failure(\"no\") in FOLDER/other.c\n", []),
    ("EXN: Failure(\"no\")\n", []),
    ("EXN: Failure(\"no\") in FOLDER/a.c\nfatal error: stopped\n", []),
])
def test_files_that_were_finished_stay_examined(scan, stderr, examined):
    assert scan(stderr) == (examined, [n for n in ("a.c", "b.c") if n not in examined])


_BREAKS = {"lf": "\n", "cr": "\r", "vt": "\v", "ff": "\f", "fs": "\x1c", "gs": "\x1d",
           "rs": "\x1e", "nel": "\x85", "ls": "\u2028", "ps": "\u2029"}


@pytest.mark.parametrize("failed", ["a.c{}z.c", "a.c{}", "b.c"])
@pytest.mark.parametrize("mark", [*_BREAKS.values(), " ", "\xa0"], ids=[*_BREAKS, "sp", "nbsp"])
def test_a_failure_is_never_put_down_to_another_file(tmp_path, mark, failed):
    failed = failed.format(mark)
    names = ["a.c", f"a.c{mark}z.c", f"a.c{mark}", "b.c", "c.c"]
    for name in names:
        (tmp_path / name).touch()
    # Python reads the output as text, where a carriage return ends a line.
    printed = f"HANDLING: x\nEXN: Failure(\"no\") in {tmp_path}/{failed}\n".replace("\r", "\n")
    finished = {name.removeprefix(f"{tmp_path}/") for name in runner._finished_files(
        printed, {f"{tmp_path}/{name}" for name in names}, tmp_path, str(tmp_path))}
    breaks = mark in _BREAKS.values()
    assert failed not in finished
    if breaks:
        assert not any(mark in name for name in finished)
    assert {"c.c", "b.c"} - {failed} <= finished
    if mark not in "\n\r":
        assert "a.c" in finished


def test_a_line_break_in_the_folder_above_does_no_harm(tmp_path):
    folder = tmp_path / "my\nsource"
    folder.mkdir()
    files = {str(folder / name) for name in ("a.c", "b.c")}
    for name in files:
        open(name, "w").close()
    printed = f"EXN: Failure(\"no\") in {runner._FOLDER_LINK}/a.c\n"
    assert runner._finished_files(printed, files, folder, runner._FOLDER_LINK) == [
        str(folder / "b.c")]


@pytest.mark.parametrize("ending", [{"returncode": 1}, {"returncode": -9}, {"timeout": True}])
def test_no_file_is_examined_when_spatch_stopped_early(scan, ending):
    assert scan(**ending) == ([], ["a.c", "b.c"])


@pytest.mark.parametrize("build", [build_from_cocci, to_coverage_record])
def test_a_file_that_another_rule_finished_is_examined(build):
    record = build([
        SpatchResult(rule="one", files_unfinished=["a.c", "b.c"], errors=["failed"]),
        SpatchResult(rule="two", files_examined=["a.c"]),
    ])
    assert record["files_examined"] == ["a.c"]
    assert record["files_unfinished"] == ["b.c"]
    assert "files_unfinished" not in build([SpatchResult(rule="two", files_examined=["a.c"])])
