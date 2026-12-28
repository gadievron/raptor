"""After a campaign, only private copies of the crash inputs are opened."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from packages.fuzzing import crash_inputs
from packages.fuzzing.crash_inputs import private_crash_inputs

REPO = Path(__file__).resolve().parents[3]


@pytest.fixture
def crashes(tmp_path):
    folder = tmp_path / "campaign" / "crashes"
    folder.mkdir(parents=True)
    (folder / "id:000000,sig:11").write_bytes(b"one")
    os.utime(folder / "id:000000,sig:11", (1000, 2000))
    (tmp_path / "run").mkdir()
    (tmp_path / "other").write_bytes(b"not an input")
    return folder


def _content(folder):
    return {path.name: path.read_bytes() for path in folder.iterdir()}


def test_regular_inputs_are_copied_with_name_and_time(crashes, tmp_path):
    (crashes / "README.txt").write_text("AFL++ note")
    copies = private_crash_inputs(crashes, tmp_path / "run")
    assert copies == (tmp_path / "run" / "crash_inputs").resolve()
    assert _content(copies) == {"id:000000,sig:11": b"one"}
    info = (copies / "id:000000,sig:11").stat()
    assert (info.st_mtime, info.st_mode & 0o777, info.st_nlink) == (2000, 0o600, 1)
    assert copies.stat().st_mode & 0o777 == 0o700
    (crashes / "id:000000,sig:11").write_bytes(b"changed later")
    assert private_crash_inputs(copies, tmp_path / "run") == copies
    assert _content(copies) == {"id:000000,sig:11": b"one"}


def test_everything_that_is_not_a_plain_file_is_left_out(crashes, tmp_path, caplog):
    (crashes / "id:000001,sig:11").symlink_to(tmp_path / "other")
    os.mkfifo(crashes / "id:000002,sig:11")
    (crashes / "id:000003,sig:11").mkdir()
    copies = private_crash_inputs(crashes, tmp_path / "run")
    assert _content(copies) == {"id:000000,sig:11": b"one"}
    assert "3 crash input(s) left out" in caplog.text


def test_a_linked_campaign_folder_is_not_followed(crashes, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(crashes)
    assert _content(private_crash_inputs(link, tmp_path / "run")) == {}


def test_no_link_on_the_way_to_the_folder_is_followed(tmp_path):
    # The target may replace <campaign>/main after the folder was chosen.
    run, other = tmp_path / "run", tmp_path / "other" / "crashes"
    (run / "campaign").mkdir(parents=True)
    other.mkdir(parents=True)
    (other / "id:000000,sig:11").write_bytes(b"of another run")
    (run / "campaign" / "main").symlink_to(other.parent)
    left_out = []
    copies = private_crash_inputs(run / "campaign" / "main" / "crashes", run, left_out)
    assert _content(copies) == {} and len(left_out) == 1


def test_a_second_name_of_a_private_file_is_left_out_and_reported(crashes, tmp_path):
    os.link(tmp_path / "other", crashes / "id:000001,sig:11")
    left_out = []
    copies = private_crash_inputs(crashes, tmp_path / "run", left_out)
    assert _content(copies) == {"id:000000,sig:11": b"one"}
    assert left_out == ["id:000001,sig:11"]


def test_a_failed_copy_leaves_no_half_made_folder(crashes, tmp_path, monkeypatch):
    def full(*_args, **_kwargs):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(crash_inputs, "open_exclusive_artifact", full)
    with pytest.raises(OSError, match="No space"):
        private_crash_inputs(crashes, tmp_path / "run")
    assert list((tmp_path / "run").iterdir()) == []


def test_the_handoff_names_what_was_left_out(crashes, tmp_path, monkeypatch):
    import packages.binary_analysis
    import raptor_agentic
    (crashes / "id:000000,sig:11").unlink()
    (crashes / "id:000001,sig:11").symlink_to(tmp_path / "other")
    monkeypatch.setattr(packages.binary_analysis, "CrashAnalyser", lambda _binary: None)
    made = raptor_agentic._prepare_fuzz_crashes_for_validate(
        binary_path=tmp_path / "t", fuzz_out=tmp_path / "run", limit=0,
        fuzzing_result={"crashes_dir": str(crashes), "crash_inputs_left_out": ["earlier"]})
    triage = json.loads(made["triage"].read_text())
    assert triage["crash_inputs_left_out"] == ["earlier", "id:000001,sig:11"]


@pytest.fixture
def campaign(tmp_path):
    from packages.fuzzing.afl_runner import AFLRunner
    runner = AFLRunner.__new__(AFLRunner)
    runner.output_dir = tmp_path / "campaign"
    (runner.output_dir / "main").mkdir(parents=True)
    (tmp_path / "host").mkdir()
    (tmp_path / "host" / "file").write_text("password: secret\n")
    return runner


def test_merged_crashes_are_never_written_through_a_link(campaign, tmp_path):
    source = campaign.output_dir / "secondary01" / "crashes" / "id:000000,sig:11"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"one")
    (campaign.output_dir / "merged_crashes").symlink_to(tmp_path / "host")
    merged = campaign._merge_crash_files([source])
    assert _content(merged) == {"id:000000,sig:11,instance:secondary01": b"one"}
    assert [path.name for path in (tmp_path / "host").iterdir()] == ["file"]


@pytest.mark.parametrize("planted", ["file", "fifo"])
def test_another_file_named_merged_crashes_does_not_end_the_run(campaign, planted):
    source = campaign.output_dir / "secondary01" / "crashes" / "id:000000,sig:11"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"one")
    name = campaign.output_dir / "merged_crashes"
    name.write_bytes(b"") if planted == "file" else os.mkfifo(name)
    assert _content(campaign._merge_crash_files([source])) == {
        "id:000000,sig:11,instance:secondary01": b"one"}


def test_entries_dropped_before_the_copy_are_named(campaign, tmp_path):
    for name in ("main", "secondary01", "secondary03"):
        (campaign.output_dir / name / "crashes").mkdir(parents=True)
        (campaign.output_dir / name / "crashes" / "id:000001").symlink_to(tmp_path / "host" / "file")
    (campaign.output_dir / "secondary02").mkdir()
    (campaign.output_dir / "secondary02" / "crashes").symlink_to(tmp_path / "host")
    (campaign.output_dir / "secondary04").symlink_to(tmp_path / "host")
    others = ("secondary01/crashes/id:000001", "secondary02/crashes",
              "secondary03/crashes/id:000001", "secondary04")
    for _ in range(2):  # Every collection starts from nothing.
        assert campaign._collect_all_crash_files() == []
    assert campaign.crash_inputs_left_out == ("main/crashes/id:000001", *others)

    # Only main crashed: its folder is copied directly, which names its entries.
    (campaign.output_dir / "main" / "crashes" / "id:000000").write_bytes(b"one")
    campaign._merge_crash_files(campaign._collect_all_crash_files())
    assert campaign.crash_inputs_left_out == others

    late = campaign.output_dir / "secondary01" / "crashes" / "id:000000"
    late.write_bytes(b"two")
    files = campaign._collect_all_crash_files()
    late.unlink()
    late.symlink_to(tmp_path / "host" / "file")
    campaign._merge_crash_files(files)
    assert campaign.crash_inputs_left_out == (
        "main/crashes/id:000001", *others, "secondary01/crashes/id:000000")


@pytest.mark.parametrize("planted", ["link", "fifo"])
def test_campaign_files_are_read_only_if_plain(campaign, tmp_path, planted):
    from packages.fuzzing.libfuzzer_runner import LibFuzzerRunner
    name = campaign.output_dir / "main" / "fuzzer_stats"
    if planted == "link":
        name.symlink_to(tmp_path / "host" / "file")
    else:
        os.mkfifo(name)  # A plain open would block for ever.
    assert campaign.get_stats() == {}
    assert campaign._tail_file(name) == ""
    assert campaign._parse_showmap_output(name, "") == {}
    assert LibFuzzerRunner._read_log_tail(name) == ""


@pytest.mark.parametrize("name, limit", [("MAX_INPUT_BYTES", 4), ("MAX_TOTAL_BYTES", 6)])
def test_size_limits(crashes, tmp_path, monkeypatch, caplog, name, limit):
    monkeypatch.setattr(crash_inputs, name, limit)
    (crashes / "id:000001,sig:11").write_bytes(b"12345")
    (crashes / "id:000002,sig:11").write_bytes(b"two")
    copies = private_crash_inputs(crashes, tmp_path / "run")
    assert _content(copies) == {"id:000000,sig:11": b"one", "id:000002,sig:11": b"two"}
    assert "1 crash input(s) left out" in caplog.text and "id:000001" in caplog.text


@pytest.mark.parametrize("earlier", ["folder", "link", "file"])
def test_nothing_from_before_stays_or_is_followed(crashes, tmp_path, earlier):
    place, outside = tmp_path / "run" / "crash_inputs", tmp_path / "outside"
    outside.mkdir()
    (outside / "id:000009,sig:11").write_bytes(b"old")
    if earlier == "folder":
        shutil.copytree(outside, place)
    elif earlier == "link":
        place.symlink_to(outside)
    else:
        place.write_bytes(b"old")
    copies = private_crash_inputs(crashes, tmp_path / "run")
    assert not copies.is_symlink() and _content(copies) == {"id:000000,sig:11": b"one"}
    assert _content(outside) == {"id:000009,sig:11": b"old"}
    assert [path.name for path in (tmp_path / "run").iterdir()] == ["crash_inputs"]


_ENV = {"PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1", "RAPTOR_DIR": str(REPO),
        "OLLAMA_HOST": "http://127.0.0.1:9", "SAGE_OLLAMA_URL": "http://127.0.0.1:9"}


def _python(tmp_path, code, *args):
    for name in ("home", "data"):
        (tmp_path / name).mkdir(mode=0o700, exist_ok=True)
    done = subprocess.run(
        [sys.executable, "-c", code, *map(str, args)], cwd=tmp_path,
        env={**os.environ, **_ENV, "HOME": str(tmp_path / "home"),
             "XDG_DATA_HOME": str(tmp_path / "data"),
             "RAPTOR_CONFIG": str(tmp_path / "none.json")},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout.splitlines()[-1])


# The input "R <name> <destination>" makes the target put a link at <name>.
_TARGET = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    char text[1000] = {0};
    if (read(0, text, sizeof text - 1) < 1) return 1;
    if (text[0] == 'R') {
        char *name = strtok(text + 2, " "), *destination = strtok(0, " ");
        unlink(name);
        fprintf(stderr, "planted %d\n", symlink(destination, name));
    } else printf("OUTPUT\n");
    fflush(0);
    *(volatile int *)8 = 7;
    return 0;
}
"""

_HANDOFF = """
import json, sys
from pathlib import Path
import raptor_agentic
binary, crashes, out = map(Path, sys.argv[1:])
made = raptor_agentic._prepare_fuzz_crashes_for_validate(
    binary_path=binary, fuzzing_result={"crashes_dir": str(crashes)}, fuzz_out=out, limit=0)
found = json.loads(made["contexts"].read_text())["contexts"]
print(json.dumps([[c["input_file"], c["signal"], bool(c["registers"]),
                   [r.get("reproduced") for r in c["replay"]]] for c in found]))
"""


@pytest.mark.skipif(sys.platform != "linux" or not (shutil.which("gcc") and shutil.which("gdb")),
                    reason="needs Linux, gcc and gdb")
@pytest.mark.parametrize("planted", ["next-input", "next-log"])
def test_a_target_run_cannot_change_what_is_opened_next(tmp_path, planted):
    binary = tmp_path / "bin" / "t"
    binary.parent.mkdir()
    subprocess.run(["gcc", "-x", "c", "-g", "-o", binary, "-"], input=_TARGET, text=True, check=True)
    shutil.copy(binary, tmp_path / "bin" / "t_debug")
    outside = tmp_path / "outside"
    outside.write_text("unchanged")
    # The run folder lies in the binary's folder: the widest case.
    out = tmp_path / "bin" / "out"
    crashes = out / "afl_output" / "main" / "crashes"
    crashes.mkdir(parents=True)
    second = crashes / "id:000001,sig:11"
    second.write_text("second")
    name = (second if planted == "next-input" else
            out / "crash_analysis" / "replay" / f"{second.name}__t_debug.stdout.log")
    (crashes / "id:000000,sig:11").write_text(f"R {name} {outside}")

    rows = _python(tmp_path, _HANDOFF, binary, crashes, out)

    copies = (out / "crash_inputs").resolve()
    assert rows == [[str(copies / f"id:00000{number},sig:11"), "11", True, [True]]
                    for number in range(2)]
    assert outside.read_text() == "unchanged"
    assert second.read_text() == "second" and not second.is_symlink()
    log = out / "crash_analysis" / "replay" / f"{second.name}__t_debug.stdout.log"
    assert log.read_text() == "OUTPUT\n" and not log.is_symlink()


@pytest.fixture
def replay(crashes, tmp_path, monkeypatch):
    """Replay one input. The launch itself is replaced, to see its grants."""
    import core.sandbox
    import raptor_agentic

    out = tmp_path / "replay"
    out.mkdir()
    binary = tmp_path / "campaign" / "t"
    binary.write_bytes(b"not started")
    monkeypatch.setattr(raptor_agentic, "_candidate_replay_binaries", lambda path: [path])

    def run(finish):
        granted = []

        def launch(command, **options):
            granted.append(Path(options["output"]))
            assert granted[-1].is_dir()
            return finish(command)
        monkeypatch.setattr(core.sandbox, "run", launch)
        raptor_agentic._replay_fuzz_crashes(
            binary_path=binary, crash_files=[crashes / "id:000000,sig:11"], out_dir=out)
        return out, granted
    return run


def _ended(command):
    return subprocess.CompletedProcess(command, -11, b"OUTPUT", b"ERRORS")


def _timed_out(command):
    raise subprocess.TimeoutExpired(command, 1, b"OUTPUT", b"ERRORS")


def test_a_replay_may_write_only_a_scratch_folder(replay, crashes):
    out, [scratch] = replay(_ended)
    for folder in (out, crashes):
        assert scratch != folder and folder not in scratch.parents and scratch not in folder.parents
    assert not scratch.exists()


@pytest.mark.parametrize("finish", [_ended, _timed_out])
def test_replay_logs_are_new_files(replay, tmp_path, finish):
    names = [f"id:000000,sig:11__t.{stream}.log" for stream in ("stdout", "stderr")]
    for name in names:
        (tmp_path / "replay" / name).symlink_to(tmp_path / "other")
    out, _ = replay(finish)
    assert [(out / name).read_bytes() for name in names] == [b"OUTPUT", b"ERRORS"]
    assert not any((out / name).is_symlink() for name in names)
    assert (tmp_path / "other").read_bytes() == b"not an input"


_COMMAND = """
import json, os, runpy, sys
from pathlib import Path
import packages.binary_analysis, packages.fuzzing
crashes = Path(sys.argv[1])

class Campaign:
    campaign_failed = False
    def __init__(self, *args, **kwargs): pass
    def run_fuzzing(self, *args, **kwargs): return 1, crashes

class Analyser:
    def __init__(self, binary): pass
    def analyse_crash(self, crash_id, input_file, signal):
        print(json.dumps([str(input_file), input_file.read_text()]), flush=True)
        os._exit(0)

packages.fuzzing.AFLRunner = Campaign
packages.binary_analysis.CrashAnalyser = Analyser
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_the_fuzz_command_analyses_the_copy(crashes, tmp_path):
    shutil.copy(shutil.which("true"), tmp_path / "campaign" / "t")
    opened = _python(tmp_path, _COMMAND, crashes, REPO / "raptor_fuzzing.py", "--binary",
                     tmp_path / "campaign" / "t", "--corpus", tmp_path / "campaign", "--out",
                     tmp_path / "run", "--project", "-", "--legacy")
    assert opened == [str(tmp_path / "run" / "crash_inputs" / "id:000000,sig:11"), "one"]


_WHOLE_COMMAND = """
import runpy, sys
from pathlib import Path
import packages.binary_analysis, packages.fuzzing
from packages.binary_analysis.crash_analyser import CrashContext
crashes, found = Path(sys.argv[1]), int(sys.argv[2])

class Campaign:
    campaign_failed = False
    crash_inputs_left_out = ("secondary01/crashes/id:000009",)
    def __init__(self, *args, **kwargs): pass
    def run_fuzzing(self, *args, **kwargs): return found, crashes
    def get_stats(self): return {}

class Analyser:
    def __init__(self, binary): self.binary = binary
    def classify_crash_type(self, context): return "unknown"
    def analyse_crash(self, crash_id, input_file, signal):
        return CrashContext(crash_id, self.binary, input_file, signal)

packages.fuzzing.AFLRunner = Campaign
packages.binary_analysis.CrashAnalyser = Analyser
sys.argv = sys.argv[3:]
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as end:
    assert not end.code, end.code
report = Path(sys.argv[sys.argv.index("--out") + 1]) / "fuzzing_report.json"
print(report.read_text().replace("\\n", " "))
"""


@pytest.mark.parametrize("found, more", [(1, ["id:000001,sig:11"]), (0, [])])
def test_the_report_names_what_was_left_out(crashes, tmp_path, found, more):
    (crashes / "id:000001,sig:11").symlink_to(tmp_path / "other")
    shutil.copy(shutil.which("true"), tmp_path / "campaign" / "t")
    report = _python(tmp_path, _WHOLE_COMMAND, crashes, found, REPO / "raptor_fuzzing.py",
                     "--binary", tmp_path / "campaign" / "t", "--corpus", tmp_path / "campaign",
                     "--out", tmp_path / "run", "--project", "-", "--legacy",
                     "--no-record-witnesses")
    assert report["total_crashes"] == found
    assert report["crash_inputs_left_out"] == ["secondary01/crashes/id:000009", *more]
