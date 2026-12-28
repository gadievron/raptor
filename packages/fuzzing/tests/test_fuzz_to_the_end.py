"""The real /fuzz command, from a real AFL++ campaign to the final report.

Only the account's home folder is replaced, and no model is configured or
reachable: the crash is found, debugged, replayed, recorded and reported by the
real code, in a process of its own.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

_COMPILER = next(filter(None, map(shutil.which, ("afl-clang-fast", "afl-gcc-fast", "afl-cc"))), None)

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection"),
    pytest.mark.skipif(not (_COMPILER and shutil.which("afl-fuzz") and shutil.which("gdb")),
                       reason="needs AFL++ and gdb"),
]

REPO = Path(__file__).resolve().parents[3]

_SOURCE = """
#include <unistd.h>
int main(void) {
    char buf[64];
    if (read(0, buf, sizeof buf) > 1 && buf[0] != 'h') *(volatile int *)8 = 7;
    return 0;
}
"""

# Runs the command itself. Notes each time the witness key file is opened.
_RUN = """
import os, pwd, runpy, sys
entry = list(pwd.getpwuid(os.getuid()))
entry[5] = os.environ["HOME"]
pwd.getpwuid = lambda uid: pwd.struct_passwd(entry)
notes = os.open(os.environ["HOME"] + "/opened", os.O_WRONLY | os.O_CREAT, 0o600)
sys.addaudithook(lambda event, args: event == "open" and "witness-mac" in str(args[0])
                 and os.write(notes, b"x"))
script = sys.argv[1]
sys.argv = sys.argv[1:]
runpy.run_path(script, run_name="__main__")
"""

_CHECK = """
import json, sys
from core.witness import WitnessStore
print(json.dumps([w.provenance_verified for w in WitnessStore(sys.argv[1]).list_witnesses()]))
"""


@pytest.fixture
def fuzz(tmp_path):
    def run(*options, config, key):
        for name in ("home", "data", "data/raptor", "config", "tmp", "seeds", "bin"):
            (tmp_path / name).mkdir(mode=0o700)
        if config:
            path = tmp_path / "config" / "models.json"
            path.write_text('{"models": []}')
            path.chmod(0o600)
        if key is not None:
            path = tmp_path / "data" / "raptor" / "witness-mac.key"
            path.write_bytes(b"K" * 32)
            path.chmod(key)
        (tmp_path / "seeds" / "a").write_bytes(b"hello")
        (tmp_path / "bin" / "t.c").write_text(_SOURCE)
        subprocess.run([_COMPILER, "-g", "-o", "t", "t.c"], cwd=tmp_path / "bin", check=True,
                       capture_output=True)
        shutil.copy(tmp_path / "bin" / "t", tmp_path / "bin" / "t_debug")  # The replay looks for this name.
        env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"),
               "TMPDIR": str(tmp_path / "tmp"), "XDG_DATA_HOME": str(tmp_path / "data"),
               "RAPTOR_CONFIG": str(tmp_path / "config" / "models.json"),
               "RAPTOR_DIR": str(REPO), "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
               "RAPTOR_CC_TRANSPORT_DISABLED": "1",
               # Nothing listens there: no model and no memory service of this machine.
               "OLLAMA_HOST": "http://127.0.0.1:9", "SAGE_OLLAMA_URL": "http://127.0.0.1:9"}
        out = tmp_path / "out"
        done = subprocess.run(
            [sys.executable, "-c", _RUN, str(REPO / "raptor_fuzzing.py"), "--binary",
             str(tmp_path / "bin" / "t"), "--corpus", str(tmp_path / "seeds"), "--out", str(out),
             "--project", "-", "--legacy", "--duration", "90", "--max-crashes", "1", *options],
            cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=900, check=False)
        text = done.stdout + done.stderr
        assert done.returncode == 0, text[-4000:]
        assert "could not engage" not in text and "RAPTOR FUZZING COMPLETE" in text
        report = json.loads((out / "fuzzing_report.json").read_text())
        assert report["total_crashes"] >= 1
        # The handoff to /validate comes last. Its replay ran and saw the crash.
        assert (out / "crashes_for_validation.json").is_file()
        replays = json.loads(
            (out / "crash_analysis" / "replay" / "replay-summary.json").read_text())
        assert [entry["reproduced"] for runs in replays.values() for entry in runs] == [True]
        checked = subprocess.run([sys.executable, "-c", _CHECK, str(out / "witnesses")],
                                 cwd=tmp_path, env=env, capture_output=True, text=True, check=True)
        opened = (tmp_path / "home" / "opened").stat().st_size
        return report["crash_witnesses"], json.loads(checked.stdout), opened, text
    return run


@pytest.mark.parametrize("options, config, key", [
    ((), True, None),
    (("--parallel", "2"), False, 0o600),
], ids=["config-new-key", "no-config-existing-key-two-instances"])
def test_crash_is_recorded_and_signed(fuzz, options, config, key):
    counts, verified, _opened, text = fuzz(*options, config=config, key=key)
    assert counts == {"crashes": 1, "recorded": 1, "unsigned": 0, "requested": True}
    assert verified == [True]
    assert "Crash witnesses: 1 of 1 recorded\n" in text


def test_without_witnesses_the_key_is_never_opened(fuzz):
    counts, verified, opened, text = fuzz("--no-record-witnesses", config=True, key=0o600)
    assert counts == {"crashes": 1, "recorded": 0, "unsigned": 0, "requested": False}
    assert (verified, opened) == ([], 0)
    assert "Crash witnesses: not recorded (--no-record-witnesses)" in text
