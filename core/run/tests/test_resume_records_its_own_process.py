"""A resumed run is live as long as its own process, not as long as its caller."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.run import metadata

REPO = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="process identity needs /proc")

RESUME = """
import os, sys, time
from pathlib import Path
from core.run import metadata
metadata._get_session_pid = lambda: os.getppid()
try:
    print("segment", metadata.resume_run(Path(sys.argv[1])), flush=True)
except ValueError as error:
    print("refused", error, flush=True)
    sys.exit()
time.sleep(120)
"""


def test_a_killed_segment_can_be_resumed_while_its_caller_lives(tmp_path):
    out = tmp_path / "run"
    out.mkdir()
    (tmp_path / "data" / "raptor").mkdir(mode=0o700, parents=True)
    (out / metadata.RUN_METADATA_FILE).write_text(json.dumps(
        {"version": 2, "command": "audit", "status": "interrupted"}))
    env = {**os.environ, "PYTHONPATH": str(REPO), "XDG_DATA_HOME": str(tmp_path / "data")}
    started = []

    def resume():
        started.append(subprocess.Popen(
            [sys.executable, "-c", RESUME, str(out)], env=env, cwd=REPO,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True))
        return started[-1], started[-1].stdout.readline()
    try:
        first, said = resume()
        assert said.startswith("segment 2")
        assert json.loads((out / metadata.RUN_METADATA_FILE).read_text())["tool_pid"] == first.pid
        assert "still in flight" in resume()[1]  # The segment is live: refused.
        first.kill()
        first.wait(30)
        assert resume()[1].startswith("segment 3")  # Only its caller, this test, is live.
    finally:
        for process in started:
            process.kill()
            process.wait(30)
            process.stdout.close()
