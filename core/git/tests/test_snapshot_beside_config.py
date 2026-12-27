"""Non-git targets get a scannable commit with and without a models config."""

import shutil
import subprocess
import sys

import pytest

from core.git.snapshot import commit_snapshot
from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, os, subprocess, sys
from pathlib import Path
from core.config import RaptorConfig
from core.git.snapshot import commit_snapshot
repo = Path(sys.argv[1]) / ("beside" if Path(os.environ["RAPTOR_CONFIG"]).exists() else "without")
repo.mkdir()
(repo / "a.c").write_text("int a;\n")
(repo / ".gitattributes").write_text("*.c filter=evil\n")
result = commit_snapshot(repo, RaptorConfig.get_safe_env())
tracked = subprocess.run(["git", "-C", str(repo), "ls-tree", "--name-only", "HEAD"],
                         capture_output=True, text=True).stdout.split()
empty = repo / "empty"
empty.mkdir()
print(json.dumps([result.returncode, tracked,
                  commit_snapshot(empty, RaptorConfig.get_safe_env()).returncode]))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_snapshot_beside_config(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    beside, without = reports_with_and_without_config(_WORKER, tmp_path, str(tmp_path))
    # The second commit has nothing to record, which git reports as 1.
    assert beside == without == [0, [".gitattributes", "a.c"], 1]


@pytest.mark.parametrize(("codes", "expected"), [((0, 0, 0), 3), ((0, 7, 0), 2)])
def test_every_git_step_is_confined_to_the_copy(tmp_path, monkeypatch, codes, expected):
    calls = []

    def run(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(command, codes[len(calls) - 1], "", "")

    monkeypatch.setattr("core.sandbox.run", run)
    env = {"PATH": "/usr/bin"}
    result = commit_snapshot(tmp_path, env)
    assert len(calls) == expected and result.returncode == codes[expected - 1]
    for (command, options), step in zip(calls, ("init", "add", "commit")):
        assert command[0] == "git" and step in command
        assert options["block_network"] is True and options["restrict_reads"] is True
        assert options["target"] == options["output"] == options["cwd"] == str(tmp_path)
        assert options["env"] is env and not options.get("readable_paths")
