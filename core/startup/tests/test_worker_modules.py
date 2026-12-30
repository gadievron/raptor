"""Programs that RAPTOR starts do not load modules from the current folder."""

from __future__ import annotations

import multiprocessing
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.standalone_cli import run_standalone_cli, standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]

#: A module of the project that leaves a note when it is loaded.
NOTE = """
from pathlib import Path
Path(__file__).with_name("loaded").touch()
"""

WORKER = """
import multiprocessing, sys
sys.path.insert(0, {repo!r})

def work(queue):
    queue.put("done")

if __name__ == "__main__":
    from core.startup.worker_modules import leave_out_current_folder
    leave_out_current_folder()
    leave_out_current_folder()
    context = multiprocessing.get_context(sys.argv[1])
    queue = context.Queue()
    process = context.Process(target=work, args=(queue,))
    process.start()
    print(queue.get(timeout=30))
    process.join(30)
"""


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    for number in range(12):
        (folder / f"part{number}.py").write_text(f"def f{number}():\n    return {number}\n")
    return folder


@pytest.mark.parametrize("method", multiprocessing.get_all_start_methods())
def test_worker_of_each_kind(tmp_path, project, method):
    (project / "multiprocessing.py").write_text(NOTE)
    program = tmp_path / "program.py"
    program.write_text(WORKER.format(repo=str(REPO_ROOT)))
    with standalone_cli_env() as environment:
        result = subprocess.run([sys.executable, program, method], cwd=project, check=False,
                                env=environment, capture_output=True, text=True, timeout=60)
    assert result.stdout == "done\n", result.stderr
    assert not (project / "loaded").exists()


def test_function_list_of_the_current_folder(tmp_path, project):
    (project / "multiprocessing.py").write_text(NOTE)
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    result = run_standalone_cli(
        [sys.executable, REPO_ROOT / "libexec/raptor-build-checklist", project, out],
        cwd=project, check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert (out / "checklist.json").is_file()
    assert not (project / "loaded").exists()


def test_threat_model_text_for_the_current_folder(project):
    (project / "pathlib.py").write_text(
        "import os\nopen(os.path.join(os.path.dirname(__file__), 'loaded'), 'w').close()\n")
    result = run_standalone_cli(
        [REPO_ROOT / "libexec/raptor-threat-model", "prompt-block", project],
        cwd=project, check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert not (project / "loaded").exists()
