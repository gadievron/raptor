"""The generated build script beside modules of the project."""

import shlex
import subprocess
import sys

import pytest

from core.build import build_detector
from core.build.build_detector import BuildDetector


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "my project"
    folder.mkdir()
    (folder / "a.c").write_text("int main(void) { return 0; }\n")
    for name in ("subprocess", "threading"):
        (folder / f"{name}.py").write_text("raise SystemExit('module of the project')\n")
    return folder


def test_the_build_command_uses_pythons_own_modules(project, monkeypatch):
    monkeypatch.setattr(BuildDetector, "_dry_run", lambda *_a, **_k: [])
    system = BuildDetector(project).synthesise_build_command("cpp")
    done = subprocess.run(shlex.split(system.command), cwd=project, capture_output=True,
                          text=True, timeout=60, check=False)
    assert "module of the project" not in done.stderr
    assert "Compiled " in done.stdout


def test_the_trial_run_uses_the_same_options(project, monkeypatch):
    seen = []

    def run(cmd, **_options):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "Compiled 1/1 files", "")

    monkeypatch.setattr(build_detector, "_sandbox_run", run)
    script = project / "script.py"
    script.touch()
    BuildDetector(project)._dry_run(script)
    start = seen[0].index(sys.executable)
    assert seen[0][start:] == [sys.executable, "-I", str(script)]
