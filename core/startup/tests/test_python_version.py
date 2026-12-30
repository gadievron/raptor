"""An unsupported Python is named at once, with the way out."""
import ast
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from core.startup import python_version

_REPO = Path(__file__).resolve().parents[3]
_OLD = (3, 10, 12, "final", 0)


def test_floor_is_the_one_in_pyproject():
    wanted = tomllib.loads((_REPO / "pyproject.toml").read_text())["project"]["requires-python"]
    assert re.match(r">=(\d+)\.(\d+)", wanted).groups() == tuple(map(str, python_version.FLOOR))


def test_this_python_is_accepted():
    assert python_version.problem() == ""
    python_version.require()


@pytest.mark.parametrize("left_out", ["", "/work/project/.venv/bin"])
def test_message_names_the_python_and_the_way_out(monkeypatch, left_out):
    monkeypatch.setattr(sys, "version_info", _OLD)
    monkeypatch.setenv("_RAPTOR_LEFT_OUT", left_out)
    with pytest.raises(SystemExit) as end:
        python_version.require()
    message = str(end.value)
    assert "needs Python {}.{} or newer".format(*python_version.FLOOR) in message
    assert f"this python3 is 3.10.12: {sys.executable}" in message
    assert f"cd {_REPO} && uv sync --locked && source .venv/bin/activate" in message
    assert ("scanned project" in message) == bool(left_out)


@pytest.mark.parametrize("name", [
    "raptor.py", "core/__init__.py", "core/startup/__init__.py",
    "core/startup/process_init.py", "core/startup/python_version.py"])
def test_an_old_python_can_read_what_comes_before_the_check(name):
    ast.parse((_REPO / name).read_text(), feature_version=(3, 7))


def test_raptor_py_checks_before_it_loads_anything_else():
    program = (
        "import runpy, sys\n"
        f"sys.version_info = {_OLD}\n"
        "try: runpy.run_path(sys.argv[1], run_name='__main__')\n"
        "finally: print(sorted(m for m in sys.modules if m.startswith(('core', 'packages'))))\n")
    done = subprocess.run([sys.executable, "-c", program, str(_REPO / "raptor.py")],
                          capture_output=True, text=True, timeout=60, env={"PATH": os.environ["PATH"]})
    assert done.returncode == 1
    assert "this python3 is 3.10.12" in done.stderr
    assert "Traceback" not in done.stderr
    assert done.stdout.strip() == str(
        ["core", "core.startup", "core.startup.python_version"])


def test_the_launcher_stops_when_the_check_fails(tmp_path):
    """The first python3 on PATH is the one that counts, not the system's."""
    calls = tmp_path / "calls"
    python = tmp_path / "bin" / "python3"
    python.parent.mkdir()
    python.write_text(f'#!/bin/sh\necho "$*" >> {calls}\necho "too old" >&2\nexit 1\n')
    python.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()

    done = subprocess.run(
        [str(_REPO / "bin" / "raptor"), "--version"], capture_output=True, text=True, timeout=60, cwd=home,
        env={"HOME": str(home), "PATH": f"{python.parent}{os.pathsep}/usr/bin{os.pathsep}/bin"})

    assert done.returncode == 1
    assert "too old" in done.stderr
    assert calls.read_text().splitlines()[-1] == f"-I -S -B {_REPO}/core/startup/python_version.py"
    assert "raptor.py" not in calls.read_text()
