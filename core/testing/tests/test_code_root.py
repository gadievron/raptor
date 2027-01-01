"""RAPTOR code starts where RAPTOR's own folder cannot be listed."""

import os
from pathlib import Path
import subprocess
import sys

import pytest

_REPO = Path(__file__).resolve().parents[3]
_PROGRAM = ("import json, logging, sys, core.config, packages.sca\n"
            "assert hasattr(logging, 'getLogger')\n"
            "print(json.dumps([__name__, sys.argv[1:], core.__file__]))\n")


@pytest.mark.skipif(os.geteuid() == 0, reason="root lists every folder")
@pytest.mark.parametrize("flags", [[], ["-P"], ["-I"]])
@pytest.mark.parametrize("as_module", [False, True])
def test_code_runs_below_an_unlistable_folder(tmp_path, flags, as_module):
    root = tmp_path / "raptor"
    root.mkdir()
    (root / "packages").symlink_to(_REPO / "packages")
    # Keep the loader inside the fixture so its resolved path finds this root.
    for folder in ("core", "core/startup"):
        (root / folder).mkdir()
        for entry in (_REPO / folder).iterdir():
            target = root / folder / entry.name
            if entry == _REPO / "core/startup":
                continue
            if entry.name in ("__init__.py", "code_root.py"):
                target.write_bytes(entry.read_bytes())
            else:
                target.symlink_to(entry)
    program = root / "core/program_under_test.py"
    program.write_text(_PROGRAM)
    chosen = ["-m", "core.program_under_test"] if as_module else [str(program)]
    root.chmod(0o111)
    try:
        with pytest.raises(PermissionError):
            os.listdir(root)
        done = subprocess.run(
            [sys.executable, *flags, str(root / "core/startup/code_root.py"), *chosen, "--repo", "x"],
            cwd="/", env={"PATH": "/usr/bin", "PYTHONDONTWRITEBYTECODE": "1",
                          "HOME": str(tmp_path)},
            capture_output=True, text=True, timeout=60)
    finally:
        root.chmod(0o755)
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines()[-1] == (
        f'["__main__", ["--repo", "x"], "{root}/core/__init__.py"]')


def test_core_root_contains_only_packages_and_initializer():
    files = sorted(p.name for p in (_REPO / "core").iterdir() if not p.is_dir())
    assert files == ["__init__.py"]
