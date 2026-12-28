"""A local replacement's path is free text and must not become a package."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from packages.sca.resolvers.gomod import _LIST_FORMAT, _build_list


@pytest.mark.skipif(shutil.which("go") is None, reason="go is not installed")
def test_local_replacement_with_a_space_is_no_package(tmp_path):
    (tmp_path / "x y").mkdir()
    (tmp_path / "x y" / "go.mod").write_text("module b.invalid/b\n")
    (tmp_path / "go.mod").write_text(
        "module a.invalid/a\n\ngo 1.21\n\nrequire b.invalid/b v0.0.0\n"
        'replace b.invalid/b => "./x y"\n')
    done = subprocess.run(
        ["go", "list", "-m", "-f", _LIST_FORMAT, "all"], cwd=tmp_path,
        capture_output=True, text=True, timeout=60,
        env={"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"),
             "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local", "GOPROXY": "off"})
    assert done.returncode == 0, done.stderr
    assert _build_list(done.stdout) == (
        b"module raptor.invalid/build-list\nrequire (\n)\n")
