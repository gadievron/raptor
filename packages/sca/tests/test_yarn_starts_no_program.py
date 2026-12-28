"""Berry's ``exec:`` dependencies run a script of the project."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from packages.sca.resolvers import yarn


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("call", [
    "spawn('touch', ['EXECUTED'])", "spawnSync('touch', ['EXECUTED'])",
    "exec('touch EXECUTED')", "execSync('touch EXECUTED')",
    "execFile('touch', ['EXECUTED'])", "execFileSync('touch', ['EXECUTED'])",
    "fork('child.js')",
])
def test_the_preload_refuses_child_processes(tmp_path, call):
    (tmp_path / "shim.js").write_text(yarn._NODE_SHIM)
    (tmp_path / "child.js").write_text("require('fs').writeFileSync('EXECUTED', '')")
    program = f"require('child_process').{call}"
    for preload, runs in (([], True), (["--require=./shim.js"], False)):
        done = subprocess.run(["node", *preload, "-e", program], cwd=tmp_path,
                              capture_output=True, text=True, timeout=60)
        assert (tmp_path / "EXECUTED").exists() is runs, done.stderr
        assert ("does not let Yarn start" in done.stderr) is not runs
        (tmp_path / "EXECUTED").unlink(missing_ok=True)


@pytest.mark.parametrize("major", [1, 4])
def test_both_generations_get_the_preload(monkeypatch, tmp_path, major):
    seen = {}

    def run(_cmd, cwd, settings, **_kwargs):
        seen.update(settings, shim=(cwd / "raptor-node.js").read_text())
        return subprocess.CompletedProcess([], 1, "", "stop")
    monkeypatch.setattr(yarn, "_check_tool", lambda _cmd: True)
    monkeypatch.setattr(yarn, "_detect_major_version", lambda: major)
    monkeypatch.setattr(yarn, "_run", run)
    monkeypatch.setattr(yarn.YarnResolver, "proxy_hosts", ())
    (tmp_path / "package.json").write_text("{}")
    yarn.YarnResolver().dry_run(tmp_path)
    assert seen["NODE_OPTIONS"] == "--require=./raptor-node.js"
    assert seen["shim"] == yarn._NODE_SHIM
