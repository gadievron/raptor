"""run_probe works beside a live config and never exposes it."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.sandbox import probe_run
from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]

_WORKER = r'''
import json, sys
from core.sandbox import run_trusted
from core.sandbox.errors import SandboxSetupError
from core.sandbox.probe_run import run_probe
config = sys.argv[1]
shown = run_probe(["sh", "-c", 'cat; cat "$1"; pwd', "sh", config], timeout=30, input="fed\n")
try:
    run_trusted(["true"])
    trusted = "ran"
except SandboxSetupError:
    trusted = "refused"
print(json.dumps({"rc": shown.returncode, "out": shown.stdout, "trusted": trusted}))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_probe_runs_beside_live_config_without_reading_it(tmp_path):
    # Launches seal process-wide state: use a fresh process, never a reset.
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    config = private / "models.json"
    config.write_text('{"models": ["owned-secret"]}')
    config.chmod(0o600)
    with standalone_cli_env() as env:
        env.update(RAPTOR_CONFIG=str(config), PYTHONPATH=str(_REPO))
        done = subprocess.run(
            [sys.executable, "-c", _WORKER, str(config)], cwd=_REPO, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout.splitlines()[-1])
    assert report["rc"] == 0 and report["out"].startswith("fed\n")
    assert "owned-secret" not in report["out"]
    assert "raptor-probe-" in report["out"]
    assert report["trusted"] == "refused", "the config was not live; the case proves nothing"


def test_missing_tool_is_file_not_found(monkeypatch):
    monkeypatch.setattr(probe_run.sys, "platform", "linux")
    with pytest.raises(FileNotFoundError):
        probe_run.run_probe(["raptor-no-such-tool"], timeout=5)


def test_other_platforms_keep_the_trusted_lane(monkeypatch):
    import core.sandbox
    seen = {}
    monkeypatch.setattr(probe_run.sys, "platform", "darwin")
    monkeypatch.setattr(core.sandbox, "run_trusted",
                        lambda argv, **kwargs: seen.update(argv=argv, **kwargs))
    probe_run.run_probe(["tool", "--version"], timeout=5)
    assert seen["argv"] == ["tool", "--version"]
    assert seen["cwd"] == "/" and seen["timeout"] == 5
