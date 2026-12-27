"""Run one worker in fresh processes with and without a models config.

An existing models config changes how every sandboxed child is launched and
seals process-wide state, so each case needs its own process. Comparing both
reports catches a launch that quietly returns a wrong answer beside a config.
"""

import json
from pathlib import Path
import subprocess
import sys

from core.testing.standalone_cli import standalone_cli_env

__all__ = ["reports_with_and_without_config"]

_REPO = Path(__file__).resolve().parents[2]


def reports_with_and_without_config(
        worker: str, tmp_path: Path, *arguments: str,
        env: dict[str, str] | None = None, timeout: float = 120) -> tuple:
    """Return (with config, without config) JSON reports printed by *worker*."""
    private = tmp_path / "config-owner"
    private.mkdir(mode=0o700)
    config = private / "models.json"
    config.write_text('{"models": []}')
    config.chmod(0o600)
    reports = []
    for selected in (config, private / "absent.json"):
        with standalone_cli_env() as child_env:
            child_env.update(env or {})
            child_env.update(RAPTOR_CONFIG=str(selected), PYTHONPATH=str(_REPO))
            done = subprocess.run(
                [sys.executable, "-c", worker, *arguments], cwd=_REPO,
                env=child_env, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, timeout=timeout)
        assert done.returncode == 0, done.stderr
        reports.append(json.loads(done.stdout.splitlines()[-1]))
    return tuple(reports)
