"""Root conftest backend-selection hermetics, both directions.

``CLAUDE_CODE_USE_BEDROCK`` / ``CLAUDE_CODE_USE_VERTEX`` are operator
config: ambient values must never steer tests (a Bedrock-selecting
shell makes every real CLI child-env build resolve the developer's
actual AWS credential chain — a live network call), so the root
conftest scrubs them at import. The scrub honors the same single
opt-in spelling as the transport kill switch: a deliberately live
session (``RAPTOR_TEST_LIVE_LLM=1``) keeps its backend selection,
because its whole point is spawning the real CLI and on a
Bedrock-/Vertex-only host that CLI is unusable without the vars.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

_PROBE = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
import conftest  # root conftest: import-time hermetic scrubs run here
print(json.dumps({
    "bedrock": os.environ.get("CLAUDE_CODE_USE_BEDROCK"),
    "vertex": os.environ.get("CLAUDE_CODE_USE_VERTEX"),
    "transport_disabled": os.environ.get("RAPTOR_CC_TRANSPORT_DISABLED"),
}))
"""


def _env_after_conftest_import(extra_env: dict[str, str]) -> dict[str, str | None]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for passthrough in ("HOME", "TMPDIR"):
        if passthrough in os.environ:
            env[passthrough] = os.environ[passthrough]
    env.update(extra_env)
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _PROBE, str(REPO)],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout.splitlines()[-1])


def test_ambient_backend_selection_is_scrubbed_when_not_live():
    state = _env_after_conftest_import({
        "CLAUDE_CODE_USE_BEDROCK": "1",
        "CLAUDE_CODE_USE_VERTEX": "1",
    })
    assert state == {
        "bedrock": None,
        "vertex": None,
        "transport_disabled": "1",
    }


def test_live_session_keeps_backend_selection_and_transport():
    state = _env_after_conftest_import({
        "CLAUDE_CODE_USE_BEDROCK": "1",
        "CLAUDE_CODE_USE_VERTEX": "1",
        "RAPTOR_TEST_LIVE_LLM": "1",
    })
    assert state == {
        "bedrock": "1",
        "vertex": "1",
        "transport_disabled": None,
    }
