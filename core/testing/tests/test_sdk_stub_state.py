"""A stubbed anthropic SDK must not count as installed once the stub is gone."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]

# A process of its own: whether the SDK is there is asked once per process.
_SCRIPT = r'''
import sys
sys.path.insert(0, sys.argv[1])

class NoSDK:  # This host has no anthropic package.
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] == "anthropic":
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)

sys.meta_path.insert(0, NoSDK())
import pytest
from core.llm import client, detection, providers
from core.testing import ensure_anthropic_error_types

def read():
    return (providers.ANTHROPIC_SDK_AVAILABLE, detection.ANTHROPIC_SDK_AVAILABLE,
            client._ANTHROPIC_AVAILABLE)

with pytest.MonkeyPatch.context() as patch:
    ensure_anthropic_error_types(patch)
    from anthropic import APIError
    if sys.argv[2] == "asked under the stub":
        read()
assert "anthropic" not in sys.modules
assert read() == (False, False, False), read()
'''


@pytest.mark.parametrize("when", ["asked under the stub", "asked later"])
def test_stub_never_counts_as_installed(tmp_path, when):
    with standalone_cli_env() as env:
        done = subprocess.run(
            [sys.executable, "-c", _SCRIPT, str(_REPO), when], cwd=tmp_path, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr
