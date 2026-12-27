"""The generation modules load in either order.

The orchestrator seals functions of the transition module while it is itself
being imported, so a cycle that needs one of them half built only fails for
the caller that happens to import the other one first.
"""

import subprocess
import sys

import pytest

from core.config import RaptorConfig

_ORCHESTRATOR = "core.audit.orchestrator"
_PROBE = """
import importlib, sys
for name in sys.argv[1:]:
    importlib.import_module(name)
from core.audit import orchestrator, ordinary_primary_publication
replacement = orchestrator._InitialReviewReplacement
assert replacement in ordinary_primary_publication._LAYOUTS
assert ordinary_primary_publication._LAYOUTS[replacement][1] == tuple(
    replacement.__dataclass_fields__)
"""


@pytest.mark.parametrize("first", [
    _ORCHESTRATOR,
    "core.audit.ordinary_generation_transition",
    "core.audit.original_source_continuation",
])
def test_either_module_may_be_imported_first(first):
    result = subprocess.run(
        [sys.executable, "-c", _PROBE, first, _ORCHESTRATOR],
        cwd=RaptorConfig.REPO_ROOT, env=RaptorConfig.get_safe_env(),
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr
