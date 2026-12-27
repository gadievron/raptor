"""Classify recorded plugin-list results without launching a capability probe."""

import subprocess
from types import ModuleType
from unittest.mock import Mock

import pytest

from core.testing.module_views import module_function_view
from packages.binary_analysis import radare2_understand as product


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected"),
    [(1, "ghidra plugin initialization failed", "", False),
     (-9, "ghidra", "", False),
     (0, "r2ghidra plugin loaded", "", True),
     (0, "", "ghidra initialization failed", False),
     (0, "other plugin", "", False)],
)
def test_plugin_capability_requires_successful_listing(returncode, stdout, stderr, expected):
    environment = {"OWNED_TEST_DATA": "safe"}
    sanitize = Mock(return_value=environment)
    env_module = ModuleType("core.security.env_sanitisation")
    vars(env_module)["safe_subprocess_env"] = sanitize
    pipe_module = ModuleType("r2pipe")
    private_process = ModuleType("subprocess")
    result = subprocess.CompletedProcess(
        ["owned-r2"], returncode, stdout=stdout, stderr=stderr,
    )
    run = Mock(return_value=result)
    vars(private_process)["run"] = run
    private_shutil = ModuleType("shutil")
    which = Mock(return_value="/owned/r2")
    vars(private_shutil)["which"] = which
    imports = {"r2pipe": pipe_module, "core.security.env_sanitisation": env_module}

    def private_import(name, globals=None, locals=None, fromlist=(), level=0):
        assert level == 0 and name in imports
        return imports[name]

    view = module_function_view(
        product, bindings={"subprocess": private_process, "shutil": private_shutil},
        import_hook=private_import,
    )
    assert view.probe_capability.__code__ is product.probe_capability.__code__
    capability = view.probe_capability()
    assert capability["available"] is True
    assert capability["has_r2ghidra"] is expected
    assert capability["decompiler"] == ("r2ghidra" if expected else "pdc")
    which.assert_called_once_with("r2")
    run.assert_called_once_with(
        ["/owned/r2", "-q", "-c", "Lc~ghidra", "/dev/null"],
        capture_output=True, text=True, timeout=10, env=environment,
    )
    sanitize.assert_called_once_with(strip_target_markers=True)
