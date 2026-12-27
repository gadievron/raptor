"""Crash metadata is the same with and without a models config."""

import shutil
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, sys
from pathlib import Path
from packages.binary_analysis.crash_analyser import CrashAnalyser
analyser = CrashAnalyser.__new__(CrashAnalyser)
analyser.binary = Path(sys.argv[1])
print(json.dumps([analyser._get_memory_layout_info(), analyser._detect_asan_binary()]))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux tool selection")
def test_layout_and_asan_detection_beside_config(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    if shutil.which("readelf") is None:
        pytest.skip("requires readelf")
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, shutil.which("true"))
    assert beside == without
    assert beside[0]["nx_enabled"] == "enabled" and beside[1] is False
