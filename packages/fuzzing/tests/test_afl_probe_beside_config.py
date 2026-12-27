"""The AFL++ availability check works beside a models config."""

import os
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, sys
from packages.fuzzing.afl_runner import AFLRunner
runner = AFLRunner.__new__(AFLRunner)
runner.afl_fuzz = sys.argv[1]
runner._validate_afl_command()
print(json.dumps("validated"))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_afl_validation_beside_config(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    tool = tmp_path / "afl" / "afl-fuzz"
    tool.parent.mkdir()
    tool.write_text("#!/bin/sh\necho usage; exit 1\n")
    tool.chmod(0o755)
    assert os.access(tool, os.X_OK)
    assert reports_with_and_without_config(
        _WORKER, tmp_path, str(tool)) == ("validated", "validated")
