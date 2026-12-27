"""Standalone PoC builds work with and without a models config."""

import shutil
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, os, runpy, sys
from pathlib import Path
helper = runpy.run_path("libexec/raptor-validation-helper", run_name="owned_helper")
out = Path(sys.argv[2]) / ("beside" if Path(os.environ["RAPTOR_CONFIG"]).exists() else "without")
helper["_build_standalone_pocs"](Path(sys.argv[1]), out)
print(json.dumps({item.name: os.access(item, os.X_OK) for item in out.iterdir()}))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not installed")
def test_poc_build_beside_config(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    sources, out = tmp_path / "pocs", tmp_path / "out"
    sources.mkdir()
    out.mkdir()
    (sources / "good.c").write_text("int main(void) { return 0; }\n")
    (sources / "bad.c").write_text("int main(void) { return absent; }\n")
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, str(sources), str(out), env={"_RAPTOR_TRUSTED": "1"})
    assert beside == without == {"good": True}
