"""The sandbox runtime for an unpacked image is refused beside a models config."""
import os
import sys
from pathlib import Path

import pytest

from core.env.handle import SandboxHandle
from core.env.provision import provision
from core.env.spec import EnvironmentSpec, SourceSpec
from core.sandbox.errors import LiveKeyModeRefused
from core.sandbox.tests.capability import requires_landlock, requires_mount, requires_userns


def test_provision_refuses_before_anything_is_made(monkeypatch, tmp_path):
    assert Path(os.environ["RAPTOR_CONFIG"]).is_file()
    for step in ("build_image", "export_rootfs"):
        monkeypatch.setattr(f"core.env.provision.{step}", lambda *a, **k: pytest.fail("must not start"))
    spec = EnvironmentSpec(name="demo", source=SourceSpec(kind="dockerfile", dockerfile="FROM scratch"))

    outcome = provision(spec, runtime="sandbox", workdir=tmp_path)

    assert (outcome.ok, outcome.reason) == (False, "unsupported_runtime")
    assert "models config" in outcome.detail
    assert "docker runtime" in outcome.detail
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox")
@pytest.mark.linux_native
@requires_landlock
@requires_userns
@requires_mount
@pytest.mark.fresh_process
def test_exec_says_which_runtime_works(tmp_path):
    (tmp_path / "bin").mkdir()
    with pytest.raises(LiveKeyModeRefused, match="unpacked container image(.|\n)*Use the docker runtime"):
        SandboxHandle(tmp_path).exec("true")
