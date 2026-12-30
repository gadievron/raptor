"""Beside a models config, a host without a mount namespace refuses commands.

This is the expected answer of the matrix's stock-docker lane, where these
tests meet the real host. Elsewhere the two host probes are made to say no.
"""

import os
from pathlib import Path
import sys

import pytest

from core.sandbox import context, probes
from core.sandbox.errors import LiveKeyModeRefused, SandboxSetupError
from core.sandbox.tests.capability import requires_landlock

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox backends"),
    pytest.mark.linux_native,
    requires_landlock,
]


@pytest.fixture
def launch(tmp_path, monkeypatch):
    assert Path(os.environ["RAPTOR_CONFIG"]).is_file(), "needs the session's models config"
    if probes.check_net_available():
        monkeypatch.setattr(context, "check_net_available", lambda: False)
        monkeypatch.setattr(context, "check_mount_available", lambda: False)
    work = tmp_path / "work"
    work.mkdir()
    marker = work / "command-ran"
    return ["/usr/bin/touch", str(marker)], marker, str(work)


def _assert_useful(refusal):
    assert "live key custody requires an enforced read-restricted backend" in refusal.reason
    for part in ("models config is present", "own view of the filesystem", "container",
                 "seccomp=", "docs/sandbox.md"):
        assert part in refusal.instructions
    # Neither consenting to less containment nor hiding the config is a remedy.
    for part in ("sandbox-floor", "--sandbox none", "RAPTOR_CONFIG", "DEGRADED"):
        assert part not in str(refusal)


@pytest.mark.fresh_process  # The refused start ends key loading for its process.
@pytest.mark.parametrize("network", [True, False])
def test_restricted_command_is_refused_with_advice(launch, network):
    command, marker, work = launch
    with pytest.raises(LiveKeyModeRefused) as refusal:
        context.run(command, target=work, output=work, restrict_reads=True,
                    block_network=network, capture_output=True, timeout=30)
    _assert_useful(refusal.value)
    assert not marker.exists()


@pytest.mark.fresh_process  # The refused start ends key loading for its process.
@pytest.mark.parametrize("consent", [False, True])
def test_untrusted_command_is_refused_even_with_consent(launch, monkeypatch, consent):
    command, marker, work = launch
    monkeypatch.delenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", raising=False)
    if consent:
        monkeypatch.setenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", "1")
    with pytest.raises(SandboxSetupError) as refusal:
        context.run_untrusted(command, target=work, output=work, capture_output=True, timeout=30)
    if consent:
        _assert_useful(refusal.value)
    assert not marker.exists()


@pytest.mark.fresh_process  # The refused start ends key loading for its process.
def test_unrestricted_command_gets_no_host_advice(launch):
    """There the call is at fault, not the host."""
    command, marker, work = launch
    with pytest.raises(LiveKeyModeRefused) as refusal:
        context.run(command, target=work, output=work, capture_output=True, timeout=30)
    assert refusal.value.instructions == ""
    assert not marker.exists()
