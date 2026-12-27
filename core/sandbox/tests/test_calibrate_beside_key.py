"""Beside a models config calibration is refused, and says what to do instead.

What calibration records is tested without a config, through the reviewed list
in core/testing/credential_free_tests.json.
"""

import os
from pathlib import Path
import sys

import pytest

import core.sandbox as sandbox
from core.sandbox import calibrate, calibrated_hosts
from core.sandbox.calibrate_cli import _cli_main
from core.sandbox.errors import (
    SANDBOX_ENGAGE_EXIT_CODE,
    LiveKeyModeRefused,
    SandboxSetupError,
)
from core.sandbox.tests.capability import requires_landlock, requires_mount, requires_userns

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox backends"),
    pytest.mark.linux_native,
    requires_landlock, requires_userns, requires_mount,
]


@pytest.fixture
def probe(tmp_path, monkeypatch):
    """A program that leaves a marker if it ever starts, and an empty cache."""
    assert Path(os.environ["RAPTOR_CONFIG"]).is_file()
    cache = tmp_path / "profiles"
    monkeypatch.setattr(calibrate, "_CACHE_DIR", cache)
    calibrated_hosts.reset_cache_for_tests()
    yield Path("/usr/bin/touch").resolve(), tmp_path / "program-ran", cache
    calibrated_hosts.reset_cache_for_tests()


@pytest.mark.fresh_process  # The refused launch seals this process.
def test_calibration_is_refused_with_advice(probe):
    program, marker, cache = probe
    with pytest.raises(LiveKeyModeRefused) as refusal:
        calibrate.calibrate_binary(program, probe_args=(str(marker),), timeout=15)
    assert "beside a models config or signing key" in refusal.value.reason
    # The host files replace the built-in list, so the advice must say so.
    assert "together with the built-in hosts" in refusal.value.instructions
    assert "sca-proxy-hosts.json" in refusal.value.instructions
    assert "codeql-proxy-hosts.json" in refusal.value.instructions
    # Pointing RAPTOR elsewhere would leave the real file readable.
    assert "RAPTOR_CONFIG" not in str(refusal.value)
    assert not marker.exists() and not list(cache.rglob("*.json"))


@pytest.mark.fresh_process  # The refused launch seals this process.
def test_command_reports_the_refusal(probe, capsys):
    program, marker, cache = probe
    status = _cli_main(["--bin", str(program), "--probe-args", str(marker), "--json"])
    output = capsys.readouterr()
    assert status == SANDBOX_ENGAGE_EXIT_CODE
    assert output.out == ""
    assert "beside a models config or signing key" in output.err and "Scans are not blocked" in output.err
    assert "live key custody" not in output.err
    assert "use an account without either." in output.err  # Not cut off by the length limit.
    assert not marker.exists() and not list(cache.rglob("*.json"))


@pytest.mark.fresh_process  # The refused launch seals this process.
def test_scans_keep_their_built_in_hosts(probe):
    program, marker, _ = probe
    assert calibrated_hosts.calibrated_profile(
        str(program), (), tag="owned", probe_args=(str(marker),)) is None
    assert not marker.exists()


@pytest.mark.fresh_process  # The refused launch seals this process.
def test_saved_profile_is_still_used(probe):
    program, marker, _ = probe
    saved = calibrate.SandboxProfile(
        binary_path=str(program), binary_sha256=calibrate._sha256_file(program),
        env_signature=calibrate._env_signature(()), captured_at=calibrate._now_iso(),
        probe_args=[str(marker)], paths_read=["/etc/owned"])
    calibrate._save_to_cache(calibrate._fingerprint(
        saved.binary_sha256, saved.env_signature, saved.probe_args), saved)
    profile = calibrate.load_or_calibrate(program, probe_args=(str(marker),))
    assert profile.paths_read == ["/etc/owned"] and not marker.exists()


@pytest.mark.fresh_process  # The refused launch seals this process.
def test_other_setup_errors_keep_their_own_text(probe, monkeypatch):
    program, marker, _ = probe

    def fail(*args, **kwargs):
        raise SandboxSetupError("owned setup fault", "owned advice")

    monkeypatch.setattr(sandbox, "run", fail)
    with pytest.raises(SandboxSetupError) as refusal:
        calibrate.calibrate_binary(program, probe_args=(str(marker),), timeout=15)
    assert (refusal.value.reason, refusal.value.instructions) == ("owned setup fault", "owned advice")
