"""The message about missing rule packs names the setting that is on."""

import pytest

from core.reporting import scanner_failures


@pytest.mark.parametrize(("source", "named", "not_named"), [
    ("", "offline mode is on (RAPTOR_SEMGREP_OFFLINE=1)", "air gap"),
    ("RAPTOR_AIRGAP", "the air gap mode is on (RAPTOR_AIRGAP)", "RAPTOR_SEMGREP_OFFLINE"),
])
def test_the_message_names_what_keeps_the_scan_offline(monkeypatch, source, named, not_named):
    monkeypatch.setattr(scanner_failures.air_gap, "source", lambda: source)
    [(sentence, step)] = scanner_failures.packs_left_out({"semgrep_packs_not_usable": {"missing": ["p/default"]}})
    assert f"because {named} and they cannot be used (not on this machine: p/default)" in sentence
    assert not_named not in sentence
    assert "--packs default" in step
