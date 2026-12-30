"""One line says that a run gets less than the level Full, why, and who allowed it."""

import logging
import sys

import pytest

from core.sandbox import context, state, tiers
from core.sandbox.tiers import ContainmentTier as Tier

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux levels")


@pytest.fixture
def lines(monkeypatch, caplog):
    monkeypatch.setattr(state, "_level_below_full_told", False)
    monkeypatch.setattr(state, "_cli_sandbox_floor", None)
    monkeypatch.setattr(state, "_project_sandbox_floor", None)
    monkeypatch.setattr(context, "_host_consented_floor", lambda: None)
    monkeypatch.delenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", raising=False)
    host = {"can": False}
    monkeypatch.setattr(context, "check_net_available", lambda: host["can"])
    monkeypatch.setattr(context, "check_mount_available", lambda: host["can"])

    def tell(tier, *, can=False, failed=False):
        host["can"] = can
        with caplog.at_level(logging.WARNING, logger="core.sandbox.context"):
            context._tell_level_below_full(tier, failed=failed)
        return [r.getMessage() for r in caplog.records if "Sandbox level:" in r.getMessage()]
    return tell


def test_the_line_names_level_loss_and_who_allowed_it(lines, monkeypatch):
    monkeypatch.setattr(state, "_cli_sandbox_floor", "landlock")
    (line,) = lines(Tier.LANDLOCK_ONLY)
    assert line.startswith("Sandbox level: File rules only (landlock) instead of Full, because "
                           "this computer or container does not allow more. Given up: ")
    assert tiers.tier_gives_up(Tier.LANDLOCK_ONLY) in line
    assert line.endswith("Allowed by: you, with --sandbox-floor.")
    assert len(lines(Tier.MOUNTLESS_NS)) == 1  # once per run


@pytest.mark.parametrize("project, variable, host, who", [
    ("landlock", "1", None, "you, with the project's setting sandbox-floor."),
    (None, "1", None, "the variable RAPTOR_ALLOW_DEGRADED_UNTRUSTED."),
    (None, None, Tier.NS_NOMOUNT, "you, for this computer, with raptor wsl-consent."),
    (None, None, None, "is not run at this level."),
    ("mount-ns", None, None, "is not run at this level."),
])
def test_who_allowed_it(lines, monkeypatch, project, variable, host, who):
    monkeypatch.setattr(state, "_project_sandbox_floor", project)
    monkeypatch.setattr(context, "_host_consented_floor", lambda: host)
    if variable:
        monkeypatch.setenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", variable)
    (line,) = lines(Tier.NS_NOMOUNT)
    assert line.endswith(who)


def test_no_line_at_full_or_for_a_command_that_needs_less(lines):
    assert lines(Tier.MOUNT_NS) == []
    assert lines(Tier.MOUNTLESS_NS, can=True) == []
    (line,) = lines(Tier.MOUNTLESS_NS, can=True, failed=True)
    assert "could not be set up for a command" in line


def test_every_level_that_can_be_chosen_has_a_name_and_a_loss():
    for label in tiers.CONSENTABLE_FLOOR_LABELS:
        tier = tiers.label_tier(label)
        assert tiers.tier_name(tier).endswith(f"({label})")
        assert bool(tiers.tier_gives_up(tier)) == (tier is not Tier.MOUNT_NS)
