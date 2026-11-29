"""
Live NVD integration tests. Hit services.nvd.nist.gov for a well-known CVE
and assert `NvdDiscoverer.fetch` extracts the signals the cascade depends on.

Skipped by default (addopts `-m 'not integration'`). Run explicitly with
`.venv/bin/pytest tests/integration -m integration -q`.
"""

from __future__ import annotations

import pytest

from core.testing.live_network import direct_egress_skip_reason
from cve_diff.discovery.nvd import NvdDiscoverer
from packages.nvd.client import NvdClient, NvdLookupError


@pytest.mark.integration
def test_nvd_live_fetch_returns_none_when_no_patch_tagged_github_commits() -> None:
    """For CVE-2021-44228, NVD's references[] carry Apache advisory /
    release-note URLs, not github `/commit/<sha>` URLs with `Patch` tag.
    `fetch` must return None in that case — the cascade then falls
    through to github_api, which is the intended behavior.

    This test pins the "no Patch-tagged github commit → None" contract:
    if NVD silently adds a Patch commit URL later, this test will flip
    to surface that (and should be updated / paired with a passing
    fixture).

    Never vacuous: the discoverer's default ``fetch`` swallows network
    errors to ``None``, which is indistinguishable from the contract
    being pinned — so the payload is fetched here with
    ``raise_on_transient=True`` and a transient failure SKIPS loudly
    instead of silently passing. Only a definitive NVD record may
    satisfy the ``parse → None`` assertion.
    """
    reason = direct_egress_skip_reason("services.nvd.nist.gov")
    if reason:
        pytest.skip(reason)
    client = NvdClient(cache_enabled=False)
    try:
        payload = client.get_payload("CVE-2021-44228", raise_on_transient=True)
    except NvdLookupError as exc:
        pytest.skip(
            f"NVD transient failure — the live no-Patch-commit contract "
            f"was NOT exercised: {exc}"
        )
    assert payload is not None, (
        "NVD returned no record for CVE-2021-44228 — a definitive miss "
        "would mean the record was retired; re-anchor the test on a "
        "current no-Patch-commit CVE"
    )
    # None is the correct outcome here; if NVD adds a Patch-tag github
    # commit URL in the future, tighten this to assert the DiscoveryResult
    # shape instead.
    assert NvdDiscoverer.parse(payload) is None
