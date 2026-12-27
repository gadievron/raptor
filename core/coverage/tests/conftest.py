"""Per-directory test infra.

Journal appends stamp rows with an HMAC key under
``$XDG_DATA_HOME/raptor/journal-mac.key`` (``core.coverage.journal_mac``;
the witness/iris/scorecard integrity layers keep sibling keys in the
same directory). Point XDG_DATA_HOME at a per-test tmp dir so the
suite never touches (or depends on) the developer's real key files,
and every test starts from a fresh-key state. Same pattern as
``core/llm/scorecard/tests/conftest.py``. Tests that need a specific
key state set XDG_DATA_HOME themselves inside the test body, which
runs after this autouse fixture and wins.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from core.testing.tempdirs import isolated_test_dir


@pytest.fixture(autouse=True)
def _isolated_mac_keys(tmp_path_factory, monkeypatch):
    monkeypatch.setenv(
        "XDG_DATA_HOME", str(isolated_test_dir(tmp_path_factory, "xdg-data")),
    )


@pytest.fixture(autouse=True)
def _owned_tool_scratch():
    from core.testing.scratch_state import isolated_scratch_keepalive

    with isolated_scratch_keepalive():
        yield


@pytest.fixture
def _owned_coverage_key_metadata(_isolated_mac_keys):
    """Own healthy key metadata only for explicitly selected coverage cases."""
    import os
    from pathlib import Path

    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(Path(os.environ["XDG_DATA_HOME"])):
        yield


@pytest.fixture(autouse=True)
def _owned_slim_clean_metadata(request: pytest.FixtureRequest) -> Iterator[None]:
    """Use the original owner only for the main-thread slim-clean cases."""
    node = request.node
    if (node.path != Path(__file__).with_name("test_journal_slim_clean.py")
            or not isinstance(node, pytest.Function)):
        yield
        return

    selected_by_class: dict[str, tuple[str, ...]] = {
        "TestClaimDominatedWedge": (
            "test_supersede_insufficient_then_slim_unwedges",
            "test_slim_implies_supersede",
            "test_idempotent_second_pass",
        ),
        "TestEligibility": (
            "test_protected_rows_never_slim",
            "test_min_offload_threshold_both_directions",
            "test_dormant_rows_slim",
            "test_finding_grade_producer_rows_never_slim",
        ),
        "TestStubShape": (
            "test_stub_keeps_verdict_fields_and_pointer",
            "test_mac_verified_row_restamps_verified",
            "test_tampered_row_keeps_original_token_and_tier",
            "test_newer_writer_row_slims_to_unstamped_not_tampered",
        ),
        "TestSidecarIntegrity": (
            "test_resolve_and_hydrate_roundtrip",
            "test_corrupted_sidecar_refuses",
            "test_missing_sidecar_refuses",
            "test_forged_pointer_never_steers_the_read",
            "test_reconstruction_matches_original_and_token_verifies",
        ),
        "TestStalenessGateContract": (
            "test_hydrated_stub_matches_unslimmed_verdict",
            "test_unresolvable_stub_fails_toward_re_review",
            "test_absent_domain_model_never_blocks_reuse",
            "test_matching_hash_never_touches_the_sidecar",
        ),
        "TestReusedOutcomeMarker": (
            "test_reuse_emits_offload_marker_not_prose",
        ),
        "TestShardInteraction": (
            "test_multi_shard_slim_one_sidecar_per_shard_archives",
            "test_cross_shard_superseded_clean_rows_slim",
            "test_mid_set_refusal_keeps_earlier_shards_slimmed",
        ),
        "TestSidecarLockProbes": (
            "test_lock_order_sidecar_before_any_shard_flock",
            "test_interrupt_and_refusal_release_the_sidecar_lock",
            "test_old_generation_stubs_never_reoffload_or_repoint",
        ),
        "TestSlimSwapCacheInvalidation": (
            "test_slim_swap_drops_cache_record_and_reload_sees_stubs",
            "test_mid_set_refusal_still_leaves_no_stale_record",
        ),
    }
    test_class = request.cls
    if (test_class is None
            or node.originalname not in selected_by_class.get(test_class.__name__, ())):
        yield
        return

    # Preserve the original scratch owner outside its metadata interval.
    request.getfixturevalue("_owned_tool_scratch")
    request.getfixturevalue("_owned_coverage_key_metadata")
    yield
