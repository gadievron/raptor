"""Shared fixtures for core/run tests.

The estimator reads the scorecard sidecar, whose integrity layer
(``core.llm.scorecard.integrity``) keys off
``$XDG_DATA_HOME/raptor/scorecard-mac.key``. Point XDG_DATA_HOME at a
per-test tmp dir so fixture stamping never touches the developer's
real key.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolated_scorecard_key(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))


@pytest.fixture(autouse=True)
def _owned_promote_checklist_metadata(request: pytest.FixtureRequest) -> Iterator[None]:
    """Own metadata only for the original checklist-promotion cases."""
    test_class = request.cls
    if (request.node.path != Path(__file__).with_name("test_metadata.py")
            or test_class is None
            or test_class.__name__ != "PromoteChecklistFrameGateTest"
            or request.node.name not in (
                "test_tampered_candidate_refused",
                "test_tampered_candidate_skipped_to_next_newest",
                "test_unstamped_candidate_still_promotes",
                "test_verified_candidate_promotes",
            )):
        yield
        return

    # Resolve the original state owners before capturing their final key root.
    request.getfixturevalue("_user_state_in_tmp")
    request.getfixturevalue("_isolated_scorecard_key")
    import os

    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(Path(os.environ["XDG_DATA_HOME"])):
        yield
