"""Own scratch ticker resources used by CodeQL adapter tests."""

from collections.abc import Iterator
import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _owned_tool_scratch():
    from core.testing.scratch_state import isolated_scratch_keepalive

    with isolated_scratch_keepalive():
        yield


@pytest.fixture(autouse=True)
def _isolated_cache_mac_key(tmp_path_factory, monkeypatch):
    """Point XDG_DATA_HOME at a per-test tmp dir.

    Every ``DatabaseManager.save_metadata`` now mints an HMAC key
    under ``$XDG_DATA_HOME/raptor/codeql-cache-mac.key``
    (``packages.codeql.cache_integrity``); without this isolation, any
    test that saves or loads metadata would lazily create — or depend
    on — the developer's real key file. Same pattern as
    ``core/llm/tests/conftest.py``.
    """
    from core.testing.tempdirs import isolated_test_dir

    monkeypatch.setenv(
        "XDG_DATA_HOME", str(isolated_test_dir(tmp_path_factory, "xdg-data")),
    )


@pytest.fixture(autouse=True)
def _owned_scorecard_key_metadata(
    _isolated_cache_mac_key: None, request: pytest.FixtureRequest,
) -> Iterator[None]:
    """Retire the scorecard cases' own metadata before their XDG undo."""
    if (request.node.path != Path(__file__).with_name("test_scorecard_wiring.py")
            or request.node.cls is not None
            or request.node.originalname not in (
                'test_learning_mode_runs_both_cheap_and_full',
                'test_disagreement_records_incorrect_with_sample',
                'test_short_circuit_skips_full_when_scorecard_trusts_cell',
                'test_short_circuits_counter_starts_at_zero_when_full_runs',
                'test_cheap_says_needs_analysis_does_not_record_event',
                'test_cheap_call_failure_falls_through_silently',
                'test_decision_class_is_codeql_prefixed',
            )):
        yield
        return
    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(Path(os.environ["XDG_DATA_HOME"])):
        yield
