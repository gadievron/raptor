"""Synthetic-only controls for private replay comparison diagnostics."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest import mock

import pytest


@pytest.fixture(scope="module")
def replay_eval():
    """Load only the public runner, restoring its temporary import state."""
    name = "_synthetic_replay_diagnostics"
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name("replay_eval.py"),
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    absent = object()
    previous = sys.modules.get(name, absent)
    with mock.patch.object(sys, "path", sys.path.copy()):
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
            yield module
        finally:
            if previous is absent:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def test_drift_reports_ordinals_without_private_keys_or_values(replay_eval) -> None:
    records = {
        "synthetic-private-finding": {
            "analysis": {"synthetic-private-field": "synthetic-returned-value"},
        },
    }
    expected = {
        "synthetic-private-finding": {
            "synthetic-private-field": "synthetic-expected-label",
        },
    }

    messages = replay_eval._expectation_mismatches(records, expected)

    assert messages == ["verdict drift at finding #1, expected field #1"]
    rendered = "\n".join(messages)
    for private_text in (
        "synthetic-private-finding", "synthetic-private-field",
        "synthetic-returned-value", "synthetic-expected-label",
    ):
        assert private_text not in rendered


def test_missing_and_error_records_do_not_quote_identifiers_or_error_text(replay_eval) -> None:
    expected = {"a-private-missing": {"verdict": "label-a"},
                "b-private-error": {"verdict": "label-b"}}
    records = {"b-private-error": {"status": "error", "error": "private-error-text"}}

    assert replay_eval._expectation_mismatches(records, expected) == [
        "expected finding #1 produced no result record",
        "finding #2 errored",
    ]


def test_matching_partial_expectations_and_nested_values_still_pass(replay_eval) -> None:
    expected = {"finding": {"verdict": {"decision": [True, None, 7]}}}
    records = {
        "finding": {"analysis": {"verdict": {"decision": [True, None, 7]},
                                 "unlisted": "not an expected field"}},
        "unlisted-finding": {"analysis": {"verdict": "outside the declared scope"}},
    }

    assert replay_eval._expectation_mismatches(records, expected) == []


def test_multiple_mismatches_keep_stable_sorted_finding_and_field_ordinals(replay_eval) -> None:
    records = {"z": {"analysis": {"second": 1}}, "a": {"analysis": {"only": 0}}}
    expected = {"z": {"first": 3, "second": 2}, "a": {"only": 1}}

    assert replay_eval._expectation_mismatches(records, expected) == [
        "verdict drift at finding #1, expected field #1",
        "verdict drift at finding #2, expected field #1",
        "verdict drift at finding #2, expected field #2",
    ]
