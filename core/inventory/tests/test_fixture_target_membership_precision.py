"""Missing physical target data cannot authorise a fixture demotion."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import fixture_detection as fixture
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.analysis.reachability import Verdict, function_called
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def _original_source_and_owned_indexes():
    root = Path(__file__).resolve().parents[3]
    actual = Path(fixture.__file__).resolve()
    assert actual == root / "core/inventory/fixture_detection.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_FIXTURE_TARGET_ROOT", "ANALYSIS_FIXTURE_TARGET_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial fixture-target diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    with isolated_reachability_caches():
        yield


def _inventory(*files):
    return {"files": [{"path": path, "language": "python",
        "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
        "call_graph": extract_call_graph_python(source).to_dict(),
    } for path, source in files]}


def _check(inventory, *, file="tests/fixture.py", name="target"):
    before = copy.deepcopy(inventory)
    graph = function_called(inventory, "tests.fixture.target", exclude_test_files=True)
    result = fixture.detect_fixture(file_path=file, function=name, inventory=inventory,
                                    qualified_name="tests.fixture.target")
    assert inventory == before
    return graph, result


def _candidate(result):
    assert result.likely_test_harness == "candidate"
    evidence = result.to_dict()["harness_evidence"]
    assert evidence[0]["type"] == "fixture_path_match"
    assert evidence[-1] == {"type": "reachability_check", "result": "data_missing"}


def test_unrelated_nonempty_inventory_does_not_prove_fixture_target_absence():
    graph, result = _check(_inventory(("src/other.py", "def other(): pass\n")))
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


def test_matching_file_without_target_function_stays_candidate():
    graph, result = _check(_inventory(("tests/fixture.py", "def different(): pass\n")))
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


def test_recorded_fixture_with_no_production_caller_retains_true():
    graph, result = _check(_inventory(("tests/fixture.py", "def target(): pass\n")))
    assert graph.verdict == Verdict.NOT_CALLED
    assert result.likely_test_harness == "true"
    assert result.evidence[-1].result == "not_reachable_from_prod"


def test_actual_production_caller_retains_false():
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"),
                           ("src/main.py", "from tests.fixture import target\ndef caller(): target()\n"))
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.CALLED
    assert result.likely_test_harness == "false"
    assert result.evidence[-1].result == "reachable_from_prod"


def test_actual_uncertain_caller_remains_candidate():
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"),
                           ("src/main.py", "import tests.fixture as fixture\ndef caller():\n    g=getattr(fixture, 'target')\n    g()\n"))
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.UNCERTAIN
    assert result.likely_test_harness == "candidate"
    assert result.evidence[-1].result == "data_uncertain"


@pytest.mark.parametrize("start,end", [(True, 1), (0, 1), (None, 1), ("1", 1), (1, False), (2, 1)])
def test_unproved_target_line_identity_stays_candidate(start, end):
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"))
    item = inventory["files"][0]["items"][0]
    item["line_start"], item["line_end"] = start, end
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


def test_known_declaration_without_end_keeps_legacy_membership():
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"))
    inventory["files"][0]["items"][0]["line_end"] = None
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.NOT_CALLED
    assert result.likely_test_harness == "true"


@pytest.mark.parametrize("split", [False, True])
def test_duplicate_physical_target_declarations_stay_candidate(split):
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"))
    duplicate = copy.deepcopy(inventory["files"][0])
    if split:
        inventory["files"].append(duplicate)
    else:
        inventory["files"][0]["items"].extend(duplicate["items"])
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


@pytest.mark.parametrize("malformed", [None, "unknown", {"name": "target"}])
def test_missing_or_malformed_target_items_stay_candidate(malformed):
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"))
    inventory["files"][0]["items"] = malformed
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


def test_nonfunction_span_cannot_supply_target_declaration():
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"))
    inventory["files"][0]["items"][0]["kind"] = "global"
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


@pytest.mark.parametrize("cap", ["files", "items"])
def test_capped_membership_context_stays_candidate(cap):
    inventory = _inventory(("tests/fixture.py", "def target(): pass\n"))
    if cap == "files":
        inventory["files"].extend({"path": "src/p" + str(n) + ".py", "items": []}
                                  for n in range(4096))
    else:
        inventory["files"][0]["items"].extend({"kind": "global", "name": "padding"}
                                              for _ in range(4096))
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.NOT_CALLED
    _candidate(result)


def test_called_evidence_is_not_blocked_by_missing_target_definition():
    inventory = _inventory(("src/main.py", "from tests.fixture import target\ndef caller(): target()\n"))
    graph, result = _check(inventory)
    assert graph.verdict == Verdict.CALLED
    assert result.likely_test_harness == "false"
