"""A fixture helper remains production-callable through a fixture wrapper."""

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

_PINS = ("ANALYSIS_FIXTURE_BRIDGE_ROOT", "ANALYSIS_FIXTURE_BRIDGE_SHA256")
_FIXTURE_SOURCE = ("def helper():\n    return 'owned'\n"
                   "def bridge():\n    return helper()\n")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(fixture.__file__).resolve()
    assert actual == root / "core/inventory/fixture_detection.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial fixture-bridge diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_source_and_owned_indexes():
    _origin()
    # Existing public test isolation scopes only in-memory indexes under
    # their original locks, never a persisted cache/key/MAC fixture.
    with isolated_reachability_caches():
        yield


def _inventory(*files):
    return {"files": [{"path": path, "language": "python",
        "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
        "call_graph": extract_call_graph_python(source).to_dict(),
    } for path, source in files]}


def test_production_path_through_fixture_bridge_cannot_authorise_fixture_demotion():
    inventory = _inventory(("tests/support.py", _FIXTURE_SOURCE),
                           ("app.py", "from tests.support import bridge\ndef entry():\n    return bridge()\n"))
    original = copy.deepcopy(inventory)
    bridge = function_called(inventory, "tests.support.bridge", exclude_test_files=True)
    direct_helper = function_called(inventory, "tests.support.helper", exclude_test_files=True)
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    # All real producers, public reach query and classifier ran before verdicts.
    assert bridge.verdict == Verdict.CALLED
    assert ("app.py", 3) in bridge.evidence
    assert direct_helper.verdict == Verdict.NOT_CALLED
    call, = inventory["files"][0]["call_graph"]["calls"]
    assert call["caller"] == "bridge" and call["chain"] == ["helper"]
    # A bounded production-origin veto declines automatic fixture demotion;
    # it does not mint a runtime-reachable or clean fact.
    assert result.likely_test_harness == "candidate"
    assert result.evidence[-1].result in {"data_missing", "data_uncertain"}
    assert inventory == original


def test_fixture_only_bridge_keeps_existing_test_harness_classification():
    inventory = _inventory(("tests/support.py", _FIXTURE_SOURCE),
                           ("tests/test_entry.py", "from tests.support import bridge\ndef test_entry():\n    return bridge()\n"))
    original = copy.deepcopy(inventory)
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    assert result.likely_test_harness == "true"
    assert inventory == original


def test_direct_production_helper_call_keeps_existing_false():
    inventory = _inventory(("tests/support.py", _FIXTURE_SOURCE),
                           ("app.py", "from tests.support import helper\ndef entry():\n    return helper()\n"))
    original = copy.deepcopy(inventory)
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    assert result.likely_test_harness == "false"
    assert inventory == original


def test_ordinary_environment_needs_no_optional_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_optional_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial fixture-bridge"):
        _origin()


def test_duplicate_physical_target_declarations_keep_existing_candidate():
    source = _FIXTURE_SOURCE + "def helper():\n    return 'later'\n"
    inventory = _inventory(("tests/support.py", source),
                           ("app.py", "from tests.support import bridge\ndef entry():\n    return bridge()\n"))
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    assert result.likely_test_harness == "candidate"


def test_missing_target_inventory_record_keeps_existing_candidate():
    # This is incomplete inventory authority, not a claim that the source
    # helper does not exist: the real source records shown in the primary
    # witness are simply absent from this fresh partial metadata input.
    inventory = _inventory(("app.py", "from tests.support import bridge\ndef entry():\n    return bridge()\n"))
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    assert result.likely_test_harness == "candidate"


@pytest.mark.parametrize("production", [False, True], ids=["fixture-only-cycle", "production-driven-cycle"])
def test_recursive_fixture_callers_do_not_invent_production_absence(production):
    source = "def helper():\n    return bridge()\ndef bridge():\n    return helper()\n"
    caller = "app.py" if production else "tests/test_entry.py"
    inventory = _inventory(("tests/support.py", source),
                           (caller, "from tests.support import bridge\ndef entry():\n    return bridge()\n"))
    before = copy.deepcopy(inventory)
    bridge = function_called(inventory, "tests.support.bridge", exclude_test_files=True)
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    assert bridge.verdict == (Verdict.CALLED if production else Verdict.NOT_CALLED)
    assert result.likely_test_harness == ("candidate" if production else "true")
    assert inventory == before


def test_source_record_cap_keeps_existing_candidate():
    # Every entry comes from real source producers, without forging an item
    # kind, source row, caller slot or call-graph negative record.
    padding = [("src/p" + str(n) + ".py", "def unused(): return 1\n")
               for n in range(4095)]
    inventory = _inventory(("tests/support.py", _FIXTURE_SOURCE),
                           ("app.py", "def entry(): return 1\n"), *padding)
    result = fixture.detect_fixture(file_path="tests/support.py", function="helper",
                                    inventory=inventory, qualified_name="tests.support.helper")
    assert result.likely_test_harness == "candidate"
