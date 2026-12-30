"""Regex-only inventories cannot supply negative call-graph evidence."""
from copy import deepcopy

import pytest

from core.analysis import _reach_cache as cache
from core.analysis.reachability import (
    InternalFunction, Verdict, _get_or_build_index, callers_of, callees_of,
    entry_reachability, forward_closure, function_called, reverse_closure,
)
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph
from core.testing.reachability_state import isolated_reachability_caches

pytestmark = pytest.mark.fresh_process(whole_file=True)

SCRIPTS = [
    ("opaque.sh", "shell", "work() {\n unmentioned_execute\n}\n"),
    ("opaque.pl", "perl", "sub work {\n unmentioned_execute();\n}\n"),
    ("opaque.m", "objc", "- (void)work {\n unmentioned_execute();\n}\n"),
    ("opaque.s", "asm", "work:\n call unmentioned_execute\n ret\n"),
]


@pytest.fixture(autouse=True)
def own_indexes_and_persisted_cache(tmp_path, monkeypatch):
    # Existing state owner retains warm caller state outside this test.
    with isolated_reachability_caches():
        monkeypatch.setattr(cache, "_CACHE_DIR", tmp_path / "reach-cache")
        yield


def _build(tmp_path, sources, *, exclude_patterns=None):
    root = tmp_path / "target"
    root.mkdir()
    for name, text in sources:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return build_inventory(str(root), str(tmp_path / "inventory"), parallel=False,
                           exclude_patterns=exclude_patterns)


def _script_record(inventory, path, language):
    record, = [f for f in inventory["files"] if f["path"] == path]
    assert record["language"] == language
    assert language + "-regex-only" in record["source_limitations"]
    assert not record.get("call_graph")
    return record


@pytest.mark.parametrize("path,language,source", SCRIPTS)
def test_actual_regex_inventory_cannot_prove_an_unmentioned_dependency_uncalled(tmp_path, path, language, source):
    inventory = _build(tmp_path, [(path, source)])
    _script_record(inventory, path, language)
    result = function_called(inventory, "unmentioned.execute")
    assert result.verdict == Verdict.UNCERTAIN
    assert result.evidence == ()
    assert (path, "source_call_graph_unavailable") in result.uncertain_reasons


@pytest.mark.parametrize("path,language,source", SCRIPTS)
def test_graphless_files_retain_loss_without_inventing_incoming_calls(tmp_path, path, language, source):
    inventory = _build(tmp_path, [(path, source), ("hidden.py", "def _hidden():\n    pass\n")])
    _script_record(inventory, path, language)
    target = InternalFunction("hidden.py", "_hidden", 1)
    result = callers_of(inventory, target)
    assert result.unresolved_files == (path,)
    assert not result.all_callers
    assert entry_reachability(inventory, target) == "uncertain"
    assert reverse_closure(inventory, target).unresolved_files == (path,)
    assert forward_closure(inventory, [target]).unresolved_files == (path,)
    # Incoming opacity elsewhere does not corrupt this function's own outgoing view.
    assert callees_of(inventory, target).unresolved_files == ()
    script = InternalFunction(path, "work", 1)
    script_callees = callees_of(inventory, script)
    assert script_callees.unresolved_files == (path,)
    assert not script_callees.definitive


@pytest.mark.parametrize("path,language,source", SCRIPTS)
def test_actual_known_python_call_wins_while_script_loss_stays_visible(tmp_path, path, language, source):
    inventory = _build(tmp_path, [(path, source), ("direct.py", "import unmentioned\nunmentioned.execute()\n")])
    result = function_called(inventory, "unmentioned.execute")
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (("direct.py", 2),)
    assert (path, "source_call_graph_unavailable") in result.uncertain_reasons


def test_known_entry_path_wins_over_disconnected_script_opacity(tmp_path):
    inventory = _build(tmp_path, [("opaque.sh", SCRIPTS[0][2]),
                                 ("owned.py", "def _hidden():\n    pass\n\ndef main():\n    _hidden()\n")])
    target = InternalFunction("owned.py", "_hidden", 1)
    assert entry_reachability(inventory, target) == "reachable"


def test_test_only_regex_files_follow_explicit_test_exclusion(tmp_path):
    inventory = _build(tmp_path, [("tests/opaque.sh", SCRIPTS[0][2]),
                                 ("hidden.py", "def _hidden():\n    pass\n")], exclude_patterns=[])
    _script_record(inventory, "tests/opaque.sh", "shell")
    target = InternalFunction("hidden.py", "_hidden", 1)
    assert function_called(inventory, "unmentioned.execute").verdict == Verdict.NOT_CALLED
    included = function_called(inventory, "unmentioned.execute", exclude_test_files=False)
    assert included.verdict == Verdict.UNCERTAIN
    assert ("tests/opaque.sh", "source_call_graph_unavailable") in included.uncertain_reasons
    assert callers_of(inventory, target).unresolved_files == ()
    assert callers_of(inventory, target, exclude_test_files=False).unresolved_files == ("tests/opaque.sh",)


def test_inert_data_file_does_not_create_call_graph_uncertainty(tmp_path):
    inventory = _build(tmp_path, [("notes.txt", "unmentioned.execute is just prose\n"),
                                 ("hidden.py", "def _hidden():\n    pass\n")])
    assert function_called(inventory, "unmentioned.execute").verdict == Verdict.NOT_CALLED
    assert callers_of(inventory, InternalFunction("hidden.py", "_hidden", 1)).unresolved_files == ()


def test_language_routing_change_invalidates_same_byte_persisted_index(tmp_path):
    actual = _build(tmp_path, [("opaque.sh", SCRIPTS[0][2])])
    old = deepcopy(actual)
    old["files"][0]["language"] = "text"
    old_fingerprint = cache.compute_fingerprint(old)
    old_index = _get_or_build_index(old, exclude_test_files=True)
    cache.save_index(old_fingerprint, old_index)
    assert cache.load_index(old_fingerprint).unresolved_files == set()
    assert cache.compute_fingerprint(actual) != old_fingerprint
    result = function_called(actual, "unmentioned.execute")
    assert result.verdict == Verdict.UNCERTAIN
    assert callers_of(actual, InternalFunction("opaque.sh", "work", 1)).unresolved_files == ("opaque.sh",)


def test_graph_availability_changes_fingerprint_without_source_changes(tmp_path):
    inventory = _build(tmp_path, [("opaque.sh", SCRIPTS[0][2])])
    graph_available = deepcopy(inventory)
    graph_available["files"][0]["call_graph"] = FileCallGraph().to_dict()
    assert inventory["files"][0]["sha256"] == graph_available["files"][0]["sha256"]
    assert cache.compute_fingerprint(inventory) != cache.compute_fingerprint(graph_available)


def test_regex_uncertainty_survives_real_persisted_index_roundtrip(tmp_path):
    inventory = _build(tmp_path, [("opaque.sh", SCRIPTS[0][2]),
                                 ("hidden.py", "def _hidden():\n    pass\n")])
    fingerprint = cache.compute_fingerprint(inventory)
    assert fingerprint is not None
    index = _get_or_build_index(inventory, exclude_test_files=True)
    cache.save_index(fingerprint, index)
    restored = cache.load_index(fingerprint)
    assert restored is not None
    assert restored.unresolved_files == {"opaque.sh"}
    assert restored == index


@pytest.mark.parametrize("path,language,source", SCRIPTS)
def test_legacy_empty_graph_cannot_upgrade_regex_source_completeness(tmp_path, path, language, source):
    inventory = _build(tmp_path, [(path, source), ("hidden.py", "def _hidden():\n    pass\n")])
    record = _script_record(inventory, path, language)
    record["call_graph"] = FileCallGraph().to_dict()
    record.pop("source_limitations", None)
    result = function_called(inventory, "unmentioned.execute")
    assert result.verdict == Verdict.UNCERTAIN
    assert (path, "source_call_graph_unavailable") in result.uncertain_reasons
    callers = callers_of(inventory, InternalFunction("hidden.py", "_hidden", 1))
    assert callers.unresolved_files == (path,)
    assert not callers.all_callers



@pytest.mark.parametrize("language", [["shell"], "\ud800", "\udfff"])
def test_invalid_language_metadata_disables_persisted_cache(tmp_path, language):
    inventory = _build(tmp_path, [("opaque.sh", SCRIPTS[0][2])])
    inventory["files"][0]["language"] = language
    assert cache.compute_fingerprint(inventory) is None
