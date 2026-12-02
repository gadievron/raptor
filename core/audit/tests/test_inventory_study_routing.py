"""Inventory language hints reach startup and legacy batch dispatch, without IO."""
from copy import deepcopy
from pathlib import Path

import pytest

from core.audit.orchestrator import StudyRequest, _partition_study_batch
from core.audit.study_language_routing import InventoryStudyRouting, has_inventory_study_sources
from core.inventory import build_inventory


def _inventory(root, *rows):
    return {"target_path": str(root), "files": [
        {"path": path, "language": language, "sha256": "a" * 64}
        for path, language in rows
    ]}


def _request(path):
    return StudyRequest("Does work validate its input?", path, "work")


def test_actual_inventory_enables_extensionless_startup_and_legacy_partition(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "run").write_text("#!/usr/bin/env python3\ndef work():\n    pass\n")
    inventory = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    record, = inventory["files"]
    assert record["path"] == "run" and record["language"] == "python"
    request = _request("run")
    before = deepcopy(inventory)
    assert has_inventory_study_sources(["run"], inventory, source_root=root)
    c, ml, unsupported = _partition_study_batch([request], checklist=inventory, source_root=root)
    assert c == unsupported == [] and ml == [request]
    assert inventory == before


@pytest.mark.parametrize("path,language", [("run", "python"), ("launch", "javascript"),
                                            ("page.data", "php"), ("fragment.inc", "php")])
def test_exact_inventory_hints_support_additional_captured_source_shapes(tmp_path, path, language):
    inventory = _inventory(tmp_path, (path, language))
    routing = InventoryStudyRouting(inventory, source_root=tmp_path)
    assert routing.language_for_file(path) == language
    assert routing.language_for_file(tmp_path / path) == language
    request = _request(path)
    c, ml, unsupported = _partition_study_batch([request], checklist=inventory, source_root=tmp_path)
    assert ml == [request] and c == unsupported == []


def test_c_header_refinement_still_uses_c_study_lane(tmp_path):
    inventory = _inventory(tmp_path, ("public.h", "cpp"), ("fragment.inc", "c"))
    requests = [_request("public.h"), _request("fragment.inc")]
    c, ml, unsupported = _partition_study_batch(requests, checklist=inventory, source_root=tmp_path)
    assert c == requests and ml == unsupported == []


def test_legacy_callers_without_inventory_keep_filename_and_missing_file_behavior():
    requests = [_request("source.c"), _request("owned.py"), _request("owned.rb"), _request("")]
    c, ml, unsupported = _partition_study_batch(requests)
    assert c == [requests[0], requests[3]]
    assert ml == [requests[1]] and unsupported == [requests[2]]


def test_cross_root_inventory_cannot_enable_extensionless_route(tmp_path):
    inventory = _inventory(tmp_path / "target", ("run", "python"))
    root = tmp_path / "study"
    assert not has_inventory_study_sources(["run"], inventory, source_root=root)
    _, ml, unsupported = _partition_study_batch([_request("run")], checklist=inventory, source_root=root)
    assert not ml and len(unsupported) == 1
    # The historic filename route requires no inventory hint.
    assert has_inventory_study_sources(["owned.py"], inventory, source_root=root)


@pytest.mark.parametrize("path", ["../run", "/outside/run", "folder/../../run", "a\\run", "x:run", "run\x00"])
def test_escaping_or_malformed_paths_cannot_borrow_inventory_language(tmp_path, path):
    inventory = _inventory(tmp_path, ("run", "python"), (path, "python"))
    routing = InventoryStudyRouting(inventory, source_root=tmp_path)
    assert routing.language_for_file(path) is None


def test_conflicting_duplicate_path_records_are_not_resolved_by_order(tmp_path):
    records = [("run", "python"), ("run", "javascript"), ("run", "python")]
    for rows in (records, list(reversed(records))):
        inventory = _inventory(tmp_path, *rows)
        assert not has_inventory_study_sources(["run"], inventory, source_root=tmp_path)
        _, ml, unsupported = _partition_study_batch([_request("run")], checklist=inventory, source_root=tmp_path)
        assert not ml and len(unsupported) == 1


def test_conflicting_source_identities_cannot_enable_a_route(tmp_path):
    inventory = _inventory(tmp_path, ("run", "python"), ("run", "python"))
    inventory["files"][1]["sha256"] = "b" * 64
    assert InventoryStudyRouting(inventory, source_root=tmp_path).language_for_file("run") is None


@pytest.mark.parametrize("path,language", [("owned.rb", "python"), ("owned.m", "python"),
                                            ("owned.sh", "javascript"), ("owned.py", "php")])
def test_metadata_does_not_override_recognised_filename_language(tmp_path, path, language):
    inventory = _inventory(tmp_path, (path, language))
    assert InventoryStudyRouting(inventory, source_root=tmp_path).language_for_file(path) is None


def test_routing_hint_does_not_reopen_or_resolve_target_paths(tmp_path, monkeypatch):
    inventory = _inventory(tmp_path, ("run", "python"))

    def no_target_io(*args, **kwargs):
        pytest.fail("routing performed target-path IO")

    with monkeypatch.context() as scoped:
        scoped.setattr(Path, "read_text", no_target_io)
        scoped.setattr(Path, "open", no_target_io)
        scoped.setattr(Path, "resolve", no_target_io)
        routing = InventoryStudyRouting(inventory, source_root=tmp_path)
        assert routing.language_for_file("run") == "python"
        assert routing.language_for_file("owned.py") == "python"


def test_inventory_size_bound_does_not_partially_admit_a_hint(tmp_path, monkeypatch):
    from core.audit import study_language_routing as routing_module
    monkeypatch.setattr(routing_module, "_MAX_ROUTING_RECORDS", 1)
    inventory = _inventory(tmp_path, ("run", "python"), ("other", "python"))
    routing = InventoryStudyRouting(inventory, source_root=tmp_path)
    assert routing.language_for_file("run") is None
    assert routing.language_for_file("owned.py") == "python"



def test_actual_single_file_inventory_accepts_its_absolute_target_path(tmp_path):
    source = tmp_path / "run"
    source.write_text("#!/usr/bin/env python3\ndef work():\n    pass\n")
    inventory = build_inventory(str(source), str(tmp_path / "inventory"), parallel=False)
    record, = inventory["files"]
    assert record["language"] == "python"
    request = _request(str(source))
    assert has_inventory_study_sources([source], inventory, source_root=source)
    c, ml, unsupported = _partition_study_batch([request], checklist=inventory, source_root=source)
    assert ml == [request] and c == unsupported == []
