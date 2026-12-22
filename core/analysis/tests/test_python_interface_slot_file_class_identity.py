"""File identity must survive the declared Python override census."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from core.analysis import interface_slots as slots
from core.inventory.extractors import PythonExtractor


@pytest.fixture(autouse=True)
def _source_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(slots.__file__).resolve()
    assert actual == root / "core/analysis/interface_slots.py"
    pins = tuple(os.environ.get(key) for key in ("ANALYSIS_SLOT_ROOT", "ANALYSIS_SLOT_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial interface-slot diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _checklist(sources):
    files = []
    for path, source in sources:
        items = [item.to_dict() for item in PythonExtractor().extract(path, source)]
        methods = [item for item in items if item.get("kind") == "function"]
        for item in methods:
            assert source.split("\n")[item["line_start"] - 1].lstrip().startswith("def ")
        files.append({"path": path, "items": items})
    return json.loads(json.dumps({"files": files}))


_A = "from shared import Base\nclass Handler(Base):\n    def process(self):\n        return 1\n"
_B = "from shared import Base\nclass Handler(Base):\n    def process(self):\n        return 2\n"


@pytest.mark.parametrize("reverse", [False, True])
def test_source_produced_same_class_spelling_keeps_both_physical_files(reverse):
    sources = [("alpha.py", _A), ("beta.py", _B)]
    if reverse:
        sources.reverse()
    checklist = _checklist(sources)
    for entry in checklist["files"]:
        method = next(item for item in entry["items"] if item.get("kind") == "function")
        assert method["name"] == "process"
        assert method["metadata"]["class_name"] == "Handler"
        assert method["metadata"]["class_attributes"] == ["Base"]
    families = slots.interface_slot_families(None, checklist)
    assert families is not None
    assert [(family.kind, family.key, family.caps_hit) for family in families] == [("override_set", "Base.process", False)]
    assert [(member.file, member.function, member.line) for member in families[0].members] == [
        ("alpha.py", "process", 3), ("beta.py", "process", 3)]


def test_duplicate_file_records_do_not_manufacture_second_member():
    assert slots.interface_slot_families(None, _checklist([("alpha.py", _A), ("alpha.py", _A)])) is None


def test_two_classes_in_one_file_keep_original_file_name_collapse():
    source = _A + "class Other(Base):\n    def process(self):\n        return 3\n"
    assert slots.interface_slot_families(None, _checklist([("alpha.py", source)])) is None


def test_distinct_classes_keep_original_family_and_nonmatching_base_stays_separate():
    families = slots.interface_slot_families(None, _checklist([
        ("alpha.py", _A), ("beta.py", _B.replace("class Handler", "class Other")),
        ("gamma.py", _B.replace("Base", "Unrelated"))]))
    assert families is not None
    assert [(f.key, [(m.file, m.line) for m in f.members]) for f in families] == [
        ("Base.process", [("alpha.py", 3), ("beta.py", 3)])]


def test_java_annotation_metadata_remains_outside_python_override_contract():
    checklist = _checklist([("alpha.py", _A), ("beta.py", _B)])
    for entry in checklist["files"]:
        entry["path"] = entry["path"].replace(".py", ".java")
    assert slots.interface_slot_families(None, checklist) is None
