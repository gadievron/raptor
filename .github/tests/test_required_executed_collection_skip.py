"""Collection-skip JUnit shapes use owned XML and empty source fixtures only."""

import sys
from unittest.mock import patch as _import_path_patch
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / ".github/scripts/check_required_executed.py"
MEMBER = "core/owned/tests/test_required_member.py"
SIBLING = "core/owned/tests/test_required_sibling.py"
MODULE = "core.owned.tests.test_required_member"
SIBLING_MODULE = "core.owned.tests.test_required_sibling"


@pytest.fixture(scope="module")
def gate():
    with _import_path_patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
        import check_required_executed as module
    if (module.__file__ is None
            or Path(module.__file__).resolve() != SCRIPT.resolve()):
        raise ImportError("required-executed gate belongs to a different checkout")
    if (module.__spec__ is None or module.__spec__.origin is None
            or Path(module.__spec__.origin).resolve() != SCRIPT.resolve()):
        raise ImportError("required-executed gate has a foreign import origin")
    return module


@pytest.fixture
def owned_family(tmp_path):
    for relative in (MEMBER, SIBLING):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    manifest = {"owned-family": {
        "files": [MEMBER, SIBLING],
        "forbidden_skip_patterns": ["blocked fixture"],
    }}
    return tmp_path, manifest


def _case(classname, name, *, skipped=False, message=None, text=None, error=False,
          skip_type=None):
    attributes = {"name": name}
    if classname is not None:
        attributes["classname"] = classname
    case = ET.Element("testcase", attributes)
    if skipped:
        child = ET.SubElement(case, "skipped", {} if message is None else {"message": message})
        child.text = text
        if skip_type is not None:
            child.set("type", skip_type)
    if error:
        ET.SubElement(case, "error", {"message": "collection failure"})
    return case


def _report(tmp_path, rows):
    suite = ET.Element("testsuite", {"name": "pytest", "tests": str(len(rows))})
    suite.extend(rows)
    path = tmp_path / "owned-junit.xml"
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)
    return path


@pytest.mark.parametrize("classname,message,text,reason", [
    ("", "collection skipped", "owned prerequisite unavailable", "owned prerequisite unavailable"),
    (None, "collection skipped", "owned prerequisite unavailable", "owned prerequisite unavailable"),
    ("", None, None, ""),
    ("", "collection skipped", " \n ", "collection skipped"),
])
def test_module_collection_skip_is_collected_and_fails(
        gate, owned_family, classname, message, text, reason):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [
        _case(classname, MODULE, skipped=True, message=message, text=text),
    ]))
    assert cases == [(classname or "", MODULE, reason)]
    violations, notices = gate.check_families(manifest, cases, root)
    assert notices == []
    assert len(violations) == 1
    assert "all 1 collected test(s) were SKIPPED" in violations[0]


def test_collection_skip_reason_text_is_enforced_beside_execution(gate, owned_family):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [
        _case(SIBLING_MODULE, "test_executed"),
        _case("", MODULE, skipped=True, message="collection skipped",
              text="owned setup: blocked fixture"),
    ]))
    assert cases[1] == ("", MODULE, "owned setup: blocked fixture")
    violations, notices = gate.check_families(manifest, cases, root)
    assert notices == []
    assert len(violations) == 1
    assert "forbidden provisioning reason" in violations[0]
    assert "blocked fixture" in violations[0]


@pytest.mark.parametrize("error", [False, True])
def test_blank_non_skipped_record_cannot_supply_execution(gate, owned_family, error):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [
        _case("", MODULE, error=error),
        _case("", MODULE, skipped=True),
    ]))
    assert cases[0] == ("", MODULE, None)
    violations, notices = gate.check_families(manifest, cases, root)
    assert notices == []
    assert len(violations) == 1
    assert "all 1 collected test(s) were SKIPPED" in violations[0]


@pytest.mark.parametrize("name", [MODULE + "extra", MODULE + ".Nested", "other." + MODULE, ""])
def test_collection_skip_name_requires_exact_declared_module(gate, owned_family, name):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [
        _case("", name, skipped=True, message="collection skipped", text="blocked fixture"),
    ]))
    violations, notices = gate.check_families(manifest, cases, root)
    assert violations == []
    assert len(notices) == 1 and "not collected" in notices[0]


@pytest.mark.parametrize("message", ["ordinary runtime message", "collection skipped"])
@pytest.mark.parametrize("skip_type", ["pytest.skip", "pytest.xfail"])
def test_runtime_skip_keeps_message_precedence(gate, owned_family, message, skip_type):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [
        _case(MODULE, "test_runtime", skipped=True, message=message,
              text="blocked fixture", skip_type=skip_type),
        _case(SIBLING_MODULE, "test_executed"),
    ]))
    assert cases[0][2] == message
    assert gate.check_families(manifest, cases, root) == ([], [])


@pytest.mark.parametrize("suffix", ["", ".TestOwner", ".TestOwner.Nested"])
def test_existing_module_class_and_nested_matching_remains(gate, owned_family, suffix):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [_case(MODULE + suffix, "test_executed")]))
    assert gate.check_families(manifest, cases, root) == ([], [])


@pytest.mark.parametrize("present", [True, False])
def test_absent_family_and_missing_manifest_file_policy_remains(gate, owned_family, present):
    root, manifest = owned_family
    if not present:
        (root / MEMBER).unlink()
    cases = gate.collect_cases(_report(root, [_case("other.module", "test_other")]))
    violations, notices = gate.check_families(manifest, cases, root)
    assert len(notices) == 1 and "not collected" in notices[0]
    if present:
        assert violations == []
    else:
        assert len(violations) == 1 and "does not exist" in violations[0]


def test_module_collection_skip_is_a_cli_violation(gate, owned_family, monkeypatch, capsys):
    root, manifest = owned_family
    report = _report(root, [_case("", MODULE, skipped=True,
                                message="collection skipped", text="owned unavailable")])
    manifest_path = root / "owned-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with monkeypatch.context() as scoped:
        scoped.setattr(gate.sys, "argv", [str(SCRIPT), "--junit-xml", str(report),
                                         "--manifest", str(manifest_path), "--repo-root", str(root)])
        assert gate.main() == 1
    output = capsys.readouterr()
    assert "SKIPPED" in output.err
    assert "not collected" not in output.out


@pytest.mark.parametrize("classname,name", [
    (MODULE, "TestCollectedClass"),
    (MODULE + ".TestCollectedClass", "NestedClass"),
])
def test_class_collection_skip_reason_is_enforced_beside_execution(
        gate, owned_family, classname, name):
    root, manifest = owned_family
    cases = gate.collect_cases(_report(root, [
        _case(SIBLING_MODULE, "test_executed"),
        _case(classname, name, skipped=True, message="collection skipped",
              text="owned class collection: blocked fixture"),
    ]))
    assert cases[1] == (classname, name, "owned class collection: blocked fixture")
    violations, notices = gate.check_families(manifest, cases, root)
    assert notices == []
    assert len(violations) == 1
    assert "forbidden provisioning reason" in violations[0]
    assert "blocked fixture" in violations[0]


def test_repeated_collection_skips_do_not_supply_worker_execution(gate, owned_family):
    root, manifest = owned_family
    report = _report(root, [
        _case(MODULE, "TestCollectedClass", skipped=True,
              message="collection skipped", text="owned prerequisite unavailable"),
    ])
    cases = gate.collect_cases(report) + gate.collect_cases(report)
    assert cases == [
        (MODULE, "TestCollectedClass", "owned prerequisite unavailable"),
        (MODULE, "TestCollectedClass", "owned prerequisite unavailable"),
    ]
    violations, notices = gate.check_families(manifest, cases, root)
    assert notices == []
    assert len(violations) == 1
    assert "all 2 collected test(s) were SKIPPED" in violations[0]
