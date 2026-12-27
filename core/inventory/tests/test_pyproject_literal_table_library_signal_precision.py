"""Only parsed TOML tables corroborate existing Python package hints."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import library_detection as detection
from core.inventory.builder import build_inventory


_PINS = ("ANALYSIS_PYPROJECT_TABLE_ROOT", "ANALYSIS_PYPROJECT_TABLE_SHA256")


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(detection.__file__).resolve()
    assert actual == root / "core/inventory/library_detection.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty pyproject-table diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_origin(monkeypatch):
    _check_origin()
    monkeypatch.delenv("RAPTOR_TARGET_KIND", raising=False)


def _target(tmp_path, text):
    target = tmp_path / "target"
    target.mkdir()
    (target / "pyproject.toml").write_text(text, encoding="utf-8")
    return target


@pytest.mark.parametrize("marker", ["[project]", "[tool.poetry]", "[project.scripts]", "[project.gui-scripts]", "[tool.poetry.scripts]"])
@pytest.mark.parametrize("delimiter", ["TRIPLE_SINGLE", "TRIPLE_DOUBLE"])
def test_header_inside_valid_multiline_string_is_not_a_positive_signal(marker, delimiter, tmp_path):
    quote = chr(39) * 3 if delimiter == "TRIPLE_SINGLE" else chr(34) * 3
    text = "notes = " + quote + "\n" + marker + "\n" + quote + "\n"
    target = _target(tmp_path, text)
    kind, reason = detection.detect_target_kind(str(target))
    assert kind == "unknown", (kind, reason)
    assert detection.detect_library_target(str(target))[0] is False
    assert detection.resolve_library_mode("auto", str(target)) == {
        "enabled": False, "source": "auto", "reason": reason, "kind": "unknown"}
    assert (target / "pyproject.toml").read_text() == text


@pytest.mark.parametrize("table", ["project", "tool.poetry"])
def test_real_package_table_with_script_marker_inside_string_remains_library(table, tmp_path):
    text = 'notes = ' + chr(39) * 3 + '\n[' + table + '.scripts]\n' + chr(39) * 3 + '\n[' + table + ']\nname="real"\n'
    target = _target(tmp_path, text)
    assert detection.detect_target_kind(str(target))[0] == "library"
    assert detection.resolve_library_mode("auto", str(target))["enabled"] is True


@pytest.mark.parametrize("text,expected", [
    ('[project]\nname="real"\n', "library"),
    ('[project]\nname="real"\n[project.scripts]\ntool="real:main"\n', "hybrid"),
    ('[project]\nname="real"\n[project.gui-scripts]\ntool="real:main"\n', "hybrid"),
    ('[tool.poetry]\nname="real"\n[tool.poetry.scripts]\ntool="real:main"\n', "hybrid"),
    ('[project.scripts]\ntool="real:main"\n', "application"),
    ('project.name="real"\n', "unknown"),
    ('tool.poetry.name="real"\n', "unknown"),
    ('project.scripts.tool="real:main"\n', "unknown"),
])
def test_original_valid_header_policy_and_unexpanded_dotted_key_domain(text, expected, tmp_path):
    target = _target(tmp_path, text)
    assert detection.detect_target_kind(str(target))[0] == expected


def test_setup_and_manual_override_policies_stay(tmp_path):
    target = _target(tmp_path, 'notes="ordinary"\n')
    (target / "setup.py").write_text("setup(packages=['real'])\n")
    assert detection.detect_target_kind(str(target))[0] == "library"
    assert detection.resolve_library_mode(False, str(target))["enabled"] is False
    assert detection.resolve_library_mode(True, str(target))["enabled"] is True


def test_real_builder_records_no_promotion_from_literal_project_header(tmp_path):
    text = "notes = " + chr(39) * 3 + '\n[project]\nname="fake"\n' + chr(39) * 3 + "\n"
    target = _target(tmp_path, text)
    (target / "app.py").write_text("def public_api():\n    return 1\n")
    inventory = build_inventory(str(target), str(tmp_path / "inventory"))
    assert inventory["target_kind"] == "unknown"
    assert inventory["target_kind_source"] == "auto"
    assert inventory["treat_exports_as_entries"] is False
    app, = [file for file in inventory["files"] if file["path"] == "app.py"]
    assert any(item["name"] == "public_api" for item in app["items"])


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _check_origin()


@pytest.mark.parametrize("which,value", [(0, "/tmp"), (1, "abc"), (0, ""), (1, "")])
def test_partial_or_empty_diagnostic_pins_refuse(which, value, monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _check_origin()
