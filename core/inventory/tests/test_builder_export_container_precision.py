"""Computed members must not become an authoritative partial Python export set."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import builder, extractors
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_EXPORTS_EXPECTED_ROOT", "ANALYSIS_EXPORTS_BUILDER_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / "core/inventory/builder.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty exports diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


@pytest.mark.parametrize("declaration", [
    "__all__ = ['first', *dynamic_exports]",
    "__all__ = ('first', *dynamic_exports)",
    "__all__ = ['first', exported_name]",
    "__all__ = ['first', 'sec' + 'ond']",
    "__all__: list[str] = ['first', *dynamic_exports]",
    "__all__ = ['first']; __all__ += [*dynamic_exports]",
    "__all__ = ['first']; __all__.extend([*dynamic_exports])",
])
def test_original_export_harvester_does_not_claim_partial_computed_container(declaration):
    source = "dynamic_exports = ('second',)\nexported_name = 'second'\n" + declaration
    assert builder._extract_python_dunder_all(source) is None


@pytest.mark.parametrize("unsupported", ["1", "None", "True", "b'second'"])
def test_unsupported_members_are_unknown_not_filtered_into_partial_authority(unsupported):
    assert builder._extract_python_dunder_all("__all__ = ['first', " + unsupported + "]") is None


@pytest.mark.parametrize("declaration,expected", [
    ("__all__ = ['first', 'second']", ['first', 'second']),
    ("__all__ = ('first', 'second')", ['first', 'second']),
    ("__all__ = {'first', 'second'}", ['first', 'second']),
    ("__all__ = []", []),
    ("__all__ = ['first']; __all__ += ['second']", ['first', 'second']),
    ("__all__ = ['first']; __all__.extend(['second'])", ['first', 'second']),
    ("__all__ = []; __all__.append('second')", ['second']),
    ("__all__ = ['first']; __all__ = ['second']", ['second']),
    ("__all__ = ['sec' 'ond']", ['second']),
])
def test_complete_literal_contract_and_existing_extension_order_are_retained(declaration, expected):
    assert builder._extract_python_dunder_all(declaration) == expected


@pytest.mark.parametrize("declaration", [
    "__all__ = ['first', *dynamic_exports]",
    "__all__ = ['first']; __all__.extend([*dynamic_exports])",
])
def test_original_file_record_omits_uncertain_exports_and_retains_source_functions(tmp_path, declaration):
    source = ("dynamic_exports = ('second',)\n" + declaration + "\n"
              "def first():\n    return 1\ndef second():\n    return 2\n")
    path = tmp_path / "sample.py"
    path.write_text(source, encoding="utf-8")
    # Genuine existing Python stdlib inventory path, no fabricated extractor.
    with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
        record = builder._process_single_file(path, tmp_path, [], skip_generated=False)
    assert isinstance(record, dict) and not record.get("_excluded")
    assert record["path"] == "sample.py" and record["language"] == "python"
    assert record["sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert "exports" not in record
    functions = [item for item in record["items"] if item["kind"] == "function"]
    assert [item["name"] for item in functions] == ["first", "second"]
    assert all(item["line_end"] >= item["line_start"] > 0 for item in functions)


@pytest.mark.parametrize("declaration,expected", [("__all__ = []", []), ("__all__ = ['second', 'first', 'first']", ['first', 'second'])])
def test_original_file_record_preserves_authoritative_complete_contract(tmp_path, declaration, expected):
    path = tmp_path / "sample.py"
    path.write_text(declaration + "\ndef first(): pass\ndef second(): pass\n", encoding="utf-8")
    with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
        record = builder._process_single_file(path, tmp_path, [], skip_generated=False)
    assert isinstance(record, dict) and record.get("exports") == expected


def test_absent_or_invalid_declaration_stays_unknown():
    assert builder._extract_python_dunder_all("def first(): pass\n") is None
    assert builder._extract_python_dunder_all("__all__ = [") is None


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
