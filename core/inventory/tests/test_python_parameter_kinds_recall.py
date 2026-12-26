"""Python AST inventory retains parameter names and written kind boundaries."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_PY_KINDS_EXPECTED_ROOT", "ANALYSIS_PY_KINDS_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Python kinds diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, api):
    if api == "direct":
        items = extractors.PythonExtractor().extract("sample.py", source)
    else:
        # Select the actual documented stdlib fallback, with no fake parser.
        with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
            items = extractors.extract_functions("sample.py", "python", source)
    return [item for item in items if isinstance(item, extractors.FunctionInfo)]


@pytest.mark.parametrize("api", ["direct", "public-ast-fallback"])
@pytest.mark.parametrize("header,signature,parameters", [
    ("a, /, b, *values, c, **options", "a, /, b, *values, c, **options",
     [("a", None), ("b", None), ("values", None), ("c", None), ("options", None)]),
    ("a, /", "a, /", [("a", None)]),
    ("*, c", "*, c", [("c", None)]),
    ("*values", "*values", [("values", None)]),
    ("**options", "**options", [("options", None)]),
    ("a=1, /, b=2, *, c=3", "a, /, b, *, c", [("a", None), ("b", None), ("c", None)]),
])
def test_original_ast_inventory_preserves_all_kinds(api, header, signature, parameters):
    source = f"def target({header}):\n    pass\n"
    items = _extract(source, api)
    assert len(items) == 1
    item = items[0]
    assert item.name == "target"
    assert item.line_start == 1 and item.line_end == 2
    assert item.signature == f"def target({signature})"
    assert item.metadata.parameters == parameters
    serialized = item.to_dict()
    assert serialized["metadata"]["parameters"] == parameters
    assert serialized["signature"] == item.signature
    assert extractors.FunctionInfo.from_dict(serialized).to_dict() == serialized


@pytest.mark.parametrize("api", ["direct", "public-ast-fallback"])
def test_annotated_async_decorated_method_retains_order_and_other_metadata(api):
    source = ("class Owner(Base):\n @decorate\n"
              " async def target(self, a: int, /, b: str, *values: bytes, c: bool, **options: object) -> tuple[int, str]:\n"
              "  pass\n")
    item = _extract(source, api)[0]
    assert item.signature == ("async def target(self, a: int, /, b: str, *values: bytes, c: bool, **options: object) -> tuple[int, str]")
    assert item.line_start == 3 and item.line_end == 4
    assert item.metadata.parameters == [("self", None), ("a", "int"), ("b", "str"),
                                        ("values", "bytes"), ("c", "bool"), ("options", "object")]
    assert item.metadata.class_name == "Owner"
    assert item.metadata.class_attributes == ["Base"]
    assert item.metadata.attributes == ["decorate"]
    assert item.metadata.return_type == "tuple[int, str]"


@pytest.mark.parametrize("api", ["direct", "public-ast-fallback"])
@pytest.mark.parametrize("header,signature,parameters", [
    ("", "", []),
    ("x, y=unresolved()", "x, y", [("x", None), ("y", None)]),
    ("x: int, y: str='text'", "x: int, y: str", [("x", "int"), ("y", "str")]),
])
def test_ordinary_argument_and_default_omission_contract_is_unchanged(api, header, signature, parameters):
    item = _extract(f"def target({header}): pass\n", api)[0]
    assert item.signature == f"def target({signature})"
    assert item.metadata.parameters == parameters


@pytest.mark.parametrize("api", ["direct", "public-ast-fallback"])
def test_syntax_error_keeps_real_regex_fallback_contract(api):
    items = _extract("def broken(:\n pass\ndef valid(value):\n pass\n", api)
    assert any(item.name == "valid" for item in items)


def test_nonpython_regex_neighbor_unchanged():
    items = extractors.GoExtractor().extract("sample.go", "package sample\nfunc Real() {}\n")
    assert [item.name for item in items] == ["Real"]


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
