"""Function-type names are not callable public-header functions."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import core.inventory.header_api as header_module
from core.inventory.header_api import scan_public_api

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, source_sha=None):
    assert Path(header_module.__file__).resolve() == SRC / "core/inventory/header_api.py"
    if root is not None or source_sha is not None:
        assert root is not None and source_sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(header_module.__file__).read_bytes()).hexdigest() == source_sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_HEADER_TYPEDEF_ROOT"), os.getenv("ANALYSIS_HEADER_TYPEDEF_SHA"))


def _scan(tmp_path, source):
    (tmp_path / "api.h").write_text(source, encoding="utf-8")
    result = scan_public_api(str(tmp_path))
    scoped = scan_public_api(str(tmp_path), include_dirs=["."])
    assert isinstance(result, frozenset)
    assert result == scoped
    return result


def test_function_type_alias_is_not_a_callable_public_declaration(tmp_path):
    source = "typedef void Callback(int);\nint public_fn(int);\n"
    result = _scan(tmp_path, source)
    assert "public_fn" in result
    assert "Callback" not in result
    assert result == frozenset({"public_fn"})


@pytest.mark.parametrize("declaration", [
    "typedef void Callback(int);",
    "typedef\nvoid\nCallback(int);",
    "typedef const int Callback(int);",
    "const typedef int Callback(int);",
    "__attribute__((deprecated)) typedef void Callback(int);",
], ids=["plain", "physical-lines", "qualified-return", "storage-after-qualifier", "attribute-prefix"])
def test_complete_function_typedef_is_refused_without_losing_next_declaration(tmp_path, declaration):
    result = _scan(tmp_path, declaration + " int public_fn(void);\n")
    assert result == frozenset({"public_fn"})


@pytest.mark.parametrize("declaration", [
    "int public_fn(int);",
    "XMLPUBFUN int public_fn(int);",
    "extern int public_fn(int);",
    '__attribute__((deprecated("typedef"))) int public_fn(int);',
    "typedef int Value; Value public_fn(int);",
    "int typedef_like(void); int public_fn(int);",
], ids=["ordinary", "macro-qualified", "external", "attribute-string", "nonfunction-type-neighbor", "identifier-substring"])
def test_real_declarations_keep_their_legacy_admission(tmp_path, declaration):
    result = _scan(tmp_path, declaration + "\n")
    expected = {"public_fn", "typedef_like"} if "typedef_like" in declaration else {"public_fn"}
    assert result == frozenset(expected)


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_origin_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)


def test_two_real_prototypes_share_the_statement_boundary(tmp_path):
    result = _scan(tmp_path, "int first_fn(void); int second_fn(void);\n")
    assert "first_fn" in result
    assert "second_fn" in result
    assert result == frozenset({"first_fn", "second_fn"})
