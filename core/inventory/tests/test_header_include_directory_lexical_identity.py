"""Equivalent non-root include directory spellings select the same owned headers."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import header_api as module

SRC = Path(__file__).resolve().parents[3]
PUBLIC = frozenset({"public_fn", "nested_fn"})
ALL = PUBLIC | {"root_fn", "other_fn", "dot_fn"}


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/header_api.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_HEADER_SCOPE_ROOT"), os.getenv("ANALYSIS_HEADER_SCOPE_SHA"))


def _headers(root):
    headers = {"root.h": "root_fn", "public/api.h": "public_fn",
               "public/nested/api.h": "nested_fn", "publicly/api.h": "other_fn",
               "public./api.h": "dot_fn", "private/hidden.h": "hidden_fn"}
    for relative, name in headers.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("int " + name + "(void);\n", encoding="utf-8")


def _observe(tmp_path, scopes):
    _headers(tmp_path)
    canonical = module.scan_public_api(str(tmp_path), include_dirs=["public"])
    aliased = module.scan_public_api(str(tmp_path), include_dirs=scopes)
    default = module.scan_public_api(str(tmp_path))
    return canonical, aliased, default


def test_trailing_separator_keeps_same_public_header_members(tmp_path):
    canonical, aliased, default = _observe(tmp_path, ["public/"])
    assert canonical == PUBLIC
    assert aliased == canonical
    assert default == ALL


@pytest.mark.parametrize("directory", ["public/", "./public", "public/.", "public///"],
                         ids=["trailing", "leading-dot", "trailing-dot", "repeated-separator"])
def test_nonroot_lexical_aliases_keep_exact_source_member_set(tmp_path, directory):
    canonical, aliased, default = _observe(tmp_path, [directory])
    assert canonical == aliased == PUBLIC
    assert default == ALL


def test_distinct_components_do_not_gain_sibling_headers(tmp_path):
    canonical, aliased, default = _observe(tmp_path, ["pub"])
    assert canonical == PUBLIC
    assert aliased == frozenset()
    assert default == ALL


def test_literal_directory_dot_is_not_stripped_from_a_real_name(tmp_path):
    canonical, aliased, _ = _observe(tmp_path, ["public./"])
    assert canonical == PUBLIC
    assert aliased == frozenset({"dot_fn"})


@pytest.mark.parametrize("directory", ["/public", "../public", "public/../public", "", "bad\0scope"],
                         ids=["absolute", "parent-escape", "parent-component", "empty", "invalid-nul"])
def test_unknown_or_external_directory_forms_cannot_admit_headers(tmp_path, directory):
    canonical, aliased, _ = _observe(tmp_path, [directory])
    assert canonical == PUBLIC
    assert aliased == frozenset()


def test_explicit_empty_scope_remains_empty(tmp_path):
    canonical, aliased, _ = _observe(tmp_path, [])
    assert canonical == PUBLIC
    assert aliased == frozenset()


def test_input_directory_list_is_not_mutated(tmp_path):
    scopes = ["./public/.", "publicly/"]
    saved = list(scopes)
    canonical, aliased, _ = _observe(tmp_path, scopes)
    assert scopes == saved
    assert canonical == PUBLIC
    assert aliased == PUBLIC | {"other_fn"}


def test_existing_literal_root_marker_policy_is_not_expanded(tmp_path):
    _, literal, default = _observe(tmp_path, ["."])
    spelled = module.scan_public_api(str(tmp_path), include_dirs=["./"])
    assert literal == frozenset({"root_fn"})
    assert spelled == frozenset()
    assert default == ALL


def test_excluded_public_policy_remains_excluded(tmp_path):
    canonical, aliased, default = _observe(tmp_path, ["private/"])
    assert canonical == PUBLIC
    assert aliased == frozenset()
    assert "hidden_fn" not in default


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)
