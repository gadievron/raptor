"""An unrepresented inline owner must not produce a definite file-membership set."""
import hashlib
import os
from pathlib import Path

import pytest
from core.build import rust_modules as original

_PINS = ("ANALYSIS_RUST_INLINE_ROOT", "ANALYSIS_RUST_INLINE_SHA256")
_CARGO = '[package]\nname="owned"\nversion="0.1.0"\nedition="2021"\n'


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/build/rust_modules.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Rust inline-module pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_origin():
    _origin()


def _crate(tmp_path, text, files=None):
    root = tmp_path / "owned"
    entries = {"Cargo.toml": _CARGO, "src/lib.rs": text, **(files or {})}
    for name, content in entries.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    reached = original.extract_rust_crate_modules(root)
    assert {name: (root / name).read_text(encoding="utf-8") for name in entries} == entries
    return root, reached


def test_inline_owner_cannot_borrow_a_root_level_decoy(tmp_path):
    _, reached = _crate(tmp_path, "mod inner { mod leaf; }\n", {
        "src/inner/leaf.rs": "pub fn actual() {}\n",
        "src/leaf.rs": "pub fn unrelated() {}\n",
    })
    assert reached is None


@pytest.mark.parametrize("header", ["mod inner", "pub mod inner", "pub(crate) mod inner", "mod r#type"])
def test_inline_file_declaration_is_unknown_for_each_visible_owner(tmp_path, header):
    _, reached = _crate(tmp_path, header + " { mod leaf; }\n", {
        "src/inner/leaf.rs": "pub fn actual() {}\n",
        "src/type/leaf.rs": "pub fn actual() {}\n",
        "src/leaf.rs": "pub fn unrelated() {}\n",
    })
    assert reached is None


def test_deep_inline_owner_does_not_flatten_to_the_physical_file(tmp_path):
    _, reached = _crate(tmp_path, "mod one { mod two { mod leaf; } }\n", {
        "src/one/two/leaf.rs": "pub fn actual() {}\n", "src/leaf.rs": "pub fn unrelated() {}\n",
    })
    assert reached is None


def test_external_parent_with_inline_child_is_also_unknown(tmp_path):
    _, reached = _crate(tmp_path, "mod outer;\n", {
        "src/outer.rs": "mod inner { mod leaf; }\n",
        "src/outer/inner/leaf.rs": "pub fn actual() {}\n",
        "src/outer/leaf.rs": "pub fn unrelated() {}\n",
    })
    assert reached is None


def test_path_attribute_inside_inline_owner_is_not_guessed(tmp_path):
    _, reached = _crate(tmp_path, 'mod inner { #[path = "chosen.rs"] mod leaf; }\n', {
        "src/inner/chosen.rs": "pub fn actual() {}\n", "src/chosen.rs": "pub fn unrelated() {}\n",
    })
    assert reached is None


def test_inline_body_without_file_declaration_keeps_top_level_neighbor(tmp_path):
    root, reached = _crate(tmp_path, "mod inner { pub fn value() {} }\nmod real;\n", {"src/real.rs": "pub fn actual() {}\n"})
    assert reached == frozenset(str((root / p).resolve()) for p in ("src/lib.rs", "src/real.rs"))


def test_function_braces_before_top_level_module_keep_ordinary_membership(tmp_path):
    root, reached = _crate(tmp_path, "pub fn value() { if true {} }\nmod real;\n", {"src/real.rs": "pub fn actual() {}\n"})
    assert reached == frozenset(str((root / p).resolve()) for p in ("src/lib.rs", "src/real.rs"))


@pytest.mark.parametrize("noncode", ['// mod inner { mod leaf; }\n', '/* mod inner { mod leaf; } */\n', 'pub const TEXT: &str = "mod inner { mod leaf; }";\n'])
def test_noncode_inline_spelling_does_not_invalidate_real_module(tmp_path, noncode):
    root, reached = _crate(tmp_path, noncode + "mod real;\n", {"src/real.rs": "pub fn actual() {}\n"})
    assert reached == frozenset(str((root / p).resolve()) for p in ("src/lib.rs", "src/real.rs"))


def test_plain_raw_name_neighbor_keeps_semantic_file_name(tmp_path):
    root, reached = _crate(tmp_path, "mod r#type;\n", {"src/type.rs": "pub fn actual() {}\n"})
    assert reached == frozenset(str((root / p).resolve()) for p in ("src/lib.rs", "src/type.rs"))


def test_literal_leaf_include_neighbor_remains_known(tmp_path):
    root, reached = _crate(tmp_path, 'include!("leaf.rs");\n', {"src/leaf.rs": "pub fn actual() {}\n"})
    assert reached == frozenset(str((root / p).resolve()) for p in ("src/lib.rs", "src/leaf.rs"))
