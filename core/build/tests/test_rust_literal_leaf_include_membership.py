"""Direct Rust include! leaf membership through original filesystem API."""
import hashlib
import os
from pathlib import Path

import pytest
from core.build import rust_modules as original

_PINS = ("ANALYSIS_RUST_LEAF_INCLUDE_ROOT", "ANALYSIS_RUST_LEAF_INCLUDE_SHA256")
_CARGO = '[package]\nname="owned"\nversion="0.1.0"\nedition="2021"\n'
_LEAF = 'pub fn included() -> usize { 1 }\n'


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/build/rust_modules.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Rust leaf-include pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(tmp_path, source, extras, root_name="lib.rs"):
    root = tmp_path / "owned-crate"
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(_CARGO, encoding="utf-8")
    entries = {"src/" + root_name: source, **extras}
    for name, text in entries.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    reached = original.extract_rust_crate_modules(root)
    unchanged = {name: (root / name).read_text(encoding="utf-8") for name in entries}
    return root, reached, entries, unchanged


def test_literal_leaf_include_is_a_real_source_member(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, 'include!("leaf.rs");\n', {"src/leaf.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/leaf.rs"))
    assert unchanged == entries


@pytest.mark.parametrize("source", ['include! ( "leaf.rs" ) ;\n', '\ninclude!(\n"leaf.rs"\n);\n'], ids=["spaces", "physical-newlines"])
def test_simple_literal_token_layout_preserves_same_member(tmp_path, source):
    root, reached, entries, unchanged = _observe(tmp_path, source, {"src/leaf.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/leaf.rs"))
    assert unchanged == entries


def test_include_path_uses_containing_directory_not_root_filename_stem(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, 'include!("leaf.rs");\nfn main() {}\n', {"src/leaf.rs": _LEAF}, root_name="main.rs")
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/main.rs", "src/leaf.rs"))
    assert unchanged == entries


def test_distinct_closed_leaf_files_are_members_without_body_execution(tmp_path):
    source = 'include!("a.rs");\ninclude!("b.rs");\n'
    root, reached, entries, unchanged = _observe(tmp_path, source, {
        "src/a.rs": "pub fn alpha() {}\n", "src/b.rs": "pub fn beta() {}\n",
    })
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/a.rs", "src/b.rs"))
    assert unchanged == entries


def test_noncode_include_spelling_does_not_change_ordinary_module_tree(tmp_path):
    source = '// include!("fake.rs");\nconst NOTE: &str = "include!(fake.rs)";\nmod real;\n'
    root, reached, entries, unchanged = _observe(tmp_path, source, {"src/real.rs": _LEAF, "src/fake.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/real.rs"))
    assert unchanged == entries


@pytest.mark.parametrize("leaf", ['mod child;\n', 'include!("nested.rs");\n'], ids=["module-declaration", "nested-include"])
def test_inserted_owner_context_is_unknown_instead_of_module_stem_guess(tmp_path, leaf):
    root, reached, entries, unchanged = _observe(tmp_path, 'include!("leaf.rs");\n', {
        "src/leaf.rs": leaf, "src/child.rs": _LEAF, "src/leaf/child.rs": _LEAF, "src/nested.rs": _LEAF,
    })
    assert reached is None
    assert unchanged == entries


@pytest.mark.parametrize("source", [
    'include!(concat!("leaf", ".rs"));\n',
    'include!(r#"leaf.rs"#);\n',
    'include!("le\\x61f.rs");\n',
    'fn caller() { include!("leaf.rs"); }\n',
    'mod other;\ninclude!("leaf.rs");\n',
    '#[cfg(any())]\ninclude!("leaf.rs");\n',
    'macro_rules! include { ($name:literal) => { fn local() {} }; }\ninclude!("leaf.rs");\n',
], ids=["computed", "raw-string", "escaped-string", "function-owner", "mixed-module-owner", "attribute-context", "source-macro-shadow"])
def test_unproved_arguments_or_namespace_keep_membership_unknown(tmp_path, source):
    root, reached, entries, unchanged = _observe(tmp_path, source, {"src/leaf.rs": _LEAF, "src/other.rs": ""})
    assert reached is None
    assert unchanged == entries


def test_unproved_nonroot_include_owner_keeps_membership_unknown(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod outer;\n", {
        "src/outer.rs": 'include!("leaf.rs");\n', "src/leaf.rs": _LEAF,
    })
    assert reached is None
    assert unchanged == entries


def test_escape_is_unknown_and_never_added_as_source_member(tmp_path):
    outside = tmp_path / "outside.rs"
    outside.write_text(_LEAF, encoding="utf-8")
    root, reached, entries, unchanged = _observe(tmp_path, 'include!("../../outside.rs");\n', {})
    assert reached is None
    assert outside.read_text(encoding="utf-8") == _LEAF and unchanged == entries


def test_incomplete_root_prefix_cannot_prove_namespace_for_include(tmp_path, monkeypatch):
    monkeypatch.setattr(original, "_MAX_RS_BYTES", 128)
    source = 'include!("leaf.rs");\n' + '// pad\n' * 40 + 'macro_rules! later { () => {} }\n'
    root, reached, entries, unchanged = _observe(tmp_path, source, {"src/leaf.rs": _LEAF})
    assert reached is None
    assert unchanged == entries


def test_incomplete_leaf_prefix_cannot_prove_no_later_module_declaration(tmp_path, monkeypatch):
    monkeypatch.setattr(original, "_MAX_RS_BYTES", 128)
    leaf = _LEAF + '// pad\n' * 40 + 'mod child;\n'
    root, reached, entries, unchanged = _observe(tmp_path, 'include!("leaf.rs");\n', {"src/leaf.rs": leaf, "src/leaf/child.rs": _LEAF})
    assert reached is None
    assert unchanged == entries


def test_included_files_obey_existing_reachable_member_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(original, "_MAX_REACHABLE_FILES", 2)
    root, reached, entries, unchanged = _observe(tmp_path, 'include!("a.rs");\ninclude!("b.rs");\n', {"src/a.rs": "pub fn alpha() {}\n", "src/b.rs": "pub fn beta() {}\n"})
    assert reached is None
    assert unchanged == entries


def test_ordinary_environment_needs_no_optional_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")], ids=["root-only", "sha-only", "empty-root", "empty-sha"])
def test_partial_optional_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial Rust leaf-include"):
        _origin()


def test_complete_actual_pins_are_accepted(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest())
    _origin()


def test_complete_wrong_sha_refuses(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()


@pytest.mark.parametrize("layout", [" ", "/* owned gap */", "\n"], ids=["space", "comment", "newline"])
def test_qualified_macro_path_cannot_borrow_builtin_include_authority(tmp_path, layout):
    # This dependency's exported macro ignores its argument: leaf.rs exists
    # but is not inserted into the caller by the qualified invocation.
    source = 'custom::' + layout + 'include!("leaf.rs");\n'
    extras = {
        "Cargo.toml": _CARGO + '[dependencies]\ncustom = { path = "custom" }\n',
        "custom/Cargo.toml": '[package]\nname="custom"\nversion="0.1.0"\nedition="2021"\n',
        "custom/src/lib.rs": '#[macro_export]\nmacro_rules! include { ($name:literal) => {}; }\n',
        "src/leaf.rs": _LEAF,
    }
    root, reached, entries, unchanged = _observe(tmp_path, source, extras)
    assert reached is None
    assert unchanged == entries
