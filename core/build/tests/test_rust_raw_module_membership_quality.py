"""Raw module identifiers denote semantic file names, via the original API."""
import hashlib
import os
from pathlib import Path

import pytest
from core.build import rust_modules as original

_PINS = ("ANALYSIS_RUST_RAW_MODULE_ROOT", "ANALYSIS_RUST_RAW_MODULE_SHA256")
_CARGO = '[package]\nname = "owned"\nversion = "0.1.0"\nedition = "2021"\n'
_LEAF = 'pub fn value() -> usize { 1 }\n'


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/build/rust_modules.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Rust raw-module pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(tmp_path, lib, files):
    root = tmp_path / "owned-crate"
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(_CARGO, encoding="utf-8")
    entries = {"src/lib.rs": lib, **files}
    for name, source in entries.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    reached = original.extract_rust_crate_modules(root)
    unchanged = {name: (root / name).read_text(encoding="utf-8") for name in entries}
    return root, reached, entries, unchanged


def test_raw_keyword_module_reaches_semantic_filename(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod r#type;\n", {
        "src/type.rs": _LEAF,
        "src/r#type.rs": "pub fn decoy() {}\n",
    })
    assert reached == frozenset({str((root / "src/lib.rs").resolve()),
                                 str((root / "src/type.rs").resolve())})
    assert unchanged == entries


@pytest.mark.parametrize("visibility", ["", "pub ", "pub(crate) "], ids=["private", "public", "restricted"])
def test_raw_module_visibility_keeps_the_same_file_identity(tmp_path, visibility):
    root, reached, entries, unchanged = _observe(tmp_path, visibility + "mod r#match;\n", {"src/match.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/match.rs"))
    assert unchanged == entries


def test_nonkeyword_raw_identifier_uses_plain_filename(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod r#worker;\n", {"src/worker.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/worker.rs"))
    assert unchanged == entries


def test_raw_module_directory_layout_uses_semantic_name(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod r#type;\n", {"src/type/mod.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/type/mod.rs"))
    assert unchanged == entries


def test_nested_raw_module_preserves_existing_parent_stem_rule(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod outer;\n", {
        "src/outer.rs": "mod r#type;\n",
        "src/outer/type.rs": _LEAF,
    })
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/outer.rs", "src/outer/type.rs"))
    assert unchanged == entries


def test_path_attribute_value_is_recovered_before_raw_name_resolution(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, '#[path = "chosen.rs"]\npub mod r#type;\n', {
        "src/chosen.rs": _LEAF, "src/type.rs": "pub fn decoy() {}\n",
    })
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/chosen.rs"))
    assert unchanged == entries


def test_plain_module_neighbor_remains_reachable(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod worker;\n", {"src/worker.rs": _LEAF})
    assert reached == frozenset(str((root / name).resolve()) for name in ("src/lib.rs", "src/worker.rs"))
    assert unchanged == entries


def test_noncode_raw_module_spelling_does_not_create_file_edge(tmp_path):
    source = '// mod r#type;\nconst NOTE: &str = "mod r#type;";\n'
    root, reached, entries, unchanged = _observe(tmp_path, source, {"src/type.rs": _LEAF})
    assert reached == frozenset({str((root / "src/lib.rs").resolve())})
    assert unchanged == entries


def test_inline_raw_module_does_not_create_external_file_edge(tmp_path):
    root, reached, entries, unchanged = _observe(tmp_path, "mod r#type { pub fn value() {} }\n", {"src/type.rs": _LEAF})
    assert reached == frozenset({str((root / "src/lib.rs").resolve())})
    assert unchanged == entries


def test_raw_path_attribute_cannot_escape_owned_crate(tmp_path):
    outside = tmp_path / "outside.rs"
    outside.write_text(_LEAF, encoding="utf-8")
    root, reached, entries, unchanged = _observe(tmp_path, '#[path = "../../outside.rs"]\nmod r#type;\n', {})
    assert reached == frozenset({str((root / "src/lib.rs").resolve())})
    assert str(outside.resolve()) not in reached
    assert unchanged == entries and outside.read_text(encoding="utf-8") == _LEAF


@pytest.mark.parametrize("name", ["crate", "self", "super", "Self", "_"], ids=["crate", "self", "super", "Self", "underscore"])
def test_unsupported_reserved_raw_forms_do_not_gain_file_edges(tmp_path, name):
    # Explicit unsupported lexical shapes; no claim that these compile.
    root, reached, entries, unchanged = _observe(tmp_path, "mod r#" + name + ";\n", {"src/" + name + ".rs": _LEAF})
    assert reached == frozenset({str((root / "src/lib.rs").resolve())})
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
    with pytest.raises(AssertionError, match="partial Rust raw-module"):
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
