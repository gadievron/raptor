"""Explicit default crate roots keep their role when resolving child modules."""

import hashlib
import os
from pathlib import Path

import pytest

from core.build import rust_modules

_CARGO = '[package]\nname = "root_role"\nversion = "0.1.0"\nedition = "2021"\n'
_PINS = ("ANALYSIS_RUST_ROOT_ROLE_ROOT", "ANALYSIS_RUST_ROOT_ROLE_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(rust_modules.__file__).resolve()
    assert actual == root / "core/build/rust_modules.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Rust root-role diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_source():
    _origin()


def _write(root, files):
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _paths(root, *relative):
    return frozenset(str((root / name).resolve()) for name in relative)


def _root_case(root, root_file):
    directory = Path(root_file).parent
    helper = str(directory / "helpers" / "mod.rs")
    decoy = str(Path(root_file).with_suffix("") / "helpers.rs")
    _write(root, {
        "Cargo.toml": _CARGO,
        "src/lib.rs": "pub fn anchor() {}\n",
        root_file: "mod helpers;\nfn main() { helpers::work(); }\n",
        helper: "pub fn work() {}\n",
        decoy: "pub fn orphan() {}\n",
    })
    result = rust_modules.extract_rust_crate_modules(root)
    return result, helper, decoy


def test_binary_crate_root_retains_real_child_and_rejects_stem_directory_decoy(tmp_path):
    result, helper, decoy = _root_case(tmp_path, "src/bin/tool.rs")
    assert result == _paths(tmp_path, "src/lib.rs", "src/bin/tool.rs", helper)
    assert str((tmp_path / decoy).resolve()) not in result


@pytest.mark.parametrize("root_file", [
    "examples/demo.rs", "tests/integration.rs", "benches/speed.rs", "build.rs",
])
def test_other_explicit_default_roots_share_the_same_directory_rule(tmp_path, root_file):
    result, helper, decoy = _root_case(tmp_path, root_file)
    assert result == _paths(tmp_path, "src/lib.rs", root_file, helper)
    assert str((tmp_path / decoy).resolve()) not in result


def test_one_file_used_as_root_and_ordinary_module_keeps_both_roles(tmp_path):
    _write(tmp_path, {
        "Cargo.toml": _CARGO,
        "src/lib.rs": "pub mod bin;\n",
        "src/bin.rs": "pub mod tool;\n",
        "src/bin/tool.rs": "mod helpers;\nfn main() { helpers::work(); }\n",
        "src/bin/helpers/mod.rs": "pub fn work() {}\n",
        "src/bin/tool/helpers.rs": "pub fn work() {}\n",
    })
    result = rust_modules.extract_rust_crate_modules(tmp_path)
    assert result == _paths(tmp_path, "src/lib.rs", "src/bin.rs", "src/bin/tool.rs",
                            "src/bin/helpers/mod.rs", "src/bin/tool/helpers.rs")


def test_ordinary_file_module_still_uses_its_stem_directory(tmp_path):
    _write(tmp_path, {
        "Cargo.toml": _CARGO,
        "src/lib.rs": "mod outer;\n",
        "src/outer.rs": "mod helpers;\npub fn work() { helpers::work(); }\n",
        "src/outer/helpers.rs": "pub fn work() {}\n",
        "src/helpers.rs": "pub fn orphan() {}\n",
    })
    result = rust_modules.extract_rust_crate_modules(tmp_path)
    assert result == _paths(tmp_path, "src/lib.rs", "src/outer.rs", "src/outer/helpers.rs")


def test_existing_path_attribute_override_keeps_its_own_base(tmp_path):
    _write(tmp_path, {
        "Cargo.toml": _CARGO,
        "src/lib.rs": "pub fn anchor() {}\n",
        "src/bin/tool.rs": '#[path = "override/custom.rs"]\nmod helpers;\nfn main() { helpers::work(); }\n',
        "src/bin/override/custom.rs": "pub fn work() {}\n",
        "src/bin/helpers/mod.rs": "pub fn orphan() {}\n",
    })
    result = rust_modules.extract_rust_crate_modules(tmp_path)
    assert result == _paths(tmp_path, "src/lib.rs", "src/bin/tool.rs", "src/bin/override/custom.rs")


def test_missing_cargo_stays_unknown(tmp_path):
    _write(tmp_path, {"src/bin/tool.rs": "fn main() {}\n"})
    assert rust_modules.extract_rust_crate_modules(tmp_path) is None


def test_no_recognized_default_root_stays_unknown(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/unclaimed.rs": "pub fn orphan() {}\n"})
    assert rust_modules.extract_rust_crate_modules(tmp_path) is None


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for name, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    with pytest.raises(AssertionError, match="partial Rust root-role"):
        _origin()
