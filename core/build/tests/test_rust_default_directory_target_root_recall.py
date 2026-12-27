"""Cargo default directory roots through the original source membership API."""
import hashlib
import os
from pathlib import Path

import pytest
from core.build import rust_modules as subject

SRC = Path(__file__).resolve().parents[3]
_CARGO = '[package]\nname="directory_roots"\nversion="0.1.0"\nedition="2021"\n'


def _origin(root=None, digest=None):
    assert Path(subject.__file__).resolve() == SRC / "core/build/rust_modules.py"
    if root is not None or digest is not None:
        assert root is not None and digest is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(subject.__file__).read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _source_origin():
    _origin(os.getenv("ANALYSIS_RUST_DIRECTORY_ROOT"), os.getenv("ANALYSIS_RUST_DIRECTORY_SHA"))


def _write(root, files):
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _paths(root, *names):
    return {str((root / name).resolve()) for name in names}


def test_directory_binary_root_and_its_module_are_members(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn library(){}\n",
                      "src/bin/tool/main.rs": "mod helper; fn main(){helper::run();}\n",
                      "src/bin/tool/helper.rs": "pub fn run(){}\n",
                      "src/bin/tool/orphan.rs": "pub fn decoy(){}\n"})
    result = subject.extract_rust_crate_modules(tmp_path)
    assert result is not None
    assert set(result) == _paths(tmp_path, "src/lib.rs", "src/bin/tool/main.rs", "src/bin/tool/helper.rs")


@pytest.mark.parametrize("directory", ["src/bin", "examples", "tests", "benches"],
                         ids=["binary", "example", "test", "bench"])
def test_all_default_directory_target_kinds_keep_root_relative_module_base(tmp_path, directory):
    main = directory + "/tool/main.rs"
    child = directory + "/tool/helper.rs"
    _write(tmp_path, {"Cargo.toml": _CARGO, main: "mod helper; fn main(){}\n",
                      child: "pub fn helper(){}\n",
                      directory + "/tool/main/helper.rs": "pub fn decoy(){}\n"})
    result = subject.extract_rust_crate_modules(tmp_path)
    assert result is not None
    assert set(result) == _paths(tmp_path, main, child)


def test_existing_flat_targets_and_build_script_are_preserved(tmp_path):
    names = ["src/lib.rs", "src/main.rs", "src/bin/one.rs", "examples/two.rs",
             "tests/three.rs", "benches/four.rs", "build.rs"]
    _write(tmp_path, {"Cargo.toml": _CARGO, **{name: "fn main(){}\n" for name in names}})
    result = subject.extract_rust_crate_modules(tmp_path)
    assert result is not None
    assert set(result) == _paths(tmp_path, *names)


def test_nested_directory_is_not_an_additional_default_target(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn library(){}\n",
                      "src/bin/outer/deeper/main.rs": "fn main(){}\n"})
    result = subject.extract_rust_crate_modules(tmp_path)
    assert result == frozenset(_paths(tmp_path, "src/lib.rs"))


def test_directory_without_main_does_not_create_a_root(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/bin/tool/helper.rs": "pub fn helper(){}\n"})
    assert subject.extract_rust_crate_modules(tmp_path) is None


def test_missing_cargo_remains_unknown(tmp_path):
    _write(tmp_path, {"src/bin/tool/main.rs": "fn main(){}\n"})
    assert subject.extract_rust_crate_modules(tmp_path) is None


def test_entry_cap_returns_unknown_instead_of_partial_membership(tmp_path, monkeypatch):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn library(){}\n",
                      **{"src/bin/target" + str(i) + "/main.rs": "fn main(){}\n" for i in range(3)}})
    monkeypatch.setattr(subject, "_MAX_DEFAULT_TARGET_ENTRIES", 2)
    assert subject.extract_rust_crate_modules(tmp_path) is None


def test_escaping_target_directory_is_not_admitted(tmp_path):
    root = tmp_path / "repo"
    outside = tmp_path / "owned_outside"
    _write(root, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn library(){}\n"})
    _write(outside, {"main.rs": "fn main(){}\n", "helper.rs": "pub fn helper(){}\n"})
    (root / "src/bin").mkdir()
    (root / "src/bin/tool").symlink_to(outside, target_is_directory=True)
    result = subject.extract_rust_crate_modules(root)
    assert result == frozenset(_paths(root, "src/lib.rs"))


def test_ordinary_origin():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_pins_refuse(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)


@pytest.mark.parametrize("name", [".hidden", "with.dot", "\u03bb"],
                         ids=["hidden", "dot", "non-ascii"])
def test_present_main_with_unproved_target_name_makes_membership_unknown(tmp_path, name):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn library(){}\n",
                      "src/bin/" + name + "/main.rs": "fn main(){}\n"})
    assert subject.extract_rust_crate_modules(tmp_path) is None


@pytest.mark.parametrize("name", [".hidden", "with.dot", "\u03bb"],
                         ids=["hidden", "dot", "non-ascii"])
def test_unproved_directory_without_main_does_not_invent_a_target(tmp_path, name):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn library(){}\n",
                      "src/bin/" + name + "/notes.txt": "owned inert data\n"})
    result = subject.extract_rust_crate_modules(tmp_path)
    assert result == frozenset(_paths(tmp_path, "src/lib.rs"))
