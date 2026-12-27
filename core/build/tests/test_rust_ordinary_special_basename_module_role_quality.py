"""Ordinary modules named lib/main retain file role, not crate-root role."""
from pathlib import Path

import pytest

from core.build.rust_modules import extract_rust_crate_modules

_CARGO = '[package]\nname="role_quality"\nversion="0.1.0"\nedition="2021"\n'


def _write(root, files):
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _relative(root):
    result = extract_rust_crate_modules(root)
    assert result is not None, "owned recognizable crate layout must not become unknown"
    return {Path(path).relative_to(root.resolve()).as_posix() for path in result}


def _ordinary(root, filename):
    stem = Path(filename).stem
    expected = "src/wrapper/" + stem + "/child.rs"
    decoy = "src/wrapper/child.rs"
    _write(root, {"Cargo.toml": _CARGO, "src/lib.rs": "mod wrapper;\n",
                  "src/wrapper.rs": "mod " + stem + ";\n",
                  "src/wrapper/" + filename: "mod child;\n",
                  expected: "pub fn expected() {}\n", decoy: "pub fn decoy() {}\n"})
    return _relative(root), expected, decoy


def test_ordinary_lib_module_keeps_real_child_not_sibling_decoy(tmp_path):
    actual, expected, decoy = _ordinary(tmp_path, "lib.rs")
    assert {"src/lib.rs", "src/wrapper.rs", "src/wrapper/lib.rs"} <= actual
    assert expected == "src/wrapper/lib/child.rs" and decoy == "src/wrapper/child.rs"
    assert expected in actual
    assert decoy not in actual
    assert actual == {"src/lib.rs", "src/wrapper.rs", "src/wrapper/lib.rs", expected}


@pytest.mark.parametrize("filename", ["main.rs", "worker.rs"], ids=["ordinary-main", "ordinary-other"])
def test_ordinary_module_filename_uses_its_stem(tmp_path, filename):
    actual, expected, decoy = _ordinary(tmp_path, filename)
    assert actual == {"src/lib.rs", "src/wrapper.rs", "src/wrapper/" + filename, expected}
    assert decoy not in actual


@pytest.mark.parametrize("filename", ["lib.rs", "main.rs"], ids=["library-root", "binary-root"])
def test_actual_default_root_retains_parent_directory_base(tmp_path, filename):
    root_file = "src/" + filename
    decoy = "src/" + Path(filename).stem + "/child.rs"
    _write(tmp_path, {"Cargo.toml": _CARGO, root_file: "mod child;\nfn main() {}\n",
                      "src/child.rs": "pub fn real() {}\n", decoy: "pub fn decoy() {}\n"})
    actual = _relative(tmp_path)
    assert actual == {root_file, "src/child.rs"}
    assert decoy not in actual


def test_ordinary_mod_rs_retains_parent_directory_base(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "mod wrapper;\n",
                      "src/wrapper/mod.rs": "mod child;\n",
                      "src/wrapper/child.rs": "pub fn real() {}\n",
                      "src/wrapper/mod/child.rs": "pub fn decoy() {}\n"})
    assert _relative(tmp_path) == {"src/lib.rs", "src/wrapper/mod.rs", "src/wrapper/child.rs"}


@pytest.mark.parametrize("root_file", ["src/bin/tool.rs", "examples/demo.rs", "tests/spec.rs", "benches/bench.rs"],
                         ids=["custom-bin", "custom-example", "custom-test", "custom-bench"])
def test_custom_named_default_roots_keep_explicit_root_role(tmp_path, root_file):
    directory = Path(root_file).parent
    expected = (directory / "children/mod.rs").as_posix()
    decoy = (Path(root_file).with_suffix("") / "children/mod.rs").as_posix()
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "pub fn anchor() {}\n",
                      root_file: "mod children;\nfn main() {}\n",
                      expected: "pub fn real() {}\n", decoy: "pub fn decoy() {}\n"})
    assert _relative(tmp_path) == {"src/lib.rs", root_file, expected}


def test_same_lib_file_reached_with_both_roles_retains_both_children(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "mod bin;\n",
                      "src/bin.rs": "mod lib;\n", "src/bin/lib.rs": "mod children;\nfn main() {}\n",
                      "src/bin/children/mod.rs": "pub fn root_child() {}\n",
                      "src/bin/lib/children/mod.rs": "pub fn module_child() {}\n"})
    assert _relative(tmp_path) == {"src/lib.rs", "src/bin.rs", "src/bin/lib.rs",
                                   "src/bin/children/mod.rs", "src/bin/lib/children/mod.rs"}


def test_inline_owner_unknown_policy_is_preserved(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "mod wrapper { mod child; }\n",
                      "src/child.rs": "pub fn decoy() {}\n"})
    assert extract_rust_crate_modules(tmp_path) is None


def test_missing_cargo_remains_unknown(tmp_path):
    _write(tmp_path, {"src/lib.rs": "pub fn anchor() {}\n"})
    assert extract_rust_crate_modules(tmp_path) is None


def test_no_recognizable_root_remains_unknown(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/ordinary.rs": "pub fn orphan() {}\n"})
    assert extract_rust_crate_modules(tmp_path) is None
