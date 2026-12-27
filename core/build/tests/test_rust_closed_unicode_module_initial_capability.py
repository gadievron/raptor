"""One closed Unicode-initial Rust module-name source-API capability."""
from pathlib import Path

import pytest

from core.build.rust_modules import extract_rust_crate_modules

_CARGO = '[package]\nname="closed_names"\nversion="0.1.0"\nedition="2021"\n'


def _write(root, files):
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _relative(root):
    result = extract_rust_crate_modules(root)
    assert result is not None, "owned recognizable simple crate must not become unknown"
    return {Path(path).relative_to(root.resolve()).as_posix() for path in result}


def _leaf(root, spelling, filename=None):
    name = spelling[2:] if spelling.startswith("r#") else spelling
    filename = filename or name
    _write(root, {"Cargo.toml": _CARGO, "src/lib.rs": "mod " + spelling + ";\n",
                  "src/" + filename + ".rs": "pub fn owned() {}\n"})
    return _relative(root), "src/" + filename + ".rs"


def test_original_module_api_retains_closed_greek_initial_child(tmp_path):
    actual, expected = _leaf(tmp_path, "β")
    assert expected == "src/β.rs" and "src/lib.rs" in actual
    assert (tmp_path / expected).is_file()
    assert expected in actual
    assert actual == {"src/lib.rs", expected}


@pytest.mark.parametrize("name", [
    "é", "Å", "ø", "ß", "ÿ", "Α", "Ρ", "Σ", "Ω", "α", "ς", "ω",
    "é_child2", "δé2", "β_2", "r#é", "r#β",
], ids=["latin-accent", "latin-ring", "latin-stroke", "latin-sharp", "latin-y",
        "greek-alpha-upper", "greek-rho", "greek-sigma", "greek-omega-upper",
        "greek-alpha", "greek-final-sigma", "greek-omega", "ascii-continuation",
        "closed-mixed", "underscore-digit", "raw-latin", "raw-greek"])
def test_closed_stable_name_family_uses_exact_filename(tmp_path, name):
    actual, expected = _leaf(tmp_path, name)
    assert actual == {"src/lib.rs", expected}


@pytest.mark.parametrize("spelling, decoys", [
    ("中", ["中"]), ("Ж", ["Ж"]), ("ά", ["ά"]),
    ("β中", ["β中", "β"]), ("β١", ["β١", "β"]), ("β²", ["β²", "β"]),
    ("e\u0301", ["e\u0301", "é", "e"]),
    ("Å\u0301", ["Å\u0301", "Ǻ", "Å"]),
    ("Å", ["Å", "Å"]), ("K", ["K", "K"]),
], ids=["outside-cjk", "outside-cyrillic", "outside-accented-greek", "no-cjk-suffix-prefix",
        "no-arabic-digit-prefix", "no-superscript-prefix", "no-combining-normalize",
        "no-latin-compose", "no-angstrom-rewrite", "no-kelvin-rewrite"])
def test_unsupported_nonmatches_keep_legacy_undercoverage_without_guessed_files(tmp_path, spelling, decoys):
    files = {"Cargo.toml": _CARGO, "src/lib.rs": "mod " + spelling + ";\n"}
    files.update({"src/" + name + ".rs": "pub fn outside_new_subset() {}\n" for name in decoys})
    _write(tmp_path, files)
    # This is unchanged heuristic behavior OUTSIDE positive qualification,
    # not proof that the target Rust compiler would exclude these files.
    actual = _relative(tmp_path)
    assert "src/lib.rs" in actual
    assert all("src/" + name + ".rs" not in actual for name in decoys)


def test_new_unicode_byte_budget_precedes_file_resolution(tmp_path):
    accepted = "β" + "a" * 238
    assert len(accepted.encode("utf-8")) == 240
    actual, expected = _leaf(tmp_path, accepted)
    assert actual == {"src/lib.rs", expected}


def test_recognized_unicode_candidate_over_budget_is_unknown(tmp_path):
    name = "β" + "a" * 239
    assert len(name.encode("utf-8")) == 241
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "mod " + name + ";\n"})
    assert extract_rust_crate_modules(tmp_path) is None


@pytest.mark.parametrize("name", ["plain", "r#type", "aβ", "_é"],
                         ids=["ascii", "raw-keyword", "legacy-unicode-continuation", "legacy-underscore"])
def test_existing_ascii_initial_branch_is_preserved(tmp_path, name):
    actual, expected = _leaf(tmp_path, name)
    assert actual == {"src/lib.rs", expected}


def test_unicode_ordinary_file_keeps_qualified_parent_role_rule(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "mod wrapper;\n",
                      "src/wrapper.rs": "mod β;\n", "src/wrapper/β.rs": "mod child;\n",
                      "src/wrapper/β/child.rs": "pub fn owned() {}\n",
                      "src/wrapper/child.rs": "pub fn decoy() {}\n"})
    assert _relative(tmp_path) == {"src/lib.rs", "src/wrapper.rs", "src/wrapper/β.rs", "src/wrapper/β/child.rs"}


def test_existing_path_attribute_override_stays_literal(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": '#[path="chosen.rs"]\nmod β;\n',
                      "src/chosen.rs": "pub fn owned() {}\n", "src/β.rs": "pub fn decoy() {}\n"})
    assert _relative(tmp_path) == {"src/lib.rs", "src/chosen.rs"}


def test_noncode_unicode_spelling_does_not_create_edge(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": '// mod β;\nconst TEXT: &str = "mod β;";\nmod é;\n',
                      "src/é.rs": "pub fn owned() {}\n", "src/β.rs": "pub fn decoy() {}\n"})
    assert _relative(tmp_path) == {"src/lib.rs", "src/é.rs"}


def test_inline_owner_unknown_remains_unknown(tmp_path):
    _write(tmp_path, {"Cargo.toml": _CARGO, "src/lib.rs": "mod wrapper { mod β; }\n",
                      "src/β.rs": "pub fn decoy() {}\n"})
    assert extract_rust_crate_modules(tmp_path) is None
