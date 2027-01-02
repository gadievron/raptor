"""Single-line Git configuration values in offline submodule inventories."""

from pathlib import Path

import pytest

from packages.sca.parsers.gitmodules import _parse_sections, parse


def _pin(root: Path, name: str, sha: str) -> None:
    directory = root / ".git" / "modules" / name
    directory.mkdir(parents=True)
    (directory / "HEAD").write_text(sha + "\n")


@pytest.mark.parametrize(("field", "expected"), [
    ('"vendor/a#b;c" ; note', "vendor/a#b;c"),
    ('vendor/"two words" # note', "vendor/two words"),
    ('"  spaced  "', "  spaced  "),
    ('vendor/plain;note', "vendor/plain"),
    ('a  ""  ', "a  "),
    ('""  a ', "a"),
    (r'"a\tb\nc\bd\"e\\f"', 'a\tb\nc\bd"e\\f'),
])
def test_config_path_values(field, expected):
    [(_, fields)] = _parse_sections(f'[submodule "lib"]\npath = {field}\n')
    assert fields["path"] == expected


def test_quoted_submodule_identity_and_provenance(tmp_path):
    p = tmp_path / ".gitmodules"
    p.write_text(
        '[submodule "lib"]\n'
        'path = " vendor/#lib; " # local path\n'
        'url = "https://github.com/madler/zlib.git" ; upstream\n',
    )
    _pin(tmp_path, "lib", "a" * 40)
    [dep] = parse(p)
    assert dep.name == "madler/zlib"
    assert dep.ecosystem == "GitHub"
    assert dep.version == "a" * 40
    assert dep.declared_in == p
    assert dep.source_extra == {
        "path": " vendor/#lib; ",
        "url": "https://github.com/madler/zlib.git",
        "submodule_name": "lib",
    }


@pytest.mark.parametrize("bad_path", ['"unfinished', r'bad\q', '# missing', '""', ' ', ''])
def test_invalid_or_empty_path_does_not_reuse_prior_value(tmp_path, bad_path):
    p = tmp_path / ".gitmodules"
    p.write_text(
        '[submodule "lib"]\npath = previous\n'
        f'path ={bad_path}\nurl = https://github.com/madler/zlib.git\n'
        '[submodule "other"]\npath = other\nurl = https://github.com/team/other.git\n',
    )
    _pin(tmp_path, "other", "b" * 40)
    [dep] = parse(p)
    assert dep.name == "team/other"
