"""Tests for the poetry.lock parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.sca.models import Confidence, PinStyle
from packages.sca.parsers.poetry_lock import parse


def _write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "poetry.lock"
    p.write_text(body, encoding="utf-8")
    return p


def test_basic_packages_legacy_category(tmp_path: Path) -> None:
    body = """\
[[package]]
name = "django"
version = "4.2.7"
category = "main"
optional = false

[[package]]
name = "pytest"
version = "7.4.0"
category = "dev"
optional = false
"""
    deps = {(d.name, d.scope): d for d in parse(_write(tmp_path, body))}
    assert deps[("django", "main")].pin_style is PinStyle.EXACT
    assert deps[("django", "main")].version == "4.2.7"
    assert deps[("django", "main")].is_lockfile is True
    assert deps[("pytest", "dev")].version == "7.4.0"


def test_modern_lockfile_no_category(tmp_path: Path) -> None:
    body = """\
[[package]]
name = "rich"
version = "13.7.0"
optional = false
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].scope == "main"
    assert deps[0].pin_style is PinStyle.EXACT


@pytest.mark.parametrize(
    ("metadata", "expected_scope"),
    [
        ('groups = ["dev"]', "dev"),
        ('groups = ["docs", "test"]', "dev"),
        ('groups = ["main"]', "main"),
        ('groups = ["dev", "main"]', "main"),
        ('groups = ["test", " Main "]', "main"),
        ('groups = []', "main"),
        ('groups = "dev"', "main"),
        ('groups = ["dev", 1]', "main"),
        ('groups = ["docs", "  "]', "main"),
        ('category = "dev"\ngroups = ["main"]', "dev"),
        ('category = "main"\ngroups = ["dev"]', "main"),
    ],
)
def test_package_scope(tmp_path: Path, metadata: str, expected_scope: str) -> None:
    body = f"""[[package]]
name = "Foo_Bar"
version = "1.2.3"
{metadata}
"""
    (dep,) = parse(_write(tmp_path, body))
    assert dep.scope == expected_scope
    assert dep.name == "foo-bar"
    assert dep.version == "1.2.3"
    assert dep.purl == "pkg:pypi/foo-bar@1.2.3"
    assert dep.direct is False
    assert dep.is_lockfile is True
    assert dep.pin_style is PinStyle.EXACT
    assert dep.parser_confidence.level == "high"


def test_git_source(tmp_path: Path) -> None:
    body = """\
[[package]]
name = "fork"
version = "0.0.0"

[package.source]
type = "git"
url = "https://github.com/u/r.git"
reference = "main"
resolved_reference = "deadbeef"
"""
    deps = parse(_write(tmp_path, body))
    assert deps[0].pin_style is PinStyle.GIT
    assert deps[0].version == "deadbeef"


@pytest.mark.parametrize(
    ("references", "expected"),
    [
        ('reference = "main"', "main"),
        ('resolved_reference = ""\nreference = "main"', "main"),
        ('resolved_reference = "  "\nreference = "main"', "main"),
        ('resolved_reference = 42\nreference = "main"', "main"),
        ('resolved_reference = ["bad"]\nreference = "main"', "main"),
        ('reference = ""', "1.2.3"),
        ('reference = "  "', "1.2.3"),
        ('reference = true', "1.2.3"),
        ("", "1.2.3"),
    ],
)
def test_git_reference_fallback(tmp_path: Path, references: str, expected: str) -> None:
    path = _write(tmp_path, f"""\
[[package]]
name = "fork"
version = "1.2.3"
category = "dev"

[package.source]
type = "git"
{references}
""")
    dep, = parse(path)
    assert dep.version == expected
    assert dep.purl == f"pkg:pypi/fork@{expected}"
    assert dep.pin_style is PinStyle.GIT
    assert dep.declared_in == path
    assert dep.is_lockfile and not dep.direct
    assert dep.scope == "dev"
    assert dep.parser_confidence == Confidence("medium", reason="poetry.lock git source")


@pytest.mark.parametrize(
    ("references", "raw", "encoded"),
    [
        ('reference = "topic/a"', "topic/a", "topic%2Fa"),
        ('reference = "topic%2Fa"', "topic%2Fa", "topic%252Fa"),
        ('resolved_reference = "  "\nreference = "fix#1"', "fix#1", "fix%231"),
        ('resolved_reference = "v1/a#2"\nreference = "main"', "v1/a#2", "v1%2Fa%232"),
    ],
)
def test_git_reference_purl(tmp_path: Path, references: str, raw: str, encoded: str) -> None:
    path = _write(tmp_path, f"""[[package]]
name = "Foo_Bar"
version = "1.2.3"
groups = ["docs"]

[package.source]
type = "git"
{references}
""")
    (dep,) = parse(path)
    assert dep.version == raw
    assert dep.purl == f"pkg:pypi/foo-bar@{encoded}"
    assert dep.pin_style is PinStyle.GIT
    assert dep.scope == "dev"
    assert dep.declared_in == path
    assert dep.is_lockfile and not dep.direct
    assert dep.parser_confidence == Confidence("medium", reason="poetry.lock git source")


@pytest.mark.parametrize("source", ["", '[package.source]\ntype = "git"\nreference = " "'])
def test_local_version_without_git_reference(tmp_path: Path, source: str) -> None:
    path = _write(tmp_path, f"""[[package]]
name = "fork"
version = "1.2.3+build"
{source}
""")
    (dep,) = parse(path)
    assert dep.version == "1.2.3+build"
    assert dep.purl == "pkg:pypi/fork@1.2.3+build"


def test_directory_source(tmp_path: Path) -> None:
    body = """\
[[package]]
name = "local"
version = "0.1.0"

[package.source]
type = "directory"
url = "../local"
"""
    deps = parse(_write(tmp_path, body))
    assert deps[0].pin_style is PinStyle.PATH


def test_malformed_toml_returns_empty(tmp_path: Path) -> None:
    p = tmp_path / "poetry.lock"
    p.write_text("[[package\nname=bad", encoding="utf-8")
    assert parse(p) == []


def test_pep503_name_normalisation(tmp_path: Path) -> None:
    body = """\
[[package]]
name = "Foo_Bar.Baz"
version = "1.0"
"""
    deps = parse(_write(tmp_path, body))
    assert deps[0].name == "foo-bar-baz"
