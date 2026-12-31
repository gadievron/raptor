"""Cargo metadata distinguishes the package name from its local rename."""

from pathlib import Path

from packages.sca.models import PinStyle
from packages.sca.parsers.cargo import parse_manifest


def test_renames_preserve_aliases_and_scopes(tmp_path: Path) -> None:
    path = tmp_path / "Cargo.toml"
    path.write_text("""
[dependencies]
first = { package="actual", version="=1.2.3", optional=true, features=["read"] }
second = { package="actual", version="=1.2.3" }
actual = "=1.2.3"
[dev-dependencies]
first = { package="actual", version="=1.2.3" }
""", encoding="utf-8")

    deps = parse_manifest(path)
    assert [(dep.scope, dep.source_extra) for dep in deps] == [
        ("main", {"cargo_rename": "first", "cargo_optional": True,
                  "cargo_features": ["read"]}),
        ("main", {"cargo_rename": "second"}),
        ("main", None),
        ("dev", {"cargo_rename": "first"}),
    ]
    for dep in deps:
        assert dep.name == "actual"
        assert dep.purl == "pkg:cargo/actual@1.2.3"
        assert dep.pin_style == PinStyle.EXACT
        assert dep.alias_name is None


def test_renames_keep_git_and_target_path(tmp_path: Path) -> None:
    path = tmp_path / "Cargo.toml"
    path.write_text("""
[build-dependencies.tools]
package = "builder"
git = "https://example.invalid/tools"
[target.'cfg(unix)'.dependencies]
platform = { package="backend", path="lib" }
""", encoding="utf-8")

    tools, platform = parse_manifest(path)
    assert (tools.name, tools.purl, tools.scope) == ("builder", "pkg:cargo/builder", "build")
    assert tools.source_extra == {
        "cargo_rename": "tools", "cargo_git": "https://example.invalid/tools",
    }
    assert (platform.name, platform.purl) == ("backend", "pkg:cargo/backend")
    assert platform.source_extra == {"cargo_rename": "platform", "cargo_path": "lib"}


def test_invalid_package_values_keep_declared_names(tmp_path: Path) -> None:
    path = tmp_path / "Cargo.toml"
    path.write_text("""
[dependencies]
one = { package=" ", version="1" }
two = { package=false, version="2" }
""", encoding="utf-8")

    assert [(dep.name, dep.source_extra) for dep in parse_manifest(path)] == [
        ("one", None), ("two", None),
    ]
