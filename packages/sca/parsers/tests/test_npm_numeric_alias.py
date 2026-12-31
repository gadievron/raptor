"""Numeric npm package names and bare protocol versions in package.json."""

import json
from pathlib import Path

import pytest

from packages.sca.parsers.package_json import parse


@pytest.mark.parametrize(
    ("spec", "name", "version", "alias", "purl"),
    [
        ("npm:2048@1.2.3", "2048", "1.2.3", "game", "pkg:npm/2048@1.2.3"),
        ("npm:2048", "game", "2048", None, "pkg:npm/game@2048"),
    ],
)
def test_numeric_npm_token(
    tmp_path: Path, spec: str, name: str, version: str, alias: str | None, purl: str,
) -> None:
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"dependencies": {"game": spec}}), encoding="utf-8")

    [dep] = parse(manifest)

    assert dep.name == name
    assert dep.version == version
    assert dep.alias_name == alias
    assert dep.purl == purl
