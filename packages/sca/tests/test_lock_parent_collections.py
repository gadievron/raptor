"""Lockfile parent maps retain valid siblings of malformed collections."""

import json

import pytest

from packages.sca.transitive import (
    _extract_cargo_lock_parents,
    _extract_composer_lock_parents,
    _extract_npm_lock_parents,
)


@pytest.mark.parametrize("bad", ['"abc"', '{ fake = "1" }', '42'])
def test_cargo_requires_dependency_array(bad: str) -> None:
    blob = f"""
    [[package]]
    name = "Broken"
    dependencies = {bad}

    [[package]]
    name = "Parent"
    dependencies = ["Child 1.0.0 (registry)", "Other"]
    """.encode()
    assert _extract_cargo_lock_parents(blob) == {
        "child": ["parent"], "other": ["parent"],
    }


@pytest.mark.parametrize("bad", ["abc", ["fake"], 42])
def test_composer_requires_dependency_object(bad: object) -> None:
    blob = json.dumps({
        "packages": [
            {"name": "Org/Broken", "require": bad},
            {"name": "Org/Parent", "require": {"Org/Child": "*"}},
        ],
        "packages-dev": [
            {"name": "Org/Dev", "require": {"org/child": "*"}},
        ],
    }).encode()
    assert _extract_composer_lock_parents(blob) == {
        "org/child": ["org/parent", "org/dev"],
    }


def test_composer_skips_invalid_package_group() -> None:
    blob = json.dumps({
        "packages": 42,
        "packages-dev": [{"name": "Org/Dev", "require": {"Org/Child": "*"}}],
    }).encode()
    assert _extract_composer_lock_parents(blob) == {"org/child": ["org/dev"]}


@pytest.mark.parametrize("bad", ["abc", ["fake"], 42])
def test_npm_requires_dependency_object(bad: object) -> None:
    blob = json.dumps({
        "packages": {
            "": {"dependencies": {"Direct": "1"}},
            "node_modules/Broken": {"dependencies": bad},
            "node_modules/Direct/node_modules/@Org/Parent": {
                "dependencies": {"Child": "1"},
            },
        },
    }).encode()
    assert _extract_npm_lock_parents(blob) == {"child": ["@org/parent"]}
