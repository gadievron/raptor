"""Tests for the npm package.json parser."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.package_json import extract_project_license, parse


def _write(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "package.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_basic_dependencies_dev_peer_optional(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "name": "x",
        "version": "1.0.0",
        "dependencies":          {"lodash": "^4.17.21"},
        "devDependencies":       {"jest": "~29.0.0"},
        "peerDependencies":      {"react": ">=17 <19"},
        "optionalDependencies":  {"fsevents": "*"},
    })
    deps = {(d.name, d.scope): d for d in parse(p)}
    assert deps[("lodash", "main")].pin_style is PinStyle.CARET
    assert deps[("lodash", "main")].version == "4.17.21"
    assert deps[("jest", "dev")].pin_style is PinStyle.TILDE
    assert deps[("react", "peer")].pin_style is PinStyle.RANGE
    assert deps[("fsevents", "optional")].pin_style is PinStyle.WILDCARD
    assert deps[("fsevents", "optional")].version is None


def test_optional_dependency_replaces_main_entry(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"chalk": "1.0.0", "plain": "3.0.0"},
        "optionalDependencies": {"chalk": "2.0.0"},
        "devDependencies": {"tool": "4.0.0"},
        "peerDependencies": {"host": "5.0.0"},
    })
    assert sorted((d.name, d.scope, d.version) for d in parse(p)) == [
        ("chalk", "optional", "2.0.0"),
        ("host", "peer", "5.0.0"),
        ("plain", "main", "3.0.0"),
        ("tool", "dev", "4.0.0"),
    ]


def test_optional_precedence_uses_alias_key_before_resolution(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {
            "slot": "npm:old-target@1.2.3",
            "second": "npm:new-target@1.0.0",
        },
        "optionalDependencies": {"slot": "npm:new-target@^2.3.4"},
    })
    deps = parse(p)
    assert len(deps) == 2
    main, = [d for d in deps if d.scope == "main"]
    assert (main.alias_name, main.name, main.version) == ("second", "new-target", "1.0.0")
    optional, = [d for d in deps if d.scope == "optional"]
    assert (optional.alias_name, optional.name, optional.version) == ("slot", "new-target", "2.3.4")
    assert optional.pin_style is PinStyle.CARET
    assert (optional.version_floor, optional.version_ceiling) == ("2.3.4", "3.0.0")
    assert optional.purl == "pkg:npm/new-target@2.3.4"
    assert optional.declared_in == p
    assert optional.direct and optional.source_kind == "manifest"


def test_non_string_optional_spec_keeps_main_entry(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"chalk": "1.0.0"},
        "optionalDependencies": {"chalk": None},
    })
    dep, = parse(p)
    assert (dep.name, dep.scope, dep.version) == ("chalk", "main", "1.0.0")


def test_scoped_package_keeps_at_prefix_and_purl(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"@types/node": "20.10.0"},
    })
    deps = parse(p)
    assert len(deps) == 1
    d = deps[0]
    assert d.name == "@types/node"
    assert d.pin_style is PinStyle.EXACT
    assert d.purl == "pkg:npm/@types/node@20.10.0"


def test_partial_versions_are_unversioned_wildcards(tmp_path: Path) -> None:
    specs = ("1", "v1", "1.x", "1.X", "1.*", "1.x.x",
             "1.2", "v1.2", "1.2.x", "1.2.X", "v1.2.*", "npm:1.2")
    entries = {f"dep-{i}": spec for i, spec in enumerate(specs)}
    p = _write(tmp_path, {"dependencies": entries})
    deps = {d.name: d for d in parse(p)}
    assert deps.keys() == entries.keys()
    for name, spec in entries.items():
        d = deps[name]
        assert d.pin_style is PinStyle.WILDCARD, spec
        assert d.version is None
        assert d.purl == f"pkg:npm/{name}"
        assert d.alias_name is None
        assert d.declared_in == p
        assert (d.version_floor, d.version_ceiling) == (
            ("1.2.0", "1.3.0") if "1.2" in spec else ("1.0.0", "2.0.0")
        )


def test_partial_alias_keeps_target_and_install_name(tmp_path: Path) -> None:
    p = _write(tmp_path, {"dependencies": {"legacy": "npm:@scope/real@1.2.X"}})
    [d] = parse(p)
    assert d.name == "@scope/real"
    assert d.alias_name == "legacy"
    assert d.pin_style is PinStyle.WILDCARD
    assert d.version is None
    assert d.purl == "pkg:npm/@scope/real"
    assert (d.version_floor, d.version_ceiling) == ("1.2.0", "1.3.0")


def test_complete_versions_with_x_in_suffix_stay_exact(tmp_path: Path) -> None:
    entries = {"pre": "1.2.3-beta.x", "build": "v1.2.3+build.X"}
    p = _write(tmp_path, {"dependencies": entries})
    deps = {d.name: d for d in parse(p)}
    for name, spec in entries.items():
        assert deps[name].pin_style is PinStyle.EXACT
        assert deps[name].version == spec


def test_git_url_is_classified_as_git(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {
            "x": "git+https://github.com/u/x.git#v1.2.3",
            "y": "github:user/repo#commit-sha",
        },
    })
    deps = {d.name: d for d in parse(p)}
    assert deps["x"].pin_style is PinStyle.GIT
    assert deps["x"].version == "v1.2.3"
    assert deps["y"].pin_style is PinStyle.GIT
    assert deps["y"].version == "commit-sha"


def test_local_path_is_path_pin(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {
            "a": "file:./libs/a",
            "b": "../sibling-pkg",
        },
    })
    deps = {d.name: d for d in parse(p)}
    assert deps["a"].pin_style is PinStyle.PATH
    assert deps["b"].pin_style is PinStyle.PATH


def test_npm_alias_records_real_target(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"my-lodash": "npm:lodash@^4.17.21"},
    })
    deps = parse(p)
    assert len(deps) == 1
    d = deps[0]
    # ``name`` is the REAL installed package — OSV queries key on it,
    # so recording the alias spelling hid lodash's advisories in
    # lockfile-less projects. The manifest spelling survives in
    # ``alias_name`` for display and fix-materialisation.
    assert d.name == "lodash"
    assert d.alias_name == "my-lodash"
    assert d.pin_style is PinStyle.CARET
    assert d.version == "4.17.21"
    assert d.purl == "pkg:npm/lodash@4.17.21"
    # The corridor comes from the range after the alias target.
    assert d.version_floor == "4.17.21"


def test_npm_alias_scoped_target(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"legacy-form": "npm:@scope/real@~1.2.3"},
    })
    deps = parse(p)
    assert len(deps) == 1
    d = deps[0]
    assert d.name == "@scope/real"
    assert d.alias_name == "legacy-form"
    assert d.pin_style is PinStyle.TILDE
    assert d.purl == "pkg:npm/@scope/real@1.2.3"


def test_npm_alias_self_alias_and_protocol_form(tmp_path: Path) -> None:
    # ``npm:lodash@^4`` under the same name is a version-forcing
    # self-alias — no alias_name; ``npm:^4.17.21`` is the bare
    # protocol-range form, whose range must never become a name.
    p = _write(tmp_path, {
        "dependencies": {
            "lodash": "npm:lodash@^4.17.21",
            "ms": "npm:^2.1.3",
        },
    })
    deps = {d.name: d for d in parse(p)}
    assert set(deps) == {"lodash", "ms"}
    assert deps["lodash"].alias_name is None
    assert deps["lodash"].version == "4.17.21"
    assert deps["ms"].alias_name is None
    assert deps["ms"].pin_style is PinStyle.CARET
    assert deps["ms"].purl == "pkg:npm/ms@2.1.3"


def test_non_aliased_dep_unchanged_by_alias_handling(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"lodash": "^4.17.21"},
    })
    deps = parse(p)
    assert len(deps) == 1
    d = deps[0]
    assert d.name == "lodash"
    assert d.alias_name is None
    assert d.pin_style is PinStyle.CARET
    assert d.purl == "pkg:npm/lodash@4.17.21"


def test_bundle_dependencies_is_recorded(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"x": "1.0.0"},
        "bundledDependencies": ["x"],
    })
    deps = parse(p)
    # x appears once in dependencies and once as a bundle entry —
    # downstream dedup will collapse on (name, version); the parser is
    # honest about both signals.
    assert len(deps) == 2
    assert any(d.parser_confidence.reason.startswith("bundleDependencies")
               for d in deps)


@pytest.mark.parametrize("key", ["bundleDependencies", "bundledDependencies"])
@pytest.mark.parametrize("enabled", [True, False])
def test_boolean_bundle_dependencies(tmp_path: Path, key: str, enabled: bool) -> None:
    manifest = {
        "dependencies": {"x": "1.0.0", "@scope/y": "^1.0.0"},
        "devDependencies": {"tool": "*"},
        "peerDependencies": {"peer": "*"},
        "optionalDependencies": {"opt": "*"},
    }
    expected: dict[str, object] = dict(manifest)
    if enabled:
        expected["bundleDependencies"] = ["x", "@scope/y"]
    # Compare complete rows, including the bundle marker and manifest path.
    explicit = parse(_write(tmp_path, expected))
    assert parse(_write(tmp_path, {**manifest, key: enabled})) == explicit


@pytest.mark.parametrize("enabled", [True, False])
def test_bundle_dependencies_takes_precedence_over_alias(tmp_path: Path, enabled: bool) -> None:
    manifest = {"dependencies": {"x": "1.0.0"}, "bundleDependencies": enabled}
    canonical = parse(_write(tmp_path, manifest))
    assert parse(_write(tmp_path, {**manifest, "bundledDependencies": True})) == canonical


def test_invalid_json_returns_empty(tmp_path: Path) -> None:
    p = tmp_path / "package.json"
    p.write_text("{ not json", encoding="utf-8")
    assert parse(p) == []


def test_top_level_array_returns_empty(tmp_path: Path) -> None:
    p = tmp_path / "package.json"
    p.write_text("[]", encoding="utf-8")
    assert parse(p) == []


def test_non_string_spec_is_skipped(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {
            "ok": "1.0.0",
            "weird": {"version": "1.0.0"},  # lockfile-style; not valid here
        },
    })
    deps = parse(p)
    assert len(deps) == 1
    assert deps[0].name == "ok"


# ---------------------------------------------------------------------------
# Project license — describes the project itself, never its deps
# ---------------------------------------------------------------------------


def test_extract_project_license_spdx_string(tmp_path: Path) -> None:
    p = _write(tmp_path, {"name": "x", "license": "MIT"})
    assert extract_project_license(p) == "MIT"


def test_extract_project_license_legacy_object(tmp_path: Path) -> None:
    p = _write(tmp_path, {"license": {"type": "ISC", "url": "https://x"}})
    assert extract_project_license(p) == "ISC"


def test_extract_project_license_deprecated_array(tmp_path: Path) -> None:
    p = _write(tmp_path, {"licenses": [{"type": "MIT"}, {"type": "ISC"}]})
    assert extract_project_license(p) == "MIT OR ISC"


def test_extract_project_license_absent(tmp_path: Path) -> None:
    p = _write(tmp_path, {"dependencies": {"lodash": "^4.17.21"}})
    assert extract_project_license(p) is None


def test_extract_project_license_malformed_json(tmp_path: Path) -> None:
    p = tmp_path / "package.json"
    p.write_text("{ not json", encoding="utf-8")
    assert extract_project_license(p) is None


def test_dep_rows_never_carry_the_project_license(tmp_path: Path) -> None:
    # Manifest-level license describes the project itself, not its
    # deps — a dep's declared_license only ever comes from data that
    # describes that dep (registry enrichment), or stays None.
    p = _write(tmp_path, {
        "license": "MIT",
        "dependencies": {"lodash": "^4.17.21"},
        "devDependencies": {"jest": "~29.0.0"},
    })
    deps = parse(p)
    assert deps
    assert all(d.declared_license is None for d in deps)


def test_npm_alias_digit_leading_target(tmp_path: Path) -> None:
    p = _write(tmp_path, {
        "dependencies": {"zip": "npm:7zip-bin@^5.0.0"},
    })
    [d] = parse(p)
    assert d.name == "7zip-bin"
    assert d.alias_name == "zip"
    assert d.pin_style is PinStyle.CARET
    assert d.purl == "pkg:npm/7zip-bin@5.0.0"


def test_npm_protocol_bare_version_not_a_name(tmp_path: Path) -> None:
    # ``npm:4.17.21`` / ``npm:1.x`` pin a version of the declared
    # package — a version token must never become the canonical name.
    p = _write(tmp_path, {
        "dependencies": {"lodash": "npm:4.17.21", "ms": "npm:2.x"},
    })
    deps = {d.name: d for d in parse(p)}
    assert set(deps) == {"lodash", "ms"}
    assert deps["lodash"].version == "4.17.21"
    assert deps["lodash"].alias_name is None
    assert deps["ms"].alias_name is None


def test_npm_malformed_scope_target_stays_unknown(tmp_path: Path) -> None:
    # ``npm:@scope`` (scope marker, no name) — neither a name nor a
    # range; the scope marker must not leak into version/purl.
    p = _write(tmp_path, {"dependencies": {"x": "npm:@scope"}})
    [d] = parse(p)
    assert d.name == "x"
    assert d.version is None
    assert d.purl == "pkg:npm/x"
    assert d.pin_style is PinStyle.UNKNOWN


def test_all_digit_bare_version_is_exact_not_git(tmp_path):
    """"1234567" is hex-shaped but far likelier a bare version than a
    commit that spells only digits — a git classification suppressed
    the EXACT pin (and its registry lookup) for a real version."""
    p = tmp_path / "package.json"
    p.write_text(
        '{"dependencies": {"leftpad": "1234567", '
        '"pinned": "deadbeefcafe"}}',
        encoding="utf-8",
    )
    deps = {d.name: d for d in parse(p)}
    assert deps["leftpad"].pin_style is PinStyle.EXACT
    assert deps["leftpad"].version == "1234567"
    # A sha with hex letters keeps the git classification.
    assert deps["pinned"].pin_style is PinStyle.GIT
