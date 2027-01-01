"""Tests for the Gradle DSL parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.gradle_dsl import parse


def _write(tmp_path: Path, body: str, name: str = "build.gradle") -> Path:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


def test_groovy_single_string(tmp_path: Path) -> None:
    body = """\
dependencies {
    implementation 'org.springframework:spring-core:6.0.0'
    api 'com.google.guava:guava:32.1.0-jre'
}
"""
    p = _write(tmp_path, body)
    by_name = {d.name: d for d in parse(p)}
    assert by_name["org.springframework:spring-core"].version == "6.0.0"
    assert by_name["org.springframework:spring-core"].pin_style is PinStyle.EXACT
    assert by_name["com.google.guava:guava"].version == "32.1.0-jre"


def test_kotlin_dsl_parens_form(tmp_path: Path) -> None:
    body = """\
dependencies {
    implementation("org.springframework:spring-core:6.0.0")
    api("com.google.guava:guava:32.1.0-jre")
}
"""
    p = _write(tmp_path, body, name="build.gradle.kts")
    by_name = {d.name: d for d in parse(p)}
    assert by_name["org.springframework:spring-core"].version == "6.0.0"


def test_named_args_groovy(tmp_path: Path) -> None:
    body = """\
dependencies {
    api group: 'org.foo', name: 'bar', version: '1.2.3'
    testImplementation group: 'junit', name: 'junit', version: '4.13.2'
}
"""
    p = _write(tmp_path, body)
    by_name = {d.name: d for d in parse(p)}
    assert by_name["org.foo:bar"].scope == "main"
    assert by_name["junit:junit"].scope == "test"
    assert by_name["junit:junit"].version == "4.13.2"


def test_string_interpolation_unknown_pin(tmp_path: Path) -> None:
    body = """\
dependencies {
    implementation "org.foo:bar:$version"
}
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    assert len(deps) == 1
    assert deps[0].pin_style is PinStyle.UNKNOWN


def test_dynamic_version_range_pin(tmp_path: Path) -> None:
    body = """\
dependencies {
    implementation 'org.foo:bar:1.+'
}
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    assert deps[0].pin_style is PinStyle.RANGE


def test_maven_range_pin(tmp_path: Path) -> None:
    body = """\
dependencies {
    implementation 'org.foo:bar:[1.0,2.0)'
}
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    assert deps[0].pin_style is PinStyle.RANGE


@pytest.mark.parametrize("version", ["]1.2, 1.5]", "]1.2,1.5["])
@pytest.mark.parametrize(
    ("filename", "declaration", "scope"),
    [
        ("build.gradle", "implementation 'org.foo:bar:{}'", "main"),
        ("build.gradle.kts", 'testImplementation("org.foo:bar:{}")', "test"),
    ],
)
def test_gradle_exclusive_lower_bound(
    tmp_path: Path, version: str, filename: str, declaration: str, scope: str,
) -> None:
    body = f"dependencies {{ {declaration.format(version)} }}\n"
    path = _write(tmp_path, body, name=filename)
    (dep,) = parse(path)
    assert dep.name == "org.foo:bar"
    assert dep.version == version
    assert dep.scope == scope
    assert dep.declared_in == path
    assert dep.source_extra["origin"] == "gradle_inline"
    assert dep.pin_style is PinStyle.RANGE


def test_unrecognised_configuration_skipped(tmp_path: Path) -> None:
    """Configurations like ``customConfig`` we don't know about — skip."""
    body = """\
dependencies {
    customWeirdConfig 'org.foo:bar:1.0.0'
    implementation 'org.foo:keep:1.0.0'
}
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    assert len(deps) == 1
    assert deps[0].name == "org.foo:keep"


def test_unversioned_dep(tmp_path: Path) -> None:
    body = """\
dependencies {
    testImplementation 'junit:junit'
}
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    assert deps[0].version is None
    assert deps[0].pin_style is PinStyle.WILDCARD


def test_kapt_marked_as_build_scope(tmp_path: Path) -> None:
    body = """\
dependencies {
    kapt 'com.google.dagger:dagger-compiler:2.50'
}
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    assert deps[0].scope == "build"


def test_dispatch_via_discovery(tmp_path: Path) -> None:
    from packages.sca.discovery import find_manifests
    from packages.sca.parsers import parse_manifest as dispatch
    repo = tmp_path / "java-proj"
    repo.mkdir()
    (repo / "build.gradle").write_text(
        "dependencies { implementation 'g:a:1.0' }\n",
        encoding="utf-8")
    manifests = find_manifests(repo)
    bg = next(m for m in manifests if m.path.name == "build.gradle")
    assert bg.ecosystem == "Maven"
    deps = dispatch(bg)
    assert deps and deps[0].name == "g:a"


# ---------------------------------------------------------------------------
# Regex performance + settings-script routing
# ---------------------------------------------------------------------------

def test_adversarial_keyword_space_run_parses_fast(tmp_path: Path) -> None:
    # A config keyword followed by a long space run and no quote used
    # to backtrack quadratically (two adjacent whitespace quantifiers
    # around an optional paren). ~200k chars must parse in linear-ish
    # time; the bound is generous for slow CI runners.
    import time
    body = ("implementation" + " " * 2000 + "\n") * 100
    body += "dependencies { implementation 'org.x:y:1.0' }\n"
    p = _write(tmp_path, body)
    t0 = time.monotonic()
    deps = parse(p)
    assert time.monotonic() - t0 < 2.0
    # Matching semantics preserved on the real declaration.
    assert [(d.name, d.version) for d in deps] == [("org.x:y", "1.0")]


def test_paren_forms_still_match(tmp_path: Path) -> None:
    # The linear rewrite must accept the same paren/space shapes.
    body = (
        'implementation("g:a:1.0")\n'
        'api ("g:b:2.0")\n'
        'compileOnly( "g:c:3.0")\n'
    )
    p = _write(tmp_path, body)
    got = {(d.name, d.version) for d in parse(p)}
    assert got == {("g:a", "1.0"), ("g:b", "2.0"), ("g:c", "3.0")}


def test_paren_without_quote_does_not_match(tmp_path: Path) -> None:
    # Negative direction: a keyword + paren with no string literal
    # yields nothing (no phantom deps from the rewrite).
    p = _write(tmp_path, "implementation (someCall())\n")
    assert parse(p) == []


def test_settings_gradle_routes_to_this_parser(tmp_path: Path) -> None:
    # Discovery classifies settings scripts as Maven manifests; the
    # dispatcher must find a parser for them (previously they were
    # silently dropped with no parser registered).
    from packages.sca.parsers import _resolve
    p = _write(tmp_path, "rootProject.name = 'x'\n", name="settings.gradle")
    fn = _resolve(p)
    assert fn is not None
    assert fn.__module__.endswith("gradle_dsl")
    assert parse(p) == []          # no dep declarations → zero rows
    kts = _write(
        tmp_path,
        "dependencies { implementation 'g:a:1.0' }\n",
        name="settings.gradle.kts",
    )
    assert _resolve(kts) is not None
    assert [(d.name, d.version) for d in parse(kts)] == [("g:a", "1.0")]


# ---------------------------------------------------------------------------
# Join-key parity — the name a build.gradle row carries must be the
# exact key every consumer joins on
# ---------------------------------------------------------------------------

def test_name_joins_osv_registry_and_lockfile_keys(tmp_path: Path) -> None:
    """A build.gradle dep name must match its consumers' join keys.

    OSV names Maven packages ``groupId:artifactId``; the Maven registry
    client requires the same combined form; the manifest↔lockfile join
    keys on ``(ecosystem, name)``. A parser emitting any other shape
    (e.g. ``group/artifact``) silently loses ALL advisory coverage for
    build.gradle-declared deps — OSV returns no rows for the wrong name
    and the scan reads clean.
    """
    from packages.sca.join import join
    from packages.sca.osv import _canonical_name
    from packages.sca.parsers.gradle_lockfile import parse as parse_lockfile

    p = _write(
        tmp_path,
        "dependencies {\n"
        "    implementation 'org.springframework:spring-core:6.0.0'\n"
        "}\n",
    )
    (dep,) = parse(p)

    # Fixture shape of a real OSV Maven advisory's affected-package
    # block (e.g. GHSA-4wp7-92pw-q264 for spring-core): the package
    # name OSV keys on is the colon-combined coordinate.
    osv_affected_package = {
        "ecosystem": "Maven",
        "name": "org.springframework:spring-core",
    }
    assert dep.ecosystem == osv_affected_package["ecosystem"]
    assert _canonical_name(dep.ecosystem, dep.name) == (
        osv_affected_package["name"]
    )

    # Registry-client contract: MavenRegistry.list_versions() refuses
    # names without the ``group:artifact`` combined form.
    group, _, artifact = dep.name.partition(":")
    assert group == "org.springframework" and artifact == "spring-core"

    # Manifest↔lockfile join: the resolved gradle.lockfile row for the
    # same coordinate must be promoted to direct=True (same-name key).
    lock = tmp_path / "gradle.lockfile"
    lock.write_text(
        "org.springframework:spring-core:6.0.0=compileClasspath\n",
        encoding="utf-8",
    )
    joined = join([dep, *parse_lockfile(lock)])
    lock_rows = [d for d in joined if d.is_lockfile]
    assert lock_rows, "lockfile row missing from join output"
    assert all(d.direct for d in lock_rows), (
        "manifest name did not key the lockfile join — direct-flag "
        "promotion failed"
    )


def test_literal_interval_purls(tmp_path: Path) -> None:
    script = _write(tmp_path, """\
implementation 'org.foo:bar:[1.0, 2.0)'
api group: 'org.foo', name: 'baz', version: '(,2.0]'
testImplementation 'org.foo:qux:]1.0,2.0['
""")
    deps = {d.name: d for d in parse(script)}
    for artifact, raw, encoded in (
        ("bar", "[1.0, 2.0)", "%5B1.0%2C%202.0%29"),
        ("baz", "(,2.0]", "%28%2C2.0%5D"),
        ("qux", "]1.0,2.0[", "%5D1.0%2C2.0%5B"),
    ):
        dep = deps[f"org.foo:{artifact}"]
        assert dep.version == raw
        assert dep.purl == f"pkg:maven/org.foo/{artifact}@{encoded}"
        assert dep.declared_in == script
        assert dep.source_extra["origin"] == "gradle_inline"


def test_catalog_interval_purl(tmp_path: Path) -> None:
    catalog = tmp_path / "gradle" / "libs.versions.toml"
    catalog.parent.mkdir()
    catalog.write_text("""\
[versions]
bounds = "[1.0+build/2,2.0)"
[libraries]
bar = { module = "org.foo:bar", version.ref = "bounds" }
""", encoding="utf-8")
    script = _write(tmp_path, "api(libs.bar)", name="build.gradle.kts")
    (dep,) = parse(script)
    assert dep.version == "[1.0+build/2,2.0)"
    assert dep.purl == "pkg:maven/org.foo/bar@%5B1.0%2Bbuild%2F2%2C2.0%29"
    assert dep.pin_style is PinStyle.RANGE
    assert dep.source_extra["origin"] == "gradle_catalog_ref"
    assert dep.source_extra["version_ref_name"] == "bounds"


def test_non_interval_and_interpolated_purls(tmp_path: Path) -> None:
    for version in ("1.0+build", "1.+", "latest.release", "$ver", "[${lo},2.0)"):
        script = _write(tmp_path, f'implementation("org.foo:bar:{version}")',
                        name="build.gradle.kts")
        (dep,) = parse(script)
        assert dep.version == version
        assert dep.purl == f"pkg:maven/org.foo/bar@{version}"
