"""Tests for the Maven pom.xml parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.pom import (
    _apply_inherited_view,
    _range_corridor,
    extract_project_license,
    parse,
)
from packages.sca.parsers.pom_inheritance import InheritanceView


def _write(tmp_path: Path, body: str, name: str = "pom.xml") -> Path:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


def test_namespaced_pom_basic_dep(tmp_path: Path) -> None:
    body = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    d = deps[0]
    assert d.ecosystem == "Maven"
    assert d.name == "org.apache.logging.log4j:log4j-core"
    assert d.version == "2.14.1"
    assert d.pin_style is PinStyle.EXACT
    assert d.scope == "main"
    assert d.direct is True
    assert d.parser_confidence.level == "high"
    assert d.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"


def test_namespaceless_pom_parses(tmp_path: Path) -> None:
    body = """<project>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].scope == "test"


def test_property_substitution(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties>
    <log4j.version>2.17.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].version == "2.17.1"
    assert deps[0].parser_confidence.level == "high"


def test_unresolved_property_drops_to_medium(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>thing</artifactId>
      <version>${unknown.version}</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].pin_style is PinStyle.UNKNOWN
    assert deps[0].parser_confidence.level == "medium"


def test_dependency_management_recorded_as_build(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-dependencies</artifactId>
        <version>3.2.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    d = deps[0]
    assert d.scope == "build"
    assert d.direct is False  # managed → not declared at top-level


def test_plugin_block_records_build_scope(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
        <version>3.11.0</version>
      </plugin>
    </plugins>
  </build>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].scope == "build"
    assert deps[0].name == "org.apache.maven.plugins:maven-compiler-plugin"


def test_plugin_default_groupid_when_missing(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <build>
    <plugins>
      <plugin>
        <artifactId>maven-jar-plugin</artifactId>
        <version>3.3.0</version>
      </plugin>
    </plugins>
  </build>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].name == "org.apache.maven.plugins:maven-jar-plugin"


def test_parent_pom_recorded(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.2.0</version>
  </parent>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].scope == "build"
    assert deps[0].version == "3.2.0"


def test_hard_version_range_classified_as_exact(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>g</groupId><artifactId>a</artifactId><version>[1.2.3]</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert deps[0].pin_style is PinStyle.EXACT
    assert deps[0].version == "1.2.3"
    assert deps[0].purl == "pkg:maven/g/a@1.2.3"


def test_open_range_classified_as_range(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>g</groupId><artifactId>a</artifactId><version>[1.0,2.0)</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert deps[0].pin_style is PinStyle.RANGE


@pytest.mark.parametrize(
    ("version", "suffix", "style"),
    [
        ("(,1.0],[1.2,)", "%28%2C1.0%5D%2C%5B1.2%2C%29", PinStyle.RANGE),
        ("1.2+build", "1.2+build", PinStyle.EXACT),
        ("[${missing},2)", "[${missing},2)", PinStyle.UNKNOWN),
    ],
)
def test_interval_purl_encoding(
    tmp_path: Path, version: str, suffix: str, style: PinStyle,
) -> None:
    body = (
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId>"
        f"<version>{version}</version></dependency></dependencies></project>"
    )
    (dep,) = parse(_write(tmp_path, body))
    assert dep.version == version
    assert dep.pin_style is style
    assert (dep.version_floor, dep.version_ceiling) == (None, None)
    assert dep.purl == f"pkg:maven/g/x@{suffix}"


@pytest.mark.parametrize("managed", ["[1.2.3]", "[${revision}]"])
def test_inherited_hard_version_is_exact(tmp_path: Path, managed: str) -> None:
    path = _write(tmp_path, (
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId>"
        "</dependency></dependencies></project>"
    ))
    deps = parse(path)
    view = InheritanceView()
    view.managed[("g", "x")] = managed
    _apply_inherited_view(deps, {"revision": "1.2.3"}, view)
    (dep,) = deps
    assert dep.version == "1.2.3"
    assert dep.pin_style is PinStyle.EXACT
    assert (dep.version_floor, dep.version_ceiling) == (None, None)
    assert dep.declared_in == path and dep.direct and dep.scope == "main"
    assert dep.purl == "pkg:maven/g/x@1.2.3"


def test_inherited_interval_purl(tmp_path: Path) -> None:
    path = _write(tmp_path, (
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId>"
        "</dependency></dependencies></project>"
    ))
    deps = parse(path)
    view = InheritanceView()
    view.managed[("g", "x")] = "(,2.0]"
    _apply_inherited_view(deps, {}, view)
    (dep,) = deps
    assert dep.version == "(,2.0]"
    assert dep.pin_style is PinStyle.RANGE
    assert (dep.version_floor, dep.version_ceiling) == (None, "2.0")
    assert dep.declared_in == path and dep.direct and dep.scope == "main"
    assert dep.purl == "pkg:maven/g/x@%28%2C2.0%5D"


def test_range_corridor_closed_range() -> None:
    assert _range_corridor("[1.0,2.0)") == ("1.0", "2.0")


def test_range_corridor_open_lower() -> None:
    assert _range_corridor("(,1.0]") == (None, "1.0")


def test_range_corridor_open_upper() -> None:
    assert _range_corridor("[1.5,)") == ("1.5", None)


def test_range_corridor_union_has_no_single_corridor() -> None:
    assert _range_corridor("(,1.0],[1.2,)") == (None, None)


def test_range_corridor_plain_and_garbage() -> None:
    assert _range_corridor("1.2.3") == (None, None)
    assert _range_corridor(None) == (None, None)
    assert _range_corridor("") == (None, None)


def test_pom_range_dep_carries_corridor(tmp_path: Path) -> None:
    body = (
        "<project><artifactId>app</artifactId><dependencies>"
        "<dependency><groupId>g</groupId><artifactId>ranged</artifactId>"
        "<version>[1.0,2.0)</version></dependency>"
        "<dependency><groupId>g</groupId><artifactId>pinned</artifactId>"
        "<version>3.1</version></dependency>"
        "</dependencies></project>"
    )
    deps = {d.name: d for d in parse(_write(tmp_path, body))}
    ranged = deps["g:ranged"]
    assert ranged.version == "[1.0,2.0)"
    assert ranged.purl == "pkg:maven/g/ranged@%5B1.0%2C2.0%29"
    assert ranged.version_floor == "1.0"
    assert ranged.version_ceiling == "2.0"
    pinned = deps["g:pinned"]
    assert pinned.version_floor is None
    assert pinned.version_ceiling is None


def test_local_dep_management_range_inherits_corridor(tmp_path: Path) -> None:
    """A top-level dep whose version comes from local depMgmt picks up
    the corridor when the managed version is a range."""
    body = (
        "<project><artifactId>app</artifactId>"
        "<dependencyManagement><dependencies>"
        "<dependency><groupId>g</groupId><artifactId>x</artifactId>"
        "<version>[2.0,3.0)</version></dependency>"
        "</dependencies></dependencyManagement>"
        "<dependencies>"
        "<dependency><groupId>g</groupId><artifactId>x</artifactId>"
        "</dependency>"
        "</dependencies></project>"
    )
    path = _write(tmp_path, body)
    deps = parse(path)
    assert [d.name for d in deps] == ["g:x", "g:x"]
    assert {(d.scope, d.direct) for d in deps} == {("main", True), ("build", False)}
    for d in deps:
        assert d.declared_in == path
        assert d.version == "[2.0,3.0)"
        assert d.pin_style is PinStyle.RANGE
        assert d.version_floor == "2.0"
        assert d.version_ceiling == "3.0"
        assert d.purl == "pkg:maven/g/x@%5B2.0%2C3.0%29"


def test_missing_version_yields_unknown(tmp_path: Path) -> None:
    body = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>g</groupId><artifactId>a</artifactId>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert len(deps) == 1
    assert deps[0].version is None
    assert deps[0].pin_style is PinStyle.UNKNOWN
    assert deps[0].parser_confidence.level == "medium"


def test_malformed_xml_returns_empty(tmp_path: Path) -> None:
    deps = parse(_write(tmp_path, "<project><dependencies>"))
    assert deps == []


def test_doctype_with_external_entity_is_blocked(tmp_path: Path) -> None:
    body = """<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>&xxe;</groupId><artifactId>a</artifactId><version>1</version>
    </dependency>
  </dependencies>
</project>
"""
    # defusedxml refuses DTDs by default; parser returns []. The exact
    # exception type isn't part of the contract — what matters is no
    # /etc/passwd contents end up in the dependency.
    deps = parse(_write(tmp_path, body))
    assert deps == []


# ---------------------------------------------------------------------------
# Project license — describes the project itself, never its deps
# ---------------------------------------------------------------------------

_LICENSED_POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <licenses>
    <license><name>Apache-2.0</name></license>
  </licenses>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.15.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
"""


def test_extract_project_license_single(tmp_path: Path) -> None:
    assert extract_project_license(
        _write(tmp_path, _LICENSED_POM)
    ) == "Apache-2.0"


def test_extract_project_license_multiple_joined_as_or(tmp_path: Path) -> None:
    body = """<project>
  <licenses>
    <license><name>MIT</name></license>
    <license><name>Apache-2.0</name></license>
  </licenses>
</project>
"""
    assert extract_project_license(_write(tmp_path, body)) \
        == "MIT OR Apache-2.0"


def test_extract_project_license_absent(tmp_path: Path) -> None:
    body = "<project><artifactId>demo</artifactId></project>"
    assert extract_project_license(_write(tmp_path, body)) is None


def test_extract_project_license_malformed_xml(tmp_path: Path) -> None:
    assert extract_project_license(
        _write(tmp_path, "<project><licenses>")
    ) is None


def test_dep_rows_never_carry_the_project_license(tmp_path: Path) -> None:
    # <licenses> describes the project itself, not its deps — a dep's
    # declared_license only ever comes from data that describes that
    # dep (registry enrichment), or stays None. Attaching the POM's
    # own license to every dep row poisoned license-policy evaluation
    # AND suppressed the registry fetch (enrich_licenses skips rows
    # that already have a value).
    deps = parse(_write(tmp_path, _LICENSED_POM))
    assert deps
    assert all(d.declared_license is None for d in deps)


# ---------------------------------------------------------------------------
# Namespace variants + non-POM rejection
# ---------------------------------------------------------------------------

def test_https_namespace_pom_parses(tmp_path: Path) -> None:
    # Mirrors and IDE templates declare the namespace with the TLS
    # scheme; an exact-string strip of only the http form left every
    # tag namespaced and the POM yielded zero deps silently.
    body = """<?xml version="1.0"?>
<project xmlns="https://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>g</groupId><artifactId>a</artifactId><version>1.0</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert [(d.name, d.version) for d in deps] == [("g:a", "1.0")]


def test_pom_410_namespace_parses(tmp_path: Path) -> None:
    body = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.1.0">
  <dependencies>
    <dependency>
      <groupId>g</groupId><artifactId>a</artifactId><version>2.0</version>
    </dependency>
  </dependencies>
</project>
"""
    deps = parse(_write(tmp_path, body))
    assert [(d.name, d.version) for d in deps] == [("g:a", "2.0")]


def test_non_pom_xml_rejected(tmp_path: Path, caplog) -> None:
    # Other direction: arbitrary XML named pom.xml (root element is
    # not <project>) must yield nothing, even if it embeds a
    # coincidental <dependencies> shape.
    import logging
    body = """<?xml version="1.0"?>
<catalog>
  <dependencies>
    <dependency>
      <groupId>g</groupId><artifactId>a</artifactId><version>1.0</version>
    </dependency>
  </dependencies>
</catalog>
"""
    with caplog.at_level(logging.WARNING):
        deps = parse(_write(tmp_path, body))
    assert deps == []
    assert any("not a Maven POM" in r.getMessage() for r in caplog.records)


def test_property_replication_bomb_is_refused_and_recorded(tmp_path: Path):
    """One substitution pass replicates a property value once per
    ``${...}`` reference: a 64 KB property expanded through 512
    references materialises a 33M-char "version". The shared size
    budget abandons the expansion (dep surfaces unversioned) and the
    breach lands in the structured parse_failures — visible, not
    silent."""
    from packages.sca.parsers import capture_parse_failures

    body = (
        "<project>\n"
        "  <properties><big>" + "A" * 65536 + "</big></properties>\n"
        "  <dependencies><dependency>\n"
        "    <groupId>com.example</groupId>\n"
        "    <artifactId>app</artifactId>\n"
        "    <version>" + "${big}" * 512 + "</version>\n"
        "  </dependency></dependencies>\n"
        "</project>\n"
    )
    p = _write(tmp_path, body)
    with capture_parse_failures() as failures:
        deps = parse(p)
    dep = next(d for d in deps if d.name == "com.example:app")
    assert dep.version is None
    assert any(
        "substitution exceeded" in f.reason for f in failures
    ), [f.reason for f in failures]


def test_embedded_property_reference_still_resolves(tmp_path: Path):
    """Two-direction guard for the budgeted resolver: the ordinary
    embedded-reference shape keeps resolving."""
    body = """\
<project>
  <properties><jackson.minor>17</jackson.minor></properties>
  <dependencies><dependency>
    <groupId>com.fasterxml.jackson.core</groupId>
    <artifactId>jackson-databind</artifactId>
    <version>2.${jackson.minor}.0</version>
  </dependency></dependencies>
</project>
"""
    p = _write(tmp_path, body)
    deps = parse(p)
    dep = next(d for d in deps if "jackson-databind" in d.name)
    assert dep.version == "2.17.0"
