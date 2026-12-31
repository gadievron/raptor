"""Local Maven dependency management with overlapping build coordinates."""

from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.pom import parse


@pytest.mark.parametrize("managed_version", [None, "[1.0,2.0)"])
@pytest.mark.parametrize("build_entry", [
    "<parent>{pin}</parent>",
    "<build><plugins><plugin>{pin}</plugin></plugins></build>",
])
def test_local_version_source(
    tmp_path: Path, build_entry: str, managed_version: str | None,
) -> None:
    coord = "<groupId>example</groupId><artifactId>shared</artifactId>"
    build = build_entry.format(pin=f"{coord}<version>9.0</version>")
    management = ""
    if managed_version:
        management = f"""
        <dependencyManagement><dependencies>
          <dependency>{coord}<version>{managed_version}</version></dependency>
        </dependencies></dependencyManagement>"""
    path = tmp_path / "pom.xml"
    path.write_text(f"""<project>
      {build}
      {management}
      <dependencies><dependency>{coord}</dependency></dependencies>
    </project>""", encoding="utf-8")

    dep, *managed, build_dep = parse(path)
    purl = "pkg:maven/example/shared"
    assert build_dep.direct and build_dep.scope == "build"
    assert build_dep.version == "9.0"
    assert build_dep.purl == f"{purl}@9.0"
    assert dep.direct and dep.scope == "main"
    assert dep.version == managed_version
    if managed_version is None:
        assert not managed
        assert dep.pin_style is PinStyle.UNKNOWN
        assert dep.purl == purl
        assert dep.parser_confidence.level == "medium"
    else:
        constraint, = managed
        assert not constraint.direct and constraint.scope == "build"
        assert constraint.version == managed_version
        assert dep.pin_style is PinStyle.RANGE
        assert (dep.version_floor, dep.version_ceiling) == ("1.0", "2.0")
        assert dep.purl == constraint.purl == f"{purl}@{managed_version}"
        assert dep.parser_confidence.level == "high"
