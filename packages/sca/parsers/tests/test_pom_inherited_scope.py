"""Inherited dependency management applies only to Maven dependency elements."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers import pom_inheritance
from packages.sca.parsers.pom import parse


@pytest.mark.parametrize("build_entry", [
    "<build><plugins><plugin>{pin}</plugin></plugins></build>",
    "<build><pluginManagement><plugins><plugin>{pin}</plugin></plugins></pluginManagement></build>",
    "<reporting><plugins><plugin>{pin}</plugin></plugins></reporting>",
    "<parent>{pin}</parent>",
], ids=["plugin", "plugin-management", "reporting", "parent"])
@pytest.mark.parametrize("explicit", [False, True])
def test_inherited_version_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build_entry: str, explicit: bool,
) -> None:
    view = pom_inheritance.InheritanceView()
    view.managed[("example", "shared")] = "2.0"
    resolver = Mock()
    resolver.resolve.return_value = view
    monkeypatch.setattr(pom_inheritance, "get_inheritance_resolver", lambda: resolver)

    coord = "<groupId>example</groupId><artifactId>shared</artifactId>"
    pin = coord + ("<version>1.0</version>" if explicit else "")
    path = tmp_path / "pom.xml"
    path.write_text(f"""<project>
      {build_entry.format(pin=pin)}
      <dependencyManagement><dependencies>
        <dependency>{pin}</dependency>
      </dependencies></dependencyManagement>
      <dependencies><dependency>{pin}</dependency></dependencies>
    </project>""", encoding="utf-8")

    dep, managed, build = parse(path)
    assert dep.direct and dep.scope == "main"
    assert not managed.direct and managed.scope == "build"
    assert build.direct and build.scope == "build"
    purl = "pkg:maven/example/shared"
    expected = "1.0" if explicit else "2.0"
    assert dep.version == managed.version == expected
    assert dep.purl == managed.purl == f"{purl}@{expected}"
    assert build.version == ("1.0" if explicit else None)
    assert build.purl == (f"{purl}@1.0" if explicit else purl)
    if not explicit:
        assert build.pin_style is PinStyle.UNKNOWN
        assert build.parser_confidence.level == "medium"
