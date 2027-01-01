"""Helm version labels and wildcard segments in chart dependencies."""

from pathlib import Path
from urllib.parse import unquote

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.helm_chart import parse

pytest.importorskip("yaml")


@pytest.mark.parametrize("filename", ["Chart.yaml", "Chart.lock"])
@pytest.mark.parametrize(
    "version", ["1.2.3-rc.x", "1.2.3+build.X", "1.2.3-rc.X.1+build.2"],
)
def test_exact_chart_version_with_x_label(
    tmp_path: Path, filename: str, version: str,
) -> None:
    path = tmp_path / filename
    path.write_text(
        "dependencies:\n"
        "  - name: widget\n"
        f"    version: '{version}'\n"
        "    repository: file://charts/widget\n"
    )

    (dep,) = parse(path)
    assert dep.pin_style == PinStyle.EXACT
    assert dep.version == version
    assert dep.purl == f"pkg:helm/widget@{version}"
    assert dep.declared_in == path
    assert dep.is_lockfile == (filename == "Chart.lock")
    assert dep.direct == (filename == "Chart.yaml")
    assert dep.source_extra == {"repository": "file://charts/widget"}


@pytest.mark.parametrize("version", ["1.2.x-rc.1", "1.2.X+build.2", "1.2.*"])
def test_chart_core_wildcard(tmp_path: Path, version: str) -> None:
    path = tmp_path / "Chart.yaml"
    path.write_text(f"dependencies:\n  - name: widget\n    version: '{version}'\n")

    (dep,) = parse(path)
    assert dep.pin_style == PinStyle.WILDCARD
    assert dep.version == version


@pytest.mark.parametrize("filename", ["Chart.yaml", "Chart.lock"])
@pytest.mark.parametrize("version,expected", [
    ("1.2.3-rc.1 || 2.x", "pkg:helm/widget@1.2.3-rc.1%20%7C%7C%202.x"),
    ("1.2.3+build.1 || 2.X", "pkg:helm/widget@1.2.3%2Bbuild.1%20%7C%7C%202.X"),
    ("1.2.3+build.1, 2.x", "pkg:helm/widget@1.2.3%2Bbuild.1%2C%202.x"),
    ("1.2.3-rc.1 2.X", "pkg:helm/widget@1.2.3-rc.1%202.X"),
    ("1.2.3+build.1,1.x", "pkg:helm/widget@1.2.3%2Bbuild.1%2C1.x"),
])
def test_chart_compound_constraint(
    tmp_path: Path, filename: str, version: str, expected: str,
) -> None:
    path = tmp_path / filename
    path.write_text(f"dependencies:\n  - name: widget\n    version: '{version}'\n")

    (dep,) = parse(path)
    assert dep.pin_style == PinStyle.RANGE
    assert dep.version == version
    assert dep.purl == expected
    assert unquote(dep.purl.split("@", 1)[1]) == version


@pytest.mark.parametrize("version,style", [
    ("^ 1.2.3", PinStyle.CARET),
    ("~ 1.2.3", PinStyle.TILDE),
    ("^1.2.3 <2.0.0", PinStyle.RANGE),
])
def test_chart_operator_spacing(tmp_path: Path, version: str, style: PinStyle) -> None:
    path = tmp_path / "Chart.yaml"
    path.write_text(f"dependencies:\n  - name: widget\n    version: '{version}'\n")

    (dep,) = parse(path)
    assert dep.pin_style == style
    assert dep.version == version
