"""Tests for the NuGet parser (.csproj + packages.config + packages.lock.json)."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.nuget import (
    _spec_corridor,
    parse_lockfile,
    parse_msbuild_project,
    parse_packages_config,
)


def _write(tmp_path: Path, body: str, name: str) -> Path:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# .csproj — modern SDK-style
# ---------------------------------------------------------------------------

def test_csproj_attribute_form(tmp_path: Path) -> None:
    body = """\
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Serilog" Version="3.1.0" />
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    by_name = {d.name: d for d in parse_msbuild_project(p)}
    assert "Newtonsoft.Json" in by_name
    assert by_name["Newtonsoft.Json"].version == "13.0.1"


def test_csproj_child_element_version(tmp_path: Path) -> None:
    """Some projects use ``<Version>X</Version>`` as a child."""
    body = """\
<Project>
  <ItemGroup>
    <PackageReference Include="Foo">
      <Version>1.2.3</Version>
    </PackageReference>
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    deps = parse_msbuild_project(p)
    assert len(deps) == 1
    assert deps[0].version == "1.2.3"


def test_versionless_ref_resolved_via_directory_build_targets(
    tmp_path: Path,
) -> None:
    """IdentityServer4 pattern: the csproj has version-less
    ``<PackageReference Include="X"/>`` and the version lives in an ancestor
    ``Directory.Build.targets`` as ``<PackageReference Update="X" Version="Y"/>``.
    The resolver must walk ``.targets`` (not just ``.props``) and honour
    ``Update=`` rows — otherwise the dep is dropped as unversionable."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Build.targets").write_text(
        "<Project>\n"
        "  <ItemGroup>\n"
        '    <PackageReference Update="IdentityModel" Version="4.1.1" />\n'
        '    <PackageReference Update="Newtonsoft.Json" Version="12.0.2" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    proj = tmp_path / "src" / "App"
    proj.mkdir(parents=True)
    csproj = proj / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <ItemGroup>\n"
        '    <PackageReference Include="IdentityModel" />\n'
        '    <PackageReference Include="Newtonsoft.Json" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    by = {d.name: d for d in parse_msbuild_project(csproj)}
    assert by["IdentityModel"].version == "4.1.1"
    assert by["Newtonsoft.Json"].version == "12.0.2"
    # source_extra['resolved_in'] tells harden / bumper where the version
    # actually lives so the patch is routed to the .targets file, not the
    # csproj (which holds no Version to update).
    targets = str(tmp_path / "Directory.Build.targets")
    assert by["IdentityModel"].source_extra["resolved_in"] == targets
    assert by["Newtonsoft.Json"].source_extra["resolved_in"] == targets


def test_cpm_central_dep_records_resolved_in(tmp_path: Path) -> None:
    """A CPM dep resolved from Directory.Packages.props records that file in
    source_extra['resolved_in'] so harden routes the patch there."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Packages.props").write_text(
        '<Project>\n'
        '  <PropertyGroup>'
        '<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>'
        '</PropertyGroup>\n'
        '  <ItemGroup>'
        '<PackageVersion Include="Newtonsoft.Json" Version="13.0.1" />'
        '</ItemGroup>\n'
        '</Project>\n',
        encoding="utf-8",
    )
    proj = tmp_path / "src" / "App"
    proj.mkdir(parents=True)
    csproj = proj / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        '  <PropertyGroup>'
        '<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>'
        '</PropertyGroup>\n'
        '  <ItemGroup>'
        '<PackageReference Include="Newtonsoft.Json" />'
        '</ItemGroup>\n'
        '</Project>\n',
        encoding="utf-8",
    )
    deps = list(parse_msbuild_project(csproj))
    nj = next(d for d in deps if d.name == "Newtonsoft.Json")
    assert nj.source_extra["origin"] == "cpm_central"
    assert nj.source_extra["resolved_in"] == str(tmp_path / "Directory.Packages.props")


def test_inline_dep_has_no_resolved_in(tmp_path: Path) -> None:
    """A normal inline ``<PackageReference Include="X" Version="Y"/>`` dep
    does NOT set resolved_in — its version lives in the csproj itself."""
    (tmp_path / ".git").mkdir()
    csproj = tmp_path / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        '  <ItemGroup>'
        '<PackageReference Include="Newtonsoft.Json" Version="13.0.1"/>'
        '</ItemGroup>\n'
        '</Project>\n',
        encoding="utf-8",
    )
    nj = next(d for d in parse_msbuild_project(csproj))
    assert nj.source_extra["origin"] == "inline_version"
    assert "resolved_in" not in nj.source_extra


def test_cpm_global_dep_records_resolved_in(tmp_path: Path) -> None:
    """GlobalPackageReference (cpm_global) deps also need resolved_in so
    harden routes the patch to Directory.Packages.props, not the csproj."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Packages.props").write_text(
        '<Project>\n'
        '  <PropertyGroup>'
        '<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>'
        '</PropertyGroup>\n'
        '  <ItemGroup>'
        '<GlobalPackageReference Include="Newtonsoft.Json" Version="13.0.1"/>'
        '</ItemGroup>\n'
        '</Project>\n', encoding="utf-8")
    proj = tmp_path / "src" / "App"
    proj.mkdir(parents=True)
    csproj = proj / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        '  <PropertyGroup>'
        '<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>'
        '</PropertyGroup>\n'
        '</Project>\n', encoding="utf-8")
    nj = next(d for d in parse_msbuild_project(csproj) if d.name == "Newtonsoft.Json")
    assert nj.source_extra["origin"] == "cpm_global"
    assert nj.source_extra["resolved_in"] == str(tmp_path / "Directory.Packages.props")


def test_directory_build_targets_wins_over_props(tmp_path: Path) -> None:
    """MSBuild import order: Directory.Build.targets is auto-imported AFTER
    the project AND after Directory.Build.props, so it wins for the same
    package — resolved_in must point at .targets, not .props."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Build.props").write_text(
        '<Project><ItemGroup>'
        '<PackageReference Update="X" Version="1.0.0"/>'
        '</ItemGroup></Project>\n', encoding="utf-8")
    (tmp_path / "Directory.Build.targets").write_text(
        '<Project><ItemGroup>'
        '<PackageReference Update="X" Version="2.0.0"/>'
        '</ItemGroup></Project>\n', encoding="utf-8")
    proj = tmp_path / "src" / "App"
    proj.mkdir(parents=True)
    csproj = proj / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        '<PackageReference Include="X"/></ItemGroup></Project>\n',
        encoding="utf-8")
    x = next(d for d in parse_msbuild_project(csproj) if d.name == "X")
    assert x.version == "2.0.0", f"targets value must win, got {x.version}"
    assert x.source_extra["resolved_in"] == str(tmp_path / "Directory.Build.targets")


def test_central_version_via_msbuild_property(tmp_path: Path) -> None:
    """A central ``Update=`` version given as an MSBuild property defined in the
    SAME file resolves; a floating-wildcard property stays unresolved (a
    ``3.1.0-*`` self-ref isn't a pinnable version)."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Build.targets").write_text(
        "<Project>\n"
        "  <PropertyGroup>\n"
        "    <FooVersion>2.3.4</FooVersion>\n"
        "    <SelfVersion>9.9.9-*</SelfVersion>\n"
        "  </PropertyGroup>\n"
        "  <ItemGroup>\n"
        '    <PackageReference Update="Foo" Version="$(FooVersion)" />\n'
        '    <PackageReference Update="SelfPkg" Version="$(SelfVersion)" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    proj = tmp_path / "src"
    proj.mkdir()
    csproj = proj / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
        '    <PackageReference Include="Foo" />\n'
        '    <PackageReference Include="SelfPkg" />\n'
        "  </ItemGroup>\n</Project>\n",
        encoding="utf-8",
    )
    by = {d.name: d for d in parse_msbuild_project(csproj)}
    assert by["Foo"].version == "2.3.4"
    assert "SelfPkg" not in by   # floating $(SelfVersion)=9.9.9-* → unresolved


def test_shared_framework_ref_skipped_silently(tmp_path: Path, caplog) -> None:
    """A version-less ``Microsoft.AspNetCore.*`` ref is framework-provided, so
    it's skipped silently (no parser warning); a real version-less ref still
    surfaces a warning."""
    import logging
    csproj = tmp_path / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
        '    <PackageReference Include="Microsoft.AspNetCore.Authentication.'
        'OpenIdConnect" />\n'
        '    <PackageReference Include="Some.Real.Package" />\n'
        "  </ItemGroup>\n</Project>\n",
        encoding="utf-8",
    )
    caplog.set_level(logging.WARNING, logger="sca.parsers.nuget")
    parse_msbuild_project(csproj)
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "Some.Real.Package" in msgs
    assert "Microsoft.AspNetCore" not in msgs


def test_csproj_namespaced(tmp_path: Path) -> None:
    """Legacy projects with the MSBuild XML namespace."""
    body = """\
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup>
    <PackageReference Include="OldPkg" Version="1.0.0" />
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    deps = parse_msbuild_project(p)
    assert len(deps) == 1
    assert deps[0].name == "OldPkg"


def test_csproj_private_assets_marks_build(tmp_path: Path) -> None:
    body = """\
<Project>
  <ItemGroup>
    <PackageReference Include="Analyzer.Pkg" Version="1.0.0"
                      PrivateAssets="all" />
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    deps = parse_msbuild_project(p)
    assert deps[0].scope == "build"


@pytest.mark.parametrize("namespace", [
    "",
    ' xmlns="http://schemas.microsoft.com/developer/msbuild/2003"',
])
@pytest.mark.parametrize(("metadata", "scope"), [
    ("<PrivateAssets> ALL </PrivateAssets>", "build"),
    ("<PrivateAssets>compile</PrivateAssets>", "main"),
    ('<PrivateAssets Condition="$(IsTest)">all</PrivateAssets>', "main"),
    ("<PrivateAssets />", "main"),
])
def test_csproj_private_assets_child(
    tmp_path: Path, namespace: str, metadata: str, scope: str,
) -> None:
    body = f"""\
<Project{namespace}>
  <ItemGroup>
    <PackageReference Include="Analyzer.Pkg">
      {metadata}
      <Version>1.0.0</Version>
    </PackageReference>
  </ItemGroup>
</Project>
"""
    dep, = parse_msbuild_project(_write(tmp_path, body, "App.csproj"))
    assert dep.scope == scope
    assert dep.version == "1.0.0"
    assert dep.source_extra["origin"] == "inline_version_child"


def test_csproj_exact_pin_brackets(tmp_path: Path) -> None:
    body = """\
<Project>
  <ItemGroup>
    <PackageReference Include="Foo" Version="[1.2.3]" />
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    deps = parse_msbuild_project(p)
    assert deps[0].pin_style is PinStyle.EXACT
    assert deps[0].version == "1.2.3"


def test_csproj_range_brackets(tmp_path: Path) -> None:
    body = """\
<Project>
  <ItemGroup>
    <PackageReference Include="Foo" Version="[1.0,2.0)" />
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    deps = parse_msbuild_project(p)
    assert deps[0].pin_style is PinStyle.RANGE


def test_csproj_minimum_form(tmp_path: Path) -> None:
    """``Version="1.2.3"`` (no brackets) is NuGet's "≥1.2.3" — RANGE."""
    body = """\
<Project>
  <ItemGroup>
    <PackageReference Include="Foo" Version="1.2.3" />
  </ItemGroup>
</Project>
"""
    p = _write(tmp_path, body, "App.csproj")
    deps = parse_msbuild_project(p)
    assert deps[0].pin_style is PinStyle.RANGE
    assert deps[0].version == "1.2.3"


def test_csproj_invalid_xml_returns_empty(tmp_path: Path) -> None:
    p = _write(tmp_path, "<Project><ItemGroup></Project>", "App.csproj")
    assert parse_msbuild_project(p) == []


@pytest.mark.parametrize("spec", [
    "(1.2.3)",   # exclusive on both sides + single value = empty interval
    "[1.2.3)",   # inclusive lower, exclusive upper, single value = empty
    "(1.2.3]",   # exclusive lower, inclusive upper, single value = empty
])
def test_csproj_pathological_brackets_classified_unknown(
    tmp_path: Path, spec: str,
) -> None:
    """Only ``[V]`` (both inclusive, single value) is a valid
    EXACT pin per the NuGet version-range spec. The pathological one-value forms
    ``(V)`` / ``[V)`` / ``(V]`` describe empty intervals and
    must NOT be classified as EXACT — otherwise the harden
    planner would treat a malformed manifest entry as a
    concrete pinned version and propagate the bad version
    downstream. Pre-fix: ``_classify_version_spec`` extracted
    both bracket tokens but ignored them, returning EXACT
    whenever the regex matched a single value. Post-fix:
    bracket tokens are checked; non-``[..]`` single-value forms
    return ``PinStyle.UNKNOWN``."""
    from packages.sca.parsers.nuget import _classify_version_spec

    style, version = _classify_version_spec(spec)
    assert style is PinStyle.UNKNOWN, (
        f"pathological spec {spec!r} classified as {style!r} "
        f"(should be UNKNOWN); version={version!r}"
    )
    # No concrete version pinned — the planner gets nothing to
    # mistake for a real version.
    assert version is None, (
        f"pathological spec {spec!r} returned version={version!r} "
        f"(should be None to prevent downstream propagation)"
    )


def test_csproj_canonical_single_value_still_exact(
    tmp_path: Path,
) -> None:
    """Companion to the pathological-bracket test: ``[1.2.3]``
    (the ONLY valid single-value form per spec) must still be
    classified as EXACT. Pins the regression-fix didn't
    over-correct into rejecting valid input."""
    from packages.sca.parsers.nuget import _classify_version_spec

    style, version = _classify_version_spec("[1.2.3]")
    assert style is PinStyle.EXACT
    assert version == "1.2.3"


# ---------------------------------------------------------------------------
# _spec_corridor — version_floor / version_ceiling from range specs
# ---------------------------------------------------------------------------

def test_corridor_closed_range() -> None:
    assert _spec_corridor("[1.0,2.0)") == ("1.0", "2.0")


def test_corridor_open_lower() -> None:
    assert _spec_corridor("(,2.0]") == (None, "2.0")


def test_corridor_open_upper() -> None:
    assert _spec_corridor("[1.5,)") == ("1.5", None)


def test_corridor_plain_minimum_is_floor() -> None:
    """Plain ``1.2.3`` is NuGet's implicit ``>=1.2.3``."""
    assert _spec_corridor("1.2.3") == ("1.2.3", None)


def test_corridor_exact_pin_has_no_corridor() -> None:
    assert _spec_corridor("[1.2.3]") == (None, None)


def test_corridor_garbage_and_empty() -> None:
    assert _spec_corridor(None) == (None, None)
    assert _spec_corridor("") == (None, None)
    assert _spec_corridor("not a version!") == (None, None)
    assert _spec_corridor("[" + " " * 500) == (None, None)  # length bound


def test_msbuild_range_dep_carries_corridor(tmp_path: Path) -> None:
    body = (
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        '<PackageReference Include="Foo" Version="[1.0,2.0)" />'
        '<PackageReference Include="Bar" Version="[1.2.3]" />'
        "</ItemGroup></Project>"
    )
    p = _write(tmp_path, body, "app.csproj")
    deps = {d.name: d for d in parse_msbuild_project(p)}
    assert deps["Foo"].version_floor == "1.0"
    assert deps["Foo"].version_ceiling == "2.0"
    assert deps["Bar"].version_floor is None
    assert deps["Bar"].version_ceiling is None


def test_classify_version_spec_shape_unchanged() -> None:
    """Existing 2-tuple contract stays intact (tests + siblings
    unpack it as ``pin, bare``)."""
    from packages.sca.parsers.nuget import _classify_version_spec

    assert _classify_version_spec("[1.2.3]") == (PinStyle.EXACT, "1.2.3")
    pin, bare = _classify_version_spec("[1.0,2.0)")
    assert pin is PinStyle.RANGE and bare == "1.0"


@pytest.mark.parametrize(("spec", "version", "encoded", "floor", "ceiling"), [
    ("[1.0,2.0]", "1.0", "1.0", "1.0", "2.0"),
    ("(1.0, 2.0]", "2.0", "2.0", "1.0", "2.0"),
    ("(1.0, 2.0)", "(1.0, 2.0)", "%281.0%2C%202.0%29", "1.0", "2.0"),
    ("(1.0,)", "(1.0,)", "%281.0%2C%29", "1.0", None),
    ("(,2.0)", "(,2.0)", "%28%2C2.0%29", None, "2.0"),
])
def test_manifest_interval_endpoints(
    tmp_path: Path, spec: str, version: str, encoded: str,
    floor: str | None, ceiling: str | None,
) -> None:
    (tmp_path / ".git").mkdir()
    central = _write(
        tmp_path,
        '<Project><PropertyGroup><ManagePackageVersionsCentrally>true'
        '</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup>'
        f'<GlobalPackageReference Include="Global" Version="{spec}"/>'
        '</ItemGroup></Project>',
        "Directory.Packages.props",
    )
    project = _write(
        tmp_path,
        '<Project><ItemGroup><PackageReference Include="Inline" '
        f'PrivateAssets="all" Version="{spec}"/></ItemGroup></Project>',
        "App.csproj",
    )
    config = _write(
        tmp_path, f'<packages><package id="Legacy" version="{spec}"/></packages>',
        "packages.config",
    )
    deps = {d.name: d for d in parse_msbuild_project(project)}
    assert deps["Inline"].scope == "build"
    assert deps["Inline"].source_extra["origin"] == "inline_version"
    assert deps["Global"].source_extra["origin"] == "cpm_global"
    assert deps["Global"].source_extra["resolved_in"] == str(central)
    (legacy,) = parse_packages_config(config)
    for dep in (deps["Inline"], deps["Global"], legacy):
        assert dep.pin_style is PinStyle.RANGE
        assert (dep.version_floor, dep.version_ceiling) == (floor, ceiling)
        assert dep.version == version
        assert dep.purl == f"pkg:nuget/{dep.name}@{encoded}"


@pytest.mark.parametrize("spec", ["(1.0]", "$(PackageVersion)", "(1,2,3)"])
def test_unknown_spec_keeps_verbatim_purl(tmp_path: Path, spec: str) -> None:
    config = _write(
        tmp_path, f'<packages><package id="Foo" version="{spec}"/></packages>',
        "packages.config",
    )
    (dep,) = parse_packages_config(config)
    assert dep.pin_style is PinStyle.UNKNOWN
    assert dep.version == spec
    assert dep.purl == f"pkg:nuget/Foo@{spec}"


# ---------------------------------------------------------------------------
# packages.config — legacy
# ---------------------------------------------------------------------------

def test_packages_config_basic(tmp_path: Path) -> None:
    body = """\
<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="13.0.1" />
  <package id="Serilog" version="3.1.0" />
</packages>
"""
    p = _write(tmp_path, body, "packages.config")
    deps = parse_packages_config(p)
    assert {d.name for d in deps} == {"Newtonsoft.Json", "Serilog"}


def test_packages_config_range_dep_carries_corridor(tmp_path: Path) -> None:
    p = _write(
        tmp_path,
        '<packages><package id="Baz" version="[2.0,3.0)" /></packages>',
        "packages.config",
    )
    (dep,) = parse_packages_config(p)
    assert dep.version_floor == "2.0"
    assert dep.version_ceiling == "3.0"


# ---------------------------------------------------------------------------
# packages.lock.json — lockfile
# ---------------------------------------------------------------------------

def test_lockfile_direct_vs_transitive(tmp_path: Path) -> None:
    body = """\
{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.1, )",
        "resolved": "13.0.1"
      },
      "Microsoft.Foo": {
        "type": "Transitive",
        "resolved": "5.0.0"
      }
    }
  }
}
"""
    p = _write(tmp_path, body, "packages.lock.json")
    deps = parse_lockfile(p)
    by_name = {d.name: d for d in deps}
    assert by_name["Newtonsoft.Json"].direct is True
    assert by_name["Microsoft.Foo"].direct is False
    assert by_name["Newtonsoft.Json"].pin_style is PinStyle.EXACT


@pytest.mark.parametrize("kind", [1, True, ["Direct"], {"type": "Direct"}])
def test_lockfile_non_string_type(tmp_path: Path, kind: object) -> None:
    import json

    body = json.dumps({"dependencies": {
        "net6.0": {
            "Before": {"type": "Direct", "resolved": "1.0.0"},
            "Unknown": {"type": kind, "resolved": "2.0.0"},
            "After": {"type": "Transitive", "resolved": "3.0.0"},
        },
        "net8.0": {
            "Before": {"type": kind, "resolved": "1.0.0"},
            "Unknown": {"type": " Direct ", "resolved": "2.1.0"},
        },
    }})
    deps = parse_lockfile(_write(tmp_path, body, "packages.lock.json"))
    assert [(d.name, d.version, d.direct) for d in deps] == [
        ("Before", "1.0.0", True),
        ("Unknown", "2.0.0", False),
        ("After", "3.0.0", False),
        ("Unknown", "2.1.0", True),
    ]
    assert "type=''" in deps[1].parser_confidence.reason


def test_lockfile_dedup_across_targets(tmp_path: Path) -> None:
    """Same dep present in multiple target frameworks — emit once."""
    body = """\
{
  "dependencies": {
    "net8.0": {"Foo": {"type": "Direct", "resolved": "1.0.0"}},
    "net6.0": {"Foo": {"type": "Direct", "resolved": "1.0.0"}}
  }
}
"""
    p = _write(tmp_path, body, "packages.lock.json")
    deps = parse_lockfile(p)
    assert len(deps) == 1


@pytest.mark.parametrize("first, second", [
    ("Transitive", "Direct"),
    ("Direct", "Transitive"),
])
def test_lockfile_direct_in_any_target(tmp_path: Path, first: str, second: str) -> None:
    import json

    body = json.dumps({"dependencies": {
        "net6.0": {
            "Foo": {"type": first, "resolved": "1.0.0"},
            "Bar": {"type": "Transitive", "resolved": "1.0.0"},
        },
        "net8.0": {"Foo": {"type": second, "resolved": "1.0.0"}},
        "net9.0": {"Foo": {"type": "Transitive", "resolved": "2.0.0"}},
    }})
    deps = parse_lockfile(_write(tmp_path, body, "packages.lock.json"))
    assert [(d.name, d.version, d.direct) for d in deps] == [
        ("Foo", "1.0.0", True),
        ("Bar", "1.0.0", False),
        ("Foo", "2.0.0", False),
    ]
    assert "type='direct'" in deps[0].parser_confidence.reason


# ---------------------------------------------------------------------------
# Discovery → parser dispatch
# ---------------------------------------------------------------------------

def test_dispatch_csproj_via_suffix(tmp_path: Path) -> None:
    from packages.sca.discovery import find_manifests
    from packages.sca.parsers import parse_manifest as dispatch
    repo = tmp_path / "dotnet-proj"
    repo.mkdir()
    (repo / "App.csproj").write_text(
        '<Project><ItemGroup>'
        '<PackageReference Include="Foo" Version="1.0.0" />'
        '</ItemGroup></Project>',
        encoding="utf-8",
    )
    manifests = find_manifests(repo)
    csproj = next(m for m in manifests if m.path.suffix == ".csproj")
    assert csproj.ecosystem == "NuGet"
    deps = dispatch(csproj)
    assert deps and deps[0].name == "Foo"


def test_dispatch_lockfile_via_filename(tmp_path: Path) -> None:
    from packages.sca.discovery import find_manifests
    from packages.sca.parsers import parse_manifest as dispatch
    repo = tmp_path / "dotnet-proj"
    repo.mkdir()
    (repo / "packages.lock.json").write_text(
        '{"dependencies":{"net8":{"Foo":{"type":"Direct","resolved":"1.0"}}}}',
        encoding="utf-8",
    )
    manifests = find_manifests(repo)
    lock = next(m for m in manifests if m.path.name == "packages.lock.json")
    assert lock.ecosystem == "NuGet"
    deps = dispatch(lock)
    assert deps and deps[0].name == "Foo"


# ---------------------------------------------------------------------------
# Central Package Management (CPM) — Directory.Packages.props resolution
# ---------------------------------------------------------------------------

def _cpm_setup(
    tmp_path: Path, csproj_body: str, cpm_body: str,
    *, sub_dir: str = "",
    inner_cpm_body: str = "",
    use_git: bool = True,
) -> Path:
    """Build a CPM-shaped test repo. ``cpm_body`` is the root
    Directory.Packages.props; ``inner_cpm_body`` (when set) goes
    in ``sub_dir`` for hierarchical-resolution tests.

    A ``.git`` directory is created at the repo root to bound the
    ``find_cpm_chain`` walk — without it, the chain walks all
    the way to the filesystem root and may accidentally pick up
    /tmp/Directory.Packages.props from a parallel test run.
    """
    if use_git:
        (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "Directory.Packages.props").write_text(
        cpm_body, encoding="utf-8",
    )
    csproj_dir = tmp_path / sub_dir if sub_dir else tmp_path
    csproj_dir.mkdir(parents=True, exist_ok=True)
    if inner_cpm_body:
        (csproj_dir / "Directory.Packages.props").write_text(
            inner_cpm_body, encoding="utf-8",
        )
    csproj = csproj_dir / "App.csproj"
    csproj.write_text(csproj_body, encoding="utf-8")
    return csproj


def test_cpm_resolves_versionless_package_reference(tmp_path: Path):
    """Modern .NET pattern: csproj has no Version attribute, the
    version comes from Directory.Packages.props. Pre-fix SCA
    silently dropped these; post-fix the CPM lookup resolves them."""
    # Reset the CPM parse cache so this test's writes are seen
    # fresh — without this, a sibling test could pre-populate
    # the cache.
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()

    csproj = _cpm_setup(
        tmp_path,
        csproj_body="""\
<Project>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" />
  </ItemGroup>
</Project>
""",
        cpm_body="""\
<Project>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
""",
    )
    deps = parse_msbuild_project(csproj)
    assert len(deps) == 1
    assert deps[0].name == "Newtonsoft.Json"
    assert deps[0].version == "13.0.3"
    assert deps[0].source_extra.get("origin") == "cpm_central"


def test_csproj_inline_version_overrides_cpm(tmp_path: Path):
    """Precedence: csproj inline Version dominates over CPM
    entry, matching MSBuild's resolution. Pre-CPM-era projects
    that adopted CPM partial typically rely on this."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()
    csproj = _cpm_setup(
        tmp_path,
        csproj_body="""\
<Project>
  <ItemGroup>
    <PackageReference Include="X" Version="2.0.0" />
  </ItemGroup>
</Project>
""",
        cpm_body="""\
<Project>
  <ItemGroup>
    <PackageVersion Include="X" Version="1.0.0" />
  </ItemGroup>
</Project>
""",
    )
    deps = parse_msbuild_project(csproj)
    assert deps[0].version == "2.0.0"
    assert deps[0].source_extra.get("origin") == "inline_version"


def test_version_override_takes_precedence_over_cpm(tmp_path: Path):
    """``<PackageReference Include="X" VersionOverride="9.9.9" />``
    is the documented escape hatch for per-csproj overrides of
    a CPM-managed version. Resolver must honour."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()
    csproj = _cpm_setup(
        tmp_path,
        csproj_body="""\
<Project>
  <ItemGroup>
    <PackageReference Include="X" VersionOverride="9.9.9" />
  </ItemGroup>
</Project>
""",
        cpm_body="""\
<Project>
  <ItemGroup>
    <PackageVersion Include="X" Version="1.0.0" />
  </ItemGroup>
</Project>
""",
    )
    deps = parse_msbuild_project(csproj)
    assert deps[0].version == "9.9.9"
    assert deps[0].source_extra.get("origin") == "version_override"


def test_inner_cpm_overrides_outer(tmp_path: Path):
    """Hierarchical: a Directory.Packages.props at ``src/MyLib/``
    overrides a Directory.Packages.props at the repo root for the
    same package name."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()
    csproj = _cpm_setup(
        tmp_path,
        csproj_body="""\
<Project>
  <ItemGroup>
    <PackageReference Include="X" />
  </ItemGroup>
</Project>
""",
        cpm_body="""\
<Project>
  <ItemGroup><PackageVersion Include="X" Version="1.0.0" /></ItemGroup>
</Project>
""",
        sub_dir="src/MyLib",
        inner_cpm_body="""\
<Project>
  <ItemGroup><PackageVersion Include="X" Version="2.0.0" /></ItemGroup>
</Project>
""",
    )
    deps = parse_msbuild_project(csproj)
    assert deps[0].version == "2.0.0"


def test_global_package_reference_auto_emitted(tmp_path: Path):
    """``<GlobalPackageReference>`` is forcibly included in
    every csproj in the solution. The resolver emits these as
    Dependency rows even when the csproj never explicitly
    references the package."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()
    csproj = _cpm_setup(
        tmp_path,
        csproj_body="""\
<Project>
  <ItemGroup>
    <PackageReference Include="X" />
  </ItemGroup>
</Project>
""",
        cpm_body="""\
<Project>
  <ItemGroup>
    <PackageVersion Include="X" Version="1.0.0" />
    <GlobalPackageReference Include="Microsoft.SourceLink.GitHub" Version="1.1.1" />
  </ItemGroup>
</Project>
""",
    )
    deps = parse_msbuild_project(csproj)
    by_name = {d.name: d for d in deps}
    assert "X" in by_name
    assert "Microsoft.SourceLink.GitHub" in by_name
    assert by_name["Microsoft.SourceLink.GitHub"].version == "1.1.1"
    assert by_name["Microsoft.SourceLink.GitHub"].source_extra.get("origin") == "cpm_global"


def test_directory_build_props_provides_version_for_csproj(
    tmp_path: Path,
):
    """Pre-CPM convention: a versionless ``<PackageReference>`` in
    csproj can pull its version from an inherited
    ``Directory.Build.props`` with a versioned PackageReference
    of the same name. SCA must read that path so projects that
    haven't migrated to CPM yet still get full coverage."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()

    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Build.props").write_text(
        """\
<Project>
  <ItemGroup>
    <PackageReference Include="Microsoft.SourceLink.GitHub" Version="1.0.0" />
  </ItemGroup>
</Project>
""", encoding="utf-8",
    )
    csproj = tmp_path / "App.csproj"
    csproj.write_text(
        """\
<Project>
  <ItemGroup>
    <PackageReference Include="Microsoft.SourceLink.GitHub" />
  </ItemGroup>
</Project>
""", encoding="utf-8",
    )
    deps = parse_msbuild_project(csproj)
    assert len(deps) == 1
    assert deps[0].name == "Microsoft.SourceLink.GitHub"
    assert deps[0].version == "1.0.0"
    # Origin labels it ``cpm_central`` because the resolver treats
    # Directory.Build.props PackageReference entries as
    # central-declaration-equivalent (it's the same mechanism
    # MSBuild uses for auto-import). The bumper rewriter will
    # disambiguate the actual file at write time.
    assert deps[0].source_extra.get("origin") == "cpm_central"


def test_cpm_overrides_directory_build_props_for_same_dir(tmp_path: Path):
    """Within the same directory, Directory.Packages.props (CPM)
    is applied AFTER Directory.Build.props — so CPM's
    PackageVersion overrides the inherited PackageReference's
    Version when both declare the same package name. Matches
    MSBuild import order."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()

    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Build.props").write_text(
        """\
<Project>
  <ItemGroup>
    <PackageReference Include="X" Version="1.0.0" />
  </ItemGroup>
</Project>
""", encoding="utf-8",
    )
    (tmp_path / "Directory.Packages.props").write_text(
        """\
<Project>
  <ItemGroup>
    <PackageVersion Include="X" Version="2.0.0" />
  </ItemGroup>
</Project>
""", encoding="utf-8",
    )
    csproj = tmp_path / "App.csproj"
    csproj.write_text(
        """\
<Project>
  <ItemGroup>
    <PackageReference Include="X" />
  </ItemGroup>
</Project>
""", encoding="utf-8",
    )
    deps = parse_msbuild_project(csproj)
    assert deps[0].version == "2.0.0"


def test_cpm_disabled_returns_to_inline_only(tmp_path: Path):
    """``<ManagePackageVersionsCentrally>false</>`` disables CPM
    even when the file is present. The csproj's versionless
    PackageReference becomes unresolvable; we skip it and the
    test verifies no Dependency is emitted."""
    from packages.sca.parsers.directory_packages_props import (
        _reset_cache_for_tests,
    )
    _reset_cache_for_tests()
    csproj = _cpm_setup(
        tmp_path,
        csproj_body="""\
<Project>
  <ItemGroup>
    <PackageReference Include="X" />
    <PackageReference Include="Y" Version="2.0.0" />
  </ItemGroup>
</Project>
""",
        cpm_body="""\
<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="X" Version="1.0.0" />
  </ItemGroup>
</Project>
""",
    )
    deps = parse_msbuild_project(csproj)
    names = {d.name for d in deps}
    assert names == {"Y"}    # X dropped — CPM disabled, no inline



def test_cpm_global_range_spec_classified(tmp_path: Path) -> None:
    """A GlobalPackageReference carrying a bracket range must go through
    the same spec classification as inline references — the default
    EXACT pin recorded the raw range string as a pinned version."""
    (tmp_path / ".git").mkdir()
    (tmp_path / "Directory.Packages.props").write_text(
        '<Project>\n'
        '  <PropertyGroup>'
        '<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>'
        '</PropertyGroup>\n'
        '  <ItemGroup>'
        '<GlobalPackageReference Include="RangePkg" Version="[1.0,2.0)"/>'
        '<GlobalPackageReference Include="ExactPkg" Version="[13.0.1]"/>'
        '</ItemGroup>\n'
        '</Project>\n', encoding="utf-8")
    proj = tmp_path / "src" / "App"
    proj.mkdir(parents=True)
    csproj = proj / "App.csproj"
    csproj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        '  <PropertyGroup>'
        '<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>'
        '</PropertyGroup>\n'
        '</Project>\n', encoding="utf-8")
    deps = {d.name: d for d in parse_msbuild_project(csproj)}
    rng = deps["RangePkg"]
    assert rng.pin_style is PinStyle.RANGE
    assert (rng.version_floor, rng.version_ceiling) == ("1.0", "2.0")
    # Other direction: an exact single-value bracket stays EXACT with
    # the bare version, exactly like the inline-reference path.
    exact = deps["ExactPkg"]
    assert exact.pin_style is PinStyle.EXACT
    assert exact.version == "13.0.1"
