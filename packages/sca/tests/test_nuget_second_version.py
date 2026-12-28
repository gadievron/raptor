"""A package referenced in two versions is resolved in one; say so."""

from __future__ import annotations

from packages.sca.resolvers.nuget import literal_project


def test_second_version_of_a_package_is_named(tmp_path):
    project, skipped = literal_project(
        "<Project><TargetFrameworks>net48;net8.0</TargetFrameworks><ItemGroup>"
        "<PackageReference Include='A' Version='1.0' />"
        "<PackageReference Include='A' Version='2.0' />"
        "<PackageReference Include='B' Version='3.0' />"
        "<PackageReference Include='B' Version='3.0' /></ItemGroup></Project>",
        tmp_path)
    assert project.count("<PackageReference ") == 2
    assert skipped == ("A 2.0",)
