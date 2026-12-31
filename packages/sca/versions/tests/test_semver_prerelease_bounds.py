"""SemVer range endpoints with prerelease identifiers and build metadata."""

import pytest

from packages.sca.versions import semver


@pytest.mark.parametrize("spec,expected", [
    ("^1.2.3-beta+ci", ("1.2.3-beta", "2.0.0")),
    ("~1.2.3-rc.1", ("1.2.3-rc.1", "1.3.0")),
    (">=1.2.3+build-1 <2.0.0-beta+ci", ("1.2.3", "2.0.0-beta")),
    (">1.2.3-rc.2+ci", ("1.2.3-rc.2.0", None)),
    ("<=1.2.3-rc.2", (None, "1.2.3-rc.2.0")),
    ("1.2.3-beta - 1.2.3-rc.2+ci", ("1.2.3-beta", "1.2.3-rc.2.0")),
    (">=1.2.3-rc.2 >=1.2.3-rc.10 <1.2.3 <1.2.3-rc.11",
     ("1.2.3-rc.10", "1.2.3-rc.11")),
])
def test_prerelease_bounds(spec, expected):
    assert semver.bounds(spec) == expected
