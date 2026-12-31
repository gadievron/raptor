"""Identical operands must still satisfy the ecosystem's version grammar."""

import pytest

from packages.sca.versions import VersionError, compare


@pytest.mark.parametrize("ecosystem,invalid", [
    ("Alpine", "1.2-r"),
    ("ConanCenter", "1.2-"),
    ("vcpkg", "1.2#x"),
])
def test_invalid_version_rejected_even_when_identical(ecosystem, invalid):
    with pytest.raises(VersionError):
        compare(ecosystem, invalid, "1.2")
    with pytest.raises(VersionError):
        compare(ecosystem, invalid, invalid)


@pytest.mark.parametrize("ecosystem,version,equivalent,newer", [
    ("Alpine", "1.2_rc1", "1.2_rc1-r0", "1.2"),
    ("ConanCenter", "v1.1.1t+b2", "1.1.1t", "1.1.1u"),
    ("vcpkg", "2021-06-01#2", "2021.6.1#2", "2021-06-01#3"),
])
def test_valid_version_order(ecosystem, version, equivalent, newer):
    assert compare(ecosystem, version, version) == 0
    assert compare(ecosystem, version, equivalent) == 0
    assert compare(ecosystem, version, newer) == -1
    assert compare(ecosystem, newer, version) == 1
