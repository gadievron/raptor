"""RPM version validation and ordering through both comparison APIs."""

import pytest

from packages.sca.versions import VersionError, compare, rpm


@pytest.mark.parametrize(
    "invalid", ["", "  ", "-1", "2:", "2:-1", ":1", "x:1", "\uff19:1", "1" * 33 + ":1"]
)
def test_invalid_rpm_version(invalid: str) -> None:
    for left, right in [(invalid, invalid), (invalid, "1"), ("1", invalid)]:
        with pytest.raises(ValueError):
            rpm.compare(left, right)
        with pytest.raises(VersionError):
            compare("rpm", left, right)


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("2:1-1", "2:1-1", 0),
        ("0:1.02", "1.2", 0),
        ("2:9-9", "10:1-1", -1),
        ("1.9-9", "1.10-1", -1),
        ("1~rc1", "1", -1),
        ("1", "1^git", -1),
        ("1", "1-1", -1),
        ("1-2", "1-10", -1),
    ],
)
def test_rpm_ordering(left: str, right: str, expected: int) -> None:
    assert rpm.compare(left, right) == expected
    assert compare("Red Hat", right, left) == -expected
