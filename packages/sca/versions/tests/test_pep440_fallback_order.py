"""PEP 440 development releases precede their specific target release."""

from itertools import combinations

from packages.sca.versions import pep440


def test_fallback_successive_releases(monkeypatch) -> None:
    monkeypatch.setattr(pep440, "_HAS_PACKAGING", False)
    ordered = (
        "1.0.dev1",
        "1.0a1.dev0",
        "1.0a1",
        "1.0a2.dev0",
        "1.0a2",
        "1.0b1.dev1",
        "1.0rc1",
        "1.0rc1.post0.dev0",
        "1.0rc1.post0",
        "1.0rc1.post1.dev1",
        "1.0rc1.post1",
        "1.0rc2.dev0",
        "1.0",
        "1.0.post0.dev0",
        "1.0.post0",
        "1.0.post1.dev0",
        "1.0.post1.dev1",
        "1.0.post1",
    )
    for earlier, later in combinations(ordered, 2):
        assert pep440.compare(earlier, later) == -1
        assert pep440.compare(later, earlier) == 1
    assert pep440.compare("1.0rc1.post0.dev0", "1.0.0pre1.post0.dev0") == 0
