"""Physical comment lines terminate pip requirement continuations."""

from pathlib import Path

import pytest

from packages.sca.parsers import requirements


@pytest.mark.parametrize("include_commented", [False, True])
def test_comment_cannot_continue_into_active_pin(tmp_path: Path, include_commented: bool) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("  # optional==1 # note \\\nactive==2\n", encoding="utf-8")
    token = requirements._INCLUDE_COMMENTED.set(include_commented)
    try:
        deps = requirements.parse(path)
    finally:
        requirements._INCLUDE_COMMENTED.reset(token)

    expected = [("active", "2", False)]
    if include_commented:
        expected.insert(0, ("optional", "1", True))
        assert deps[0].inline_comment == "note \\"
    assert [(d.name, d.version, d.commented_out) for d in deps] == expected


@pytest.mark.parametrize("comment", ["# note", "# note \\", "  # note \\"])
def test_comment_ends_pending_continuation(tmp_path: Path, comment: str) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text(f"first==1\\\n{comment}\nsecond==2\n", encoding="utf-8")
    deps = requirements.parse(path)
    assert [(d.name, d.version) for d in deps] == [("first", "1"), ("second", "2")]
