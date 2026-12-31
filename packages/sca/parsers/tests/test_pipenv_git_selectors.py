"""Git selector precedence shared by Pipfile and Pipfile.lock."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers import pipfile, pipfile_lock


@pytest.mark.parametrize("locked", [False, True], ids=["manifest", "lock"])
@pytest.mark.parametrize(
    ("ref", "rev", "tag", "branch", "expected"),
    [
        (" refs/heads/Main ", "abc", "v2", "dev", " refs/heads/Main "),
        (True, "abc", "v2", "dev", "abc"),
        (" \t", 42, "v2", "dev", "v2"),
        ("", ["abc"], " ", "feature/Foo", "feature/Foo"),
        (" ", True, 42, "\t", None),
        ("", "", "", "", None),
    ],
)
def test_git_selector_precedence(
    tmp_path: Path, locked: bool, ref: object, rev: object, tag: object,
    branch: str, expected: str | None,
) -> None:
    entry = {
        "git": "https://example.invalid/repo.git",
        "ref": ref, "rev": rev, "tag": tag, "branch": branch,
        "version": "==1.0",
    }
    if locked:
        path = tmp_path / "Pipfile.lock"
        path.write_text(json.dumps({"develop": {"My_Pkg": entry}}), encoding="utf-8")
        dep, = pipfile_lock.parse(path)
    else:
        path = tmp_path / "Pipfile"
        fields = ", ".join(f"{key} = {json.dumps(value)}" for key, value in entry.items())
        path.write_text(f"[dev-packages]\nMy_Pkg = {{ {fields} }}\n", encoding="utf-8")
        dep, = pipfile.parse(path)

    assert dep.version == expected
    assert dep.purl == "pkg:pypi/my-pkg" + (f"@{expected}" if expected else "")
    assert dep.pin_style is PinStyle.GIT
    assert dep.scope == "dev"
    assert dep.declared_in == path
    assert dep.is_lockfile is locked
    assert dep.direct is not locked
