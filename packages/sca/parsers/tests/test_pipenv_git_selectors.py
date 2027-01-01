"""Git selector precedence shared by Pipfile and Pipfile.lock."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers import pipfile, pipfile_lock


@pytest.mark.parametrize("locked", [False, True], ids=["manifest", "lock"])
@pytest.mark.parametrize(
    ("ref", "rev", "tag", "branch", "expected", "encoded"),
    [
        (" refs/heads/Main ", "abc", "v2", "dev", " refs/heads/Main ", "%20refs%2Fheads%2FMain%20"),
        (True, "abc", "v2", "dev", "abc", "abc"),
        (" \t", 42, "v2", "dev", "v2", "v2"),
        ("", ["abc"], " ", "feature/Foo", "feature/Foo", "feature%2FFoo"),
        ("feature%2FFoo", "", "", "", "feature%2FFoo", "feature%252FFoo"),
        ("v1#é?+@", "", "", "", "v1#é?+@", "v1%23%C3%A9%3F%2B%40"),
        (" ", True, 42, "\t", None, None),
        ("", "", "", "", None, None),
    ],
)
def test_git_selector_precedence(
    tmp_path: Path, locked: bool, ref: object, rev: object, tag: object,
    branch: str, expected: str | None, encoded: str | None,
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
    if encoded is None:
        assert dep.purl == "pkg:pypi/my-pkg"
    else:
        assert dep.purl == f"pkg:pypi/my-pkg@{encoded}"
        assert unquote(dep.purl.partition("@")[2]) == expected
    assert dep.pin_style is PinStyle.GIT
    assert dep.scope == "dev"
    assert dep.declared_in == path
    assert dep.is_lockfile is locked
    assert dep.direct is not locked


@pytest.mark.parametrize("locked", [False, True], ids=["manifest", "lock"])
def test_non_git_version_preserves_local_label(tmp_path: Path, locked: bool) -> None:
    if locked:
        path = tmp_path / "Pipfile.lock"
        path.write_text('{"default": {"pkg": {"version": "==1.0+local"}}}', encoding="utf-8")
        dep, = pipfile_lock.parse(path)
    else:
        path = tmp_path / "Pipfile"
        path.write_text('[packages]\npkg = "==1.0+local"\n', encoding="utf-8")
        dep, = pipfile.parse(path)

    assert dep.version == "1.0+local"
    assert dep.purl == "pkg:pypi/pkg@1.0+local"
