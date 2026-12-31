"""npm and Yarn workspace membership with recursive path patterns."""

import json
from pathlib import Path

import pytest

from packages.sca.parsers._pnpm_catalog import find_npm_workspace_root
from packages.sca.parsers._safe_read import scan_root_context


@pytest.mark.parametrize("yarn", [False, True], ids=["npm", "yarn"])
@pytest.mark.parametrize(("patterns", "directory", "included"), [
    (["a/**/b"], "a/b", True),
    (["a/**/b"], "a/one/two/b", True),
    (["a/*/b"], "a/b", False),
    (["a/*/b"], "a/one/b", True),
    (["a/*/b"], "a/one/two/b", False),
    (["a/**/b/*"], "a/one/b/two/three", False),
    (["a/**/b/*"], "a/one/b/two/b/three", True),
    (["a/**/b/**/c/"], "a/b/one/two/c", True),
    (["a/**", "!a/**/b"], "a/b", False),
    (["a/**", "!a/**/b/*"], "a/one/b/two/three", True),
])
def test_workspace_membership(
    tmp_path: Path, yarn: bool, patterns: list[str], directory: str, included: bool,
) -> None:
    workspaces = {"packages": patterns} if yarn else patterns
    (tmp_path / "package.json").write_text(json.dumps({"workspaces": workspaces}))
    member = tmp_path / directory / "package.json"
    member.parent.mkdir(parents=True)
    member.write_text("{}")

    with scan_root_context(tmp_path):
        assert find_npm_workspace_root(member) == (tmp_path.resolve() if included else None)
