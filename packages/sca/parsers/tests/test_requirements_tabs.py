"""Whitespace handling for requirements file includes."""

from contextvars import copy_context
from pathlib import Path

import pytest

from packages.sca.parsers import requirements


@pytest.mark.parametrize("prefix", [
    "-r\t", "-c\t", "--requirement\t", "--constraint\t",
    "-r ", "-c ", "--requirement=", "--constraint=",
])
@pytest.mark.parametrize("include_commented", [False, True])
def test_include_dispatch(tmp_path: Path, prefix: str, include_commented: bool) -> None:
    manifest = tmp_path / "requirements.txt"
    base = tmp_path / "base.txt"
    base.write_text("demo==1.0\n", encoding="utf-8")
    (tmp_path / "unused.txt").write_text("unused==2.0\n", encoding="utf-8")
    manifest.write_text(
        f"# {prefix}unused.txt\n{prefix}base.txt  # shared pins\n",
        encoding="utf-8",
    )

    context = copy_context()
    context.run(requirements.set_include_commented, include_commented)
    deps = context.run(requirements.parse, manifest)
    assert [(d.name, d.version, d.declared_in) for d in deps] == [
        ("demo", "1.0", base.resolve()),
    ]


def test_tab_include_respects_scan_root(tmp_path: Path, caplog) -> None:
    root = tmp_path / "project"
    root.mkdir()
    manifest = root / "requirements.txt"
    manifest.write_text("-r\t../shared.txt\n", encoding="utf-8")
    (tmp_path / "shared.txt").write_text("shared==1.0\n", encoding="utf-8")

    assert requirements.parse(manifest, scan_root=root) == []
    assert "outside the scan root" in caplog.text
