"""Offline checks for documentation links."""

import runpy
from pathlib import Path

import pytest

main = runpy.run_path(str(Path(__file__).resolve().parents[1] / "check_doc_links.py"))["main"]


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "docs/sub").mkdir(parents=True)
    (tmp_path / "docs/sub/a guide.md").write_text(
        "## Use `--quick`!\n## Use `--quick`!\n[back](../../README.md#overview)\n"
    )
    (tmp_path / "README.md").write_text(
        "# Overview\n[guide](docs/sub/a%20guide.md?raw=1#use---quick-1)\n"
    )
    (tmp_path / "CONTRIBUTING.md").write_text("[home]: /README.md#overview\n")
    return tmp_path


def test_local_links_and_examples(tree, capsys):
    (tree / "docs/index.md").write_text(
        "[local](<sub/a guide.md#use---quick>) [folder](sub/)\n"
        "[web](https://example.invalid) [mail](mailto:a@example.invalid) [cdn](//example.invalid)\n"
        "`[example](missing)`\n~~~md\n[example](missing)\n~~~\n"
    )
    assert main(tree) == 0
    assert capsys.readouterr().err == ""


def test_all_bad_links_report_source_line_and_destination(tree, capsys):
    (tree / "README.md").write_text("# Overview\n[bad](#gone) ![image](missing.png)\n")
    (tree / "CONTRIBUTING.md").write_text("[home]: README.md#absent\n")
    (tree / "docs/sub/b.md").write_text("```\n# Example\n```\n[bad](#example)\n")
    assert main(tree) == 1
    assert capsys.readouterr().err.splitlines() == [
        "README.md:2: missing heading #gone",
        "README.md:2: missing local target missing.png",
        "CONTRIBUTING.md:1: missing heading README.md#absent",
        "docs/sub/b.md:4: missing heading #example",
    ]


def test_cannot_link_outside_repository(tree, capsys):
    (tree / "docs/index.md").write_text("[parent](../../)\n")
    assert main(tree) == 1
    assert capsys.readouterr().err == "docs/index.md:1: missing local target ../../\n"
