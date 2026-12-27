"""CI installs read TOML requirements without matching prose or truncating pins."""

import sys
from unittest.mock import patch as _import_path_patch
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "ci_tool_requirement.py"
with _import_path_patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    import ci_tool_requirement as tool

if (tool.__file__ is None
        or Path(tool.__file__).resolve() != SCRIPT.resolve()):
    raise ImportError('CI requirement reader belongs to a different checkout')


def manifest(repo, text):
    (repo / "pyproject.toml").write_text(text, encoding="utf-8")


def test_selects_only_the_tools_own_group(tmp_path):
    manifest(tmp_path, '''# Migration example: pytest==0.1.0, ruff==0.0.1
[dependency-groups]
test = ["pytest==9.1.1", "pytest-cov==7.1.0", "pytest-xdist==3.8.0"]
lint = ["ruff==0.15.12", "mypy==2.4.0"]
legacy = ["pytest==1.0.0", "ruff==0.0.2"]
[tool.example]
text = "pytest==2.0.0"
''')
    assert tool.requirement(tmp_path, "pytest") == "pytest==9.1.1"
    assert tool.requirement(tmp_path, "ruff") == "ruff==0.15.12"


@pytest.mark.parametrize("version", ["9.1.1rc1", "9.1.1.post1", "9.1.1+local.1"])
def test_full_version_is_preserved(tmp_path, version):
    manifest(tmp_path, f'[dependency-groups]\ntest = ["pytest=={version}"]\n')
    assert tool.requirement(tmp_path, "pytest") == "pytest==" + version


@pytest.mark.parametrize("entries", [
    [], ["pytest>=9"], ["pytest==9.*"], ["pytest===vendor"],
    ["pytest==9.1.1", "pytest==9.2.0"], ["pytest==9.1.1", "pytest>=8"],
    ["pytest==9.1.1; python_version >= '3.14'"],
    ["pytest==9.1.1\nruff==0.15.12"],
    ["pytest-cov==7.1.0", "pytest-xdist==3.8.0"],
])
def test_missing_or_ambiguous_exact_pin_is_refused(tmp_path, entries):
    import json

    manifest(tmp_path, "[dependency-groups]\ntest = " + json.dumps(entries) + "\n")
    with pytest.raises(ValueError, match="expected one exact pytest pin"):
        tool.requirement(tmp_path, "pytest")


@pytest.mark.parametrize("text", ["", '[dependency-groups]\ntest = "pytest==9.1.1"\n'])
def test_missing_or_invalid_group_is_refused(tmp_path, text):
    manifest(tmp_path, text)
    with pytest.raises(ValueError, match="missing dependency group"):
        tool.requirement(tmp_path, "pytest")


def test_indirect_group_constraints_are_not_silently_ignored(tmp_path):
    manifest(tmp_path, '''[dependency-groups]
test = ["pytest==9.1.1", { include-group = "shared" }]
shared = ["pytest==9.2.0"]
''')
    with pytest.raises(ValueError, match="direct string requirements"):
        tool.requirement(tmp_path, "pytest")


def test_cli_prints_only_the_requirement(tmp_path, monkeypatch, capsys):
    manifest(tmp_path, '[dependency-groups]\ntest = ["pytest==9.1.1rc1"]\n')
    monkeypatch.chdir(tmp_path)
    assert tool.main(["pytest"]) == 0
    output = capsys.readouterr()
    assert output.out == "pytest==9.1.1rc1\n"
    assert output.err == ""


@pytest.mark.parametrize("text", [None, "not valid TOML", '[dependency-groups]\ntest = []\n'])
def test_cli_failure_has_no_installable_output(tmp_path, monkeypatch, capsys, text):
    if text is not None:
        manifest(tmp_path, text)
    monkeypatch.chdir(tmp_path)
    assert tool.main(["pytest"]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "[ci-tool-requirement]" in output.err


def test_current_repository_requirements():
    root = SCRIPT.parents[2]
    import tomllib

    data = tomllib.loads((root / "pyproject.toml").read_text())
    for name, group in tool.GROUPS.items():
        actual = tool.requirement(root, name)
        assert actual in (data["dependency-groups"][group] if group else data["project"]["dependencies"])


@pytest.mark.parametrize('entries,accepted', [
    (['PyYAML==6.0.3', 'pyyaml-stubs==1.0'], True),
    ([], False), (['pyyaml>=6'], False), (['pyyaml==6.*'], False),
    (['pyyaml==6.0.3', 'pyyaml==6.0.2'], False),
    (["pyyaml==6.0.3; python_version >= '3.14'"], False),
])
def test_yaml_requirement_uses_only_exact_project_dependency(tmp_path, entries, accepted):
    import json
    manifest(tmp_path, '[project]\ndependencies = ' + json.dumps(entries) +
             '\n[dependency-groups]\ntest = ["pyyaml==0.0.1"]\n')
    if accepted:
        assert tool.requirement(tmp_path, 'pyyaml') == 'PyYAML==6.0.3'
    else:
        with pytest.raises(ValueError, match='expected one exact pyyaml pin'):
            tool.requirement(tmp_path, 'pyyaml')
