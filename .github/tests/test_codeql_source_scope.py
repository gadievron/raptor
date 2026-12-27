"""Only Python sources admitted by the CodeQL config should wake extraction."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest


def _load_filters():
    path = (Path(__file__).resolve().parents[1] / "scripts/compute_filters.py").resolve()
    original_sys_path = sys.path
    try:
        sys.path = [str(path.parent), *original_sys_path]
        import compute_filters as module
    finally:
        sys.path = original_sys_path
    if module.__file__ is None or Path(module.__file__).resolve() != path:
        raise ImportError("compute_filters resolved outside the repository")
    if (module.__spec__ is None or module.__spec__.origin is None
            or Path(module.__spec__.origin).resolve() != path):
        raise ImportError("compute_filters has a foreign import origin")
    return module

filters = _load_filters()


def test_test_only_python_diff_skips_extraction():
    result = filters.evaluate(["core/audit/tests/test_scorecard_events.py"])
    assert result == dict.fromkeys(filters.FILTERS, False)


def test_production_python_neighbor_still_scans():
    assert filters.evaluate(["core/audit/scorecard_events.py"])["codeql_python"]


@pytest.mark.parametrize("path", [
    "tests/root_case.py", "test/fixtures/sample.py",
    ".github/tests/test_filters.py", "packages/demo/test_fixtures/input.py",
    ".claude/worktrees/demo/core/code.py", "packages/web/_probe_tls.py",
])
def test_config_excluded_python_sources_skip_extraction(path):
    assert not filters.evaluate([path])["codeql_python"]


@pytest.mark.parametrize("path", [
    "test_source.py", "core/testing/helpers.py", "core/tests_support/input.py",
    "packages/web/_probe_tls_helpers.py",
])
def test_nearby_scanned_sources_keep_extraction(path):
    assert filters.evaluate([path])["codeql_python"]


def test_actual_config_is_recognised():
    expected = [json.loads(line[4:]) for line in filters.CONFIG.read_text().splitlines()
                if line.startswith("  - ")]
    assert expected
    assert filters._ignored_source_patterns() == tuple(expected)


def test_workflow_uses_the_selectors_config_without_overrides():
    root = Path(__file__).resolve().parents[2]
    workflow = (root / ".github/workflows/codeql.yml").read_text()
    block = re.search(r"^      - name: Initialize CodeQL\n(?:(?!      - ).*\n)+",
                      workflow, re.M)
    assert block is not None
    config = re.search(r"^          config-file: (.+)$", block[0], re.M)
    assert config is not None
    assert config[1] == "./" + filters.CONFIG.relative_to(root).as_posix()
    assert not re.search(r"^          config:", block[0], re.M)


def test_mixed_diff_keeps_production_scan():
    assert filters.evaluate(["core/tests/input.py", "core/runtime.py"])["codeql_python"]


@pytest.mark.parametrize("path", [
    ".github/codeql/codeql-config.yml", ".github/codeql/tests/control.py",
    ".github/workflows/codeql.yml", ".github/scripts/ci_push_base.py",
    ".github/scripts/ci_changed_files.py", ".github/scripts/compute_filters.py",
])
def test_metadata_triggers_override_source_exclusions(path):
    assert filters.evaluate([path]) == dict.fromkeys(filters.FILTERS, True)


def test_source_exclusion_keeps_other_language_and_dependency_triggers():
    result = filters.evaluate(["core/tests/fixture.py", "uv.lock", "core/native.c"])
    assert result["codeql_python"] and result["codeql_cpp"]
    assert not result["codeql_actions"]
    # The C/C++ filter remains broad; only Python source admission changes.
    assert filters.evaluate(["core/tests/fixture.c"])["codeql_cpp"]


@pytest.mark.parametrize("text", [
    "name: '\npaths-ignore:\n  - \"**/tests/**\"\n#'\n",
    'paths-ignore: ["**/tests/**"]\n',
    'paths-ignore:\n  - **/tests/**\n',
    'paths-ignore:\n  - null\n',
    'paths-ignore:\n  - "**/tests/**"\nqueries: []\n',
    'paths-ignore:\n  - "**/tests/**"\npaths-ignore:\n  - "other"\n',
    'paths-ignore:\n - "**/tests/**"\n',
    'paths-ignore:\n  - "**broken/**"\n',
    'paths-ignore:\n  - "**/tests/**"\nname: |\n  - "**/core/**"\n',
    'paths-ignore:\n  - "**/tests/**"\n  - "core/[ab]/**"\n',
])
def test_unfamiliar_config_keeps_broad_matching(tmp_path, monkeypatch, text):
    config = tmp_path / "config.yml"
    config.write_text(text)
    monkeypatch.setattr(filters, "CONFIG", config)
    assert filters.evaluate(["core/tests/input.py"])["codeql_python"]


def test_missing_config_keeps_broad_matching(tmp_path, monkeypatch):
    monkeypatch.setattr(filters, "CONFIG", tmp_path / "missing")
    assert filters.evaluate(["core/tests/input.py"])["codeql_python"]


@pytest.mark.parametrize("path,pattern,expected", [
    ("tests/a.py", "**/tests/**", True),
    ("core/sub/tests/deeper/a.py", "**/tests/**", True),
    ("core/tests_support/a.py", "**/tests/**", False),
    ("core/tests/a.py", "core/**/tests/*.py", True),
    ("core/sub/tests/a.py", "core/**/tests/*.py", True),
    ("other/core/tests/a.py", "core/**/tests/*.py", False),
    ("core/sub/tests/a.py", "core/*/tests/*.py", True),
    ("core/sub/deep/tests/a.py", "core/*/tests/*.py", False),
    ("packages/web/_probe_tls.py", "packages/web/_probe_tls.py", True),
    ("packages/web/_probe_tls_helpers.py", "packages/web/_probe_tls.py", False),
])
def test_codeql_glob_segments(path, pattern, expected):
    assert filters._ignored_source(path, pattern) is expected


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_rename_into_ignored_tree_keeps_source_scan(tmp_path, event):
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(
        "owned_codeql_changed_step", root / ".github/tests/test_changed_files_step.py")
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    workflow = root / ".github/workflows/codeql.yml"
    row = {"filename": "core/tests/fixture.py", "previous_filename": "core/runtime.py"}
    if event == "push":
        listed, output = harness._run_step(tmp_path, workflow, {"files": [row]})
        assert "list=" in output
    else:
        script = harness._extract_changed_files_run(workflow)
        listed = tmp_path / "changed_files.txt"
        bindir = tmp_path / "bin"
        bindir.mkdir()
        stub = bindir / "gh"
        stub.write_text(f"#!{sys.executable}\n"
                        "import os, sys\nfrom pathlib import Path\n"
                        "assert sys.argv[1:3] == ['api', '--paginate']\n"
                        "assert sys.argv[4:] == ['--jq', '[(. // [])[]? | {filename, previous_filename}]']\n"
                        "print(Path(os.environ['GH_STUB_RESPONSE']).read_text())\n")
        stub.chmod(0o700)
        response = tmp_path / "pr.json"
        response.write_text(json.dumps([row]))
        result = subprocess.run(
            [shutil.which("bash"), "-c", script], cwd=root, capture_output=True, text=True, timeout=10,
            env={"PATH": str(bindir) + os.pathsep + os.defpath, "HOME": str(tmp_path),
                 "RUNNER_TEMP": str(tmp_path), "EVENT": event, "REPO": "owner/repo", "PR_NUMBER": "4",
                 "GH_STUB_RESPONSE": str(response), "GITHUB_OUTPUT": str(tmp_path / "output")},
        )
        assert result.returncode == 0, result.stdout + result.stderr
    paths = listed.read_text().splitlines()
    assert paths == [row["filename"], row["previous_filename"]]
    assert filters.evaluate(paths)["codeql_python"]


@pytest.mark.parametrize("separator", [
    "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029",
], ids=["VT", "FF", "FS", "GS", "RS", "NEL", "LS", "PS"])
def test_changed_file_list_preserves_non_lf_filename_separators(
        tmp_path, monkeypatch, separator):
    production = "core/production" + separator + "tests/changed.py"
    excluded = "core/tests/changed.py"
    listed = tmp_path / "changed.txt"
    listed.write_text(production + "\n" + excluded + "\n", encoding="utf-8")
    monkeypatch.setenv("CHANGED_FILES_LIST", str(listed))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    assert filters._read_changed_files() == [production, excluded]
    assert filters.main() == 0
    assert "codeql_python=true" in output.read_text(encoding="utf-8").splitlines()


def test_changed_file_list_keeps_real_test_directory_exclusion(tmp_path, monkeypatch):
    listed = tmp_path / "changed.txt"
    listed.write_text("core/tests/changed.py\n", encoding="utf-8")
    monkeypatch.setenv("CHANGED_FILES_LIST", str(listed))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    assert filters._read_changed_files() == ["core/tests/changed.py"]
    assert filters.main() == 0
    assert "codeql_python=false" in output.read_text(encoding="utf-8").splitlines()
