"""CodeQL source, job and CLI contracts retain their admission boundaries."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

import pytest

from core.testing.processes import run_in_process_group
from core.testing.module_registry import fresh_module_tree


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


WORKFLOW = Path(__file__).resolve().parents[2] / '.github/workflows/codeql.yml'


with fresh_module_tree('ci_workflow_yaml'):
    _original_sys_path = sys.path
    try:
        sys.path = [str(WORKFLOW.parents[2] / ".github/scripts"), *_original_sys_path]
        import ci_workflow_yaml as workflow_source

        _expected_reader = (WORKFLOW.parents[2] / ".github/scripts/ci_workflow_yaml.py").resolve()
        if (workflow_source.__file__ is None
                or Path(workflow_source.__file__).resolve() != _expected_reader):
            raise ImportError("ci_workflow_yaml resolved outside the repository")
        if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
                or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
            raise ImportError("ci_workflow_yaml has a foreign import origin")
    finally:
        sys.path = _original_sys_path



def _job(name):
    job = workflow_source.load_mapping(WORKFLOW.read_text())['jobs'][name]
    assert isinstance(job, dict), 'literal job required'
    return job



def _step(name, identity):
    steps = _job(name).get('steps')
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    matches = [step for step in steps if step.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]



def _cleanup_script():
    step = _step('analyze', 'overlay_cleanup')
    assert step.get('if') == "steps.gate.outputs.run == 'true' && matrix.language == 'python'"
    script = step.get('run')
    assert isinstance(script, str), 'literal cleanup command required'
    return script



@pytest.mark.parametrize('results,code', [
    ('success skipped skipped', 0),
    ('success failure skipped', 1),
    ('success cancelled skipped', 1),
])
def test_required_status_accepts_intentional_skips_and_refuses_failures(tmp_path, results, code):
    script = _step('codeql-passed', 'required_status')['run']
    assert isinstance(script, str)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-euo', 'pipefail', '-c',
         script], cwd=tmp_path,
        env={'PATH': '/usr/bin:/bin', 'RESULTS': results},
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == code, result.stdout + result.stderr



@pytest.mark.parametrize('before_failure,cleanup_failure,after_failure,expected', [
    (False, False, False, 0),
    (False, True, False, 7),
    (True, False, False, 0),
    (True, True, False, 7),
    (False, False, True, 13),
], ids=['success', 'cleanup-failure', 'before-df-failure', 'both-fail', 'after-df-failure'])
def test_cleanup_measurement_keeps_all_roots_and_status(
    tmp_path, before_failure, cleanup_failure, after_failure, expected,
):
    tools = tmp_path / 'tools'
    tools.mkdir()
    log = tmp_path / 'commands.jsonl'
    fake = f'#!{sys.executable} -I\n' + r'''
import json
import os
from pathlib import Path
import sys

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ['COMMAND_LOG'], 'a') as stream:
    stream.write(json.dumps([tool, args]) + '\n')
if tool == 'sudo':
    assert args[:3] == ['rm', '-rf', '--'] and len(args) == 4
    assert args[3] in ['/usr/share/dotnet', '/usr/local/lib/android', '/opt/ghc']
    sys.exit(7 if os.environ['CLEANUP_FAILURE'] == '1' and args[3] == '/usr/local/lib/android' else 0)
assert tool == 'df' and args in [['-B1', '/'], ['-h', '/']]
failure = 'BEFORE_FAILURE' if args[0] == '-B1' else 'AFTER_FAILURE'
sys.exit(13 if os.environ[failure] == '1' else 0)
'''
    for name in ('sudo', 'df'):
        executable = tools / name
        executable.write_text(fake)
        executable.chmod(0o755)
    # Only inert tools are reachable; sudo records arguments without running rm.
    result = run_in_process_group(
        ['/bin/bash', '--noprofile', '--norc', '-euo', 'pipefail', '-c', _cleanup_script()],
        timeout=5, cwd=tmp_path, env={
            'PATH': str(tools), 'COMMAND_LOG': str(log),
            'BEFORE_FAILURE': str(int(before_failure)),
            'CLEANUP_FAILURE': str(int(cleanup_failure)),
            'AFTER_FAILURE': str(int(after_failure)),
        }, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    commands = [json.loads(line) for line in log.read_text().splitlines()]
    assert commands[0] == ['df', ['-B1', '/']]
    assert [args for tool, args in commands if tool == 'sudo'] == [
        ['rm', '-rf', '--', '/usr/share/dotnet'],
        ['rm', '-rf', '--', '/usr/local/lib/android'],
        ['rm', '-rf', '--', '/opt/ghc'],
    ]
    assert sum(tool == 'df' and args == ['-h', '/'] for tool, args in commands) == int(not cleanup_failure)
    assert result.stdout.count('CodeQL cleanup path=') == 3
    for line in result.stdout.splitlines():
        assert re.fullmatch(r'CodeQL cleanup path=/\S+ seconds=\d+ exit=(0|7)', line)
    assert ('::warning::CodeQL pre-cleanup disk measurement failed' in result.stderr) == before_failure



_REPO = Path(__file__).resolve().parents[2]
_GATE = _REPO / "core" / "security" / "codeql_trust.py"


def _anchor() -> "str":
    # Textual read, not an import: the anchor must be checkable
    # without dragging the module's import chain into this test.
    m = re.search(r'^PACK_PROBE_VERIFIED_CLI = "(\d+\.\d+\.\d+)"$',
                  _GATE.read_text(encoding="utf-8"), re.MULTILINE)
    assert m, "PACK_PROBE_VERIFIED_CLI constant missing from codeql_trust.py"
    return m.group(1)



def _major_minor(version: "str") -> "tuple[int, int]":
    parts = version.split(".")
    return int(parts[0]), int(parts[1])





# slow = nightly tier, deliberately: not for runtime (one warm JVM
# `codeql version` is sub-second) but for failure blast radius. A
# routine CLI minor upgrade must redden ONE nightly lane until the
# probe re-runs and the anchor is bumped — not every session's fast
# battery on a shared host. Fast-tier would make the reminder a
# recurring cross-session tax; softer than a nightly hard-fail
# (a warning) would be ignored and the verification would go stale,
# which is the failure mode this test exists to prevent.
@pytest.mark.slow
class TestCliVersionAnchor(unittest.TestCase):
    def test_host_cli_not_newer_than_verified_anchor(self) -> "None":
        codeql = shutil.which("codeql")
        if not codeql:
            self.skipTest("no codeql CLI on PATH")
        proc = subprocess.run(
            [codeql, "version", "--format=terse"],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0:
            # repr-escaped: stderr comes from whatever `codeql` resolves
            # to — raw bytes must not reach the terminal/CI log.
            self.skipTest(
                f"codeql version probe failed: {proc.stderr[:200]!r}")
        host = proc.stdout.strip()
        if not re.fullmatch(r"\d+\.\d+\.\d+", host):
            self.skipTest(f"unparseable codeql version: {host[:40]!r}")
        anchor = _anchor()
        self.assertLessEqual(
            _major_minor(host), _major_minor(anchor),
            f"host codeql CLI {host} is newer than the pack-probe "
            f"anchor {anchor}: run core/security/scripts/"
            f"codeql-pack-probe — on exit 0 bump "
            f"PACK_PROBE_VERIFIED_CLI in core/security/codeql_trust.py; "
            f"on exit 1 the pack gate became load-bearing on this CLI — "
            f"revisit its docstring and walk boundaries first.",
        )

