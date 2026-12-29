"""CodeQL source, job and CLI contracts retain their admission boundaries."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

import pytest

from core.testing.processes import run_in_process_group
from core.testing.module_registry import fresh_module_tree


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

