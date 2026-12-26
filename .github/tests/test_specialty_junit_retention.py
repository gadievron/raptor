"""Specialty phases retain separate reports without changing what pytest runs."""

from pathlib import Path
import os
import re
import shlex
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/tests.yml"
UPLOAD = 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
PHASES = [
    ("python-unit-tests-sca", "Run SCA tests (group ${{ matrix.group }} of ${{ matrix.groups }})", "sca",
     '-n auto --splits ${{ matrix.groups }} --group ${{ matrix.group }} '
     '--durations-path packages/sca/test-durations.json $SCA_FILES || rc=$?'),
    ("python-unit-tests-sandbox", "Run sandbox tests", "sandbox",
     '-n "$workers" --dist loadfile $SANDBOX_FILES --deselect=$disabled_node ${fd_deselect[@]+"${fd_deselect[@]}"} ${stdin_deselect[@]+"${stdin_deselect[@]}"} || bulk_rc=$?'),
    ("python-unit-tests-sandbox", "Run sandbox tests (emulated darwin platform)", "sandbox-emulated",
     '-n "$workers" --dist loadfile $SANDBOX_FILES || rc=$?'),
    ("python-unit-tests-sandbox", "Run sandbox slow/integration tier", "sandbox-native",
     '-n 2 --dist loadfile -m "slow or integration" core/sandbox packages/exploit_feasibility'),
    ("python-unit-tests-exploit-feasibility", "Run exploit_feasibility integration tests", "exploit",
     '-n "$workers" --dist loadfile $EXPLOIT_FILES'),
    ("python-unit-tests-exploit-feasibility", "Run exploit_feasibility slow/integration tier", "exploit-native",
     '-n 2 --dist loadfile -m "slow or integration" packages/exploit_feasibility'),
    ("python-prompt-audit", "Run prompt-envelope audit", "prompt-audit",
     'core/security/tests/test_prompt_envelope_audit.py -q'),
]


def job_body(name):
    body = WORKFLOW.read_text().split(f"  {name}:\n", 1)[1]
    return re.split(r"^  [a-z][a-z0-9_-]*:\n", body, maxsplit=1, flags=re.M)[0]


def step_body(job, name):
    body = job_body(job).split(f"      - name: {name}\n", 1)[1]
    return re.split(r"^      - ", body, maxsplit=1, flags=re.M)[0]


def field(step, name):
    match = re.search(rf"^\s+{re.escape(name)}: (.+)$", step, re.M)
    assert match, name
    return match[1]


@pytest.mark.parametrize("job,name,phase,original", PHASES, ids=[p[2] for p in PHASES])
def test_report_option_preserves_original_pytest_selection(job, name, phase, original):
    step = step_body(job, name)
    command = re.search(r"^          python -m pytest[^\n]*(?:\n            [^\n]*)*", step, re.M)
    assert command
    argv = shlex.split(command[0].replace("\\\n", " "))
    report = f"--junitxml=$RUNNER_TEMP/pytest-{phase}.xml"
    assert argv.count(report) == 1
    assert [arg for arg in argv if arg != report] == ["python", "-m", "pytest", *shlex.split(original)]
    assert "continue-on-error:" not in step


@pytest.mark.parametrize("job,name,phase,original", PHASES, ids=[p[2] for p in PHASES])
def test_phase_guard_receipt_is_owned_and_attempt_bound(job, name, phase, original):
    step = step_body(job, name)
    assert field(step, "RAPTOR_PYTEST_GUARD_REPORT") == f"${{{{ runner.temp }}}}/guards-{phase}.json"
    attempt = field(step, "RAPTOR_PYTEST_GUARD_ATTEMPT")
    for token in ("${{ github.run_id }}", "${{ github.run_attempt }}", "${{ github.job }}", phase):
        assert token in attempt
    if phase == "sca":
        assert "${{ matrix.group }}" in attempt


@pytest.mark.parametrize("job,name,phase,original", PHASES, ids=[p[2] for p in PHASES])
@pytest.mark.parametrize("pytest_exit", [0, 1, 5])
def test_shell_preserves_pytest_status(tmp_path, job, name, phase, original, pytest_exit):
    step = step_body(job, name)
    run = re.search(r"^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)", step, re.M)
    assert run
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "activate").write_text(":\n")
    python = tools / "python"
    python.write_text(f"#!{sys.executable}\n" + textwrap.dedent('''
        import os, sys
        if sys.argv[1:3] == ["-m", "pytest"]:
            # A collection backstop succeeds: rc5 is accepted only for an
            # empty split/emulation partition, not an empty whole selection.
            sys.exit(0 if "--collect-only" in sys.argv else int(os.environ["OWNED_PYTEST_EXIT"]))
        assert sys.argv[1] == ".github/scripts/pytest_workers.py"
        print("2")
    '''))
    python.chmod(0o700)
    command = textwrap.dedent(run[1]).replace("${{ matrix.groups }}", "4")
    command = command.replace("${{ matrix.group }}", "1")
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
               VENV_PATH=str(tmp_path), RUNNER_TEMP=str(tmp_path),
               SANDBOX_FILES="owned.py", EXPLOIT_FILES="owned.py", SCA_FILES="owned.py",
               OWNED_PYTEST_EXIT=str(pytest_exit))
    # Execute only the workflow shell and the owned CLI stub above; no
    # sandbox/product tests, toolchains or target code are invoked.
    result = subprocess.run(["bash", "-e", "-c", command], env=env,
                            capture_output=True, text=True, timeout=5)
    accepted_empty_partition = pytest_exit == 5 and phase in {"sca", "sandbox-emulated"}
    assert result.returncode == (0 if accepted_empty_partition else pytest_exit), result.stderr


@pytest.mark.parametrize("job", sorted({p[0] for p in PHASES}))
def test_upload_runs_after_failure_and_selects_only_declared_reports(job):
    step = step_body(job, "Upload specialty test results")
    assert field(step, "if") == "always()"
    assert re.fullmatch(re.escape(UPLOAD) + r'(?:[ \t]+#.*)?[ \t]*', field(step, 'uses'))
    assert field(step, "if-no-files-found") == "error"
    assert field(step, "retention-days") == "7"
    assert "continue-on-error:" not in step and "overwrite:" not in step
    paths = re.search(r"^          path: \|\n((?:            [^\n]+\n)+)", step, re.M)
    assert paths
    actual = [line.strip() for line in paths[1].splitlines()]
    expected = [f"${{{{ runner.temp }}}}/{prefix}-{phase}.{extension}"
                for owner, _, phase, _ in PHASES if owner == job
                for prefix, extension in (("pytest", "xml"), ("guards", "json"))]
    if job == "python-unit-tests-sandbox":
        expected[2:2] = [
            "${{ runner.temp }}/pytest-sandbox-disabled.xml",
            "${{ runner.temp }}/pytest-sandbox-disabled.pid",
            "${{ runner.temp }}/guards-sandbox-disabled.json",
            "${{ runner.temp }}/pytest-sandbox-fd.xml",
            "${{ runner.temp }}/pytest-sandbox-fd.pid",
            "${{ runner.temp }}/guards-sandbox-fd.json",
            "${{ runner.temp }}/pytest-sandbox-stdin.xml",
            "${{ runner.temp }}/pytest-sandbox-stdin.pid",
            "${{ runner.temp }}/guards-sandbox-stdin.json",
        ]
    assert actual == expected
    # Optional later phases may be absent after a failure or a gate. An
    # uploaded subset is retained evidence, not proof all phases completed.


def test_artifact_names_separate_jobs_sca_groups_and_attempts():
    names = []
    for job in sorted({p[0] for p in PHASES}):
        template = field(step_body(job, "Upload specialty test results"), "name")
        for group in range(1, 5) if job == "python-unit-tests-sca" else (None,):
            for attempt in (1, 2):
                name = template.replace("${{ github.job }}", job).replace("${{ matrix.group }}", str(group))
                name = name.replace("${{ github.run_attempt }}", str(attempt))
                assert "${{" not in name
                names.append(name)
    assert len(set(names)) == len(names)


def test_existing_markers_emulation_and_duplicate_avoidance_remain():
    assert 'RAPTOR_MAX_TEST_SECONDS: "10"' in WORKFLOW.read_text().split("jobs:\n", 1)[0]
    for job, name, phase, _ in PHASES:
        step = step_body(job, name)
        if phase.endswith("native"):
            assert 'RAPTOR_MAX_TEST_SECONDS: ""' in step
        if phase == "sandbox-emulated":
            assert "RAPTOR_TEST_EMULATE_PLATFORM: darwin" in step
        if phase == "exploit-native":
            assert "if: needs.changes.outputs.sandbox != 'true'" in step


@pytest.mark.parametrize("variant,accepted", [('no-comment', True), ('reworded', True), ('spacing', True), ('wrong-sha', False), ('wrong-action', False), ('trailing-junk', False), ('comment-only', False), ('glued-comment', False)])
def test_upload_pin_ignores_only_optional_comment_spelling(monkeypatch, variant, accepted):
    reference = field(step_body(PHASES[0][0], 'Upload specialty test results'), 'uses').split()[0]
    values = {
        'no-comment': reference,
        'reworded': reference + ' # reviewed immutable upload pin',
        'spacing': reference + '\t  # documentation only',
        'wrong-sha': reference.split('@')[0] + '@' + '0' * 40 + ' # ' + reference,
        'wrong-action': reference.replace('actions/upload-artifact', 'owned/upload-artifact'),
        'trailing-junk': reference + ' extra',
        'comment-only': '# ' + reference,
        'glued-comment': reference + '#not-a-YAML-comment',
    }
    original_field = field

    def owned_field(step, name):
        return values[variant] if name == 'uses' else original_field(step, name)

    monkeypatch.setitem(globals(), 'field', owned_field)
    if accepted:
        test_upload_runs_after_failure_and_selects_only_declared_reports(PHASES[0][0])
    else:
        with pytest.raises(AssertionError):
            test_upload_runs_after_failure_and_selects_only_declared_reports(PHASES[0][0])
