"""Check ownership of fixture state during setup and cleanup."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _run_fixture(
    tmp_path: Path,
    arguments: tuple[()] | tuple[str, str] | tuple[str, str, str],
    *,
    child: str,
) -> subprocess.CompletedProcess[str]:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        completed = run_in_process_group(
            [
                sys.executable,
                "-I",
                str(script),
                str(root),
                str(tmp_path),
                *arguments,
                "candidate",
            ],
            timeout=20,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    return completed


def _exercise(
    tmp_path: Path,
    arguments: tuple[str, str] | tuple[str, str, str],
    *,
    child: str,
    expected: str,
) -> None:
    result = _run_fixture(tmp_path, arguments, child=child)
    assert result.returncode == 0, result.stderr
    assert expected in result.stdout
    assert not result.stderr


@pytest.mark.slow
@pytest.mark.parametrize(
    "stage,outcome",
    [
        ("view", "error"),
        ("view", "interrupt"),
        ("namespace", "error"),
        ("namespace", "interrupt"),
        ("normal", "error"),
    ],
)
def test_summary_writer_fixture_activation_restores_borrowed_state(
    tmp_path, stage, outcome
):
    _exercise(
        tmp_path, (stage, outcome),
        child="_summary_writer_fixture_activation.py",
        expected='"result": "SUMMARY_ACTIVATION_OWNER_OK"',
    )


@pytest.mark.slow
@pytest.mark.parametrize("case", ["generation", "waiter"])
@pytest.mark.parametrize(
    "stage,outcome",
    [
        ('directory', 'error'),
        ('directory', 'interrupt'),
        ('cache', 'error'),
        ('cache', 'interrupt'),
        ('write-before', 'error'),
        ('write-before', 'interrupt'),
        ('write-after', 'error'),
        ('write-after', 'interrupt'),
        ('normal', 'error'),
    ],
)
def test_calibration_fixture_setup_restores_cache_state(
    tmp_path, case, stage, outcome
):
    _exercise(
        tmp_path, (case, stage, outcome),
        child="_calibration_fixture_setup.py",
        expected='"result": "CALIBRATION_SETUP_OWNER_OK"',
    )


@pytest.mark.slow
@pytest.mark.parametrize("case", ["closer", "encoding"])
@pytest.mark.parametrize(
    "stage,outcome",
    [
        ("after", "error"),
        ("after", "interrupt"),
        ("before", "error"),
        ("before", "interrupt"),
        ("normal", "error"),
    ],
)
def test_evidence_fixture_setup_restores_published_class(
    tmp_path, case, stage, outcome
):
    _exercise(
        tmp_path, (case, stage, outcome),
        child="_evidence_fixture_publication.py",
        expected='"result": "EVIDENCE_SETUP_OWNER_OK"',
    )


@pytest.mark.slow
@pytest.mark.parametrize(
    "stage,outcome",
    [
        ("publication", "error"),
        ("publication", "interrupt"),
        ("event", "error"),
        ("event", "interrupt"),
        ("normal", "error"),
    ],
)
def test_nonce_fixture_setup_restores_borrowed_telemetry(
    tmp_path, stage, outcome
):
    _exercise(
        tmp_path, (stage, outcome),
        child="_nonce_fixture_publication.py",
        expected='"result": "NONCE_SETUP_OWNER_OK"',
    )


@pytest.mark.slow
@pytest.mark.parametrize(
    "case,stage,outcome",
    [
        ('runner', 'runner', 'error'),
        ('runner', 'runner', 'interrupt'),
        ('proxy', 'proxy', 'error'),
        ('proxy', 'proxy', 'interrupt'),
        ('heap', 'heap-path', 'error'),
        ('heap', 'heap-path', 'interrupt'),
        ('heap', 'heap-budget', 'error'),
        ('heap', 'heap-budget', 'interrupt'),
        ('heap', 'heap-subprocess', 'error'),
        ('heap', 'heap-subprocess', 'interrupt'),
        ('runner', 'normal', 'error'),
        ('proxy', 'normal', 'error'),
        ('heap', 'normal', 'error'),
    ],
)
def test_worker_fixture_setup_restores_published_state(
    tmp_path, case, stage, outcome
):
    _exercise(
        tmp_path, (case, stage, outcome),
        child="_worker_setup_publication.py",
        expected='"result": "WORKER_SETUP_OWNER_OK"',
    )


@pytest.mark.slow
@pytest.mark.parametrize("helper", ["_owned_dir", "_inproc_dir"])
@pytest.mark.parametrize(
    "phase,outcome",
    [
        ("before", "error"),
        ("before", "interrupt"),
        ("after", "error"),
        ("after", "interrupt"),
        ("normal", "error"),
    ],
)
def test_dispatcher_fixture_finalizer_handoff_owns_directory(
    tmp_path, helper, phase, outcome
):
    _exercise(
        tmp_path, (helper, phase, outcome),
        child="_dispatcher_finalizer_registration.py",
        expected='"result": "DISPATCHER_FINALIZER_OK"',
    )


@pytest.mark.slow
@pytest.mark.parametrize(
    "phase,kind",
    [
        ("before", "error"),
        ("before", "interrupt"),
        ("after", "error"),
        ("after", "interrupt"),
        ("normal", "error"),
    ],
)
def test_logging_fixture_teardown_retires_later_resources(tmp_path, phase, kind):
    result = _run_fixture(
        tmp_path, (phase, kind),
        child="_logging_fixture_teardown.py",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LOGGING_FIXTURE_TEARDOWN_OK"
    assert not result.stderr


@pytest.mark.slow
@pytest.mark.parametrize("kind", ["owners", "private-log", "private-logs"])
@pytest.mark.parametrize(
    "phase,outcome",
    [
        ("before", "error"),
        ("before", "interrupt"),
        ("after", "error"),
        ("after", "interrupt"),
        ("normal", "error"),
    ],
)
def test_remaining_logging_fixture_retires_later_owners(tmp_path, kind, phase, outcome):
    _exercise(
        tmp_path, (kind, phase, outcome),
        child="_remaining_log_fixture_teardown.py",
        expected='"result": "LOG_FIXTURE_TEARDOWN_OK"',
    )


@pytest.mark.slow
def test_actual_tool_fixture_driver_runs_independent_final_rescue(tmp_path):
    result = _run_fixture(
        tmp_path, (),
        child="_tool_fixture_final_rescue.py",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "TOOL_FINAL_RESCUE_OK"
    assert "semgrep scratch cleanup incomplete:" in result.stderr
    assert "Traceback" not in result.stderr
