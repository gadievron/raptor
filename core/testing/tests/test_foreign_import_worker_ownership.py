"""Check that restoring selected module entries preserves other threads’ changes and leaves no worker running."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _exercise(
    tmp_path: Path, error: str, stage: str, after: bool, *, state: str | None = None,
) -> None:
    root = Path(__file__).resolve().parents[3]
    # Only the import worker takes an initial registry state.
    state_args: tuple[str, ...]
    if state is None:
        script = Path(__file__).with_name('_foreign_registry_mock_workers.py')
        state_args = ()
        expected = 'FOREIGN_REGISTRY_MOCK_OK'
    else:
        script = Path(__file__).with_name('_foreign_import_workers.py')
        state_args = (state,)
        expected = 'FOREIGN_IMPORT_WORKER_OK'
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [sys.executable, '-I', str(script), str(root), str(tmp_path), error, *state_args, stage, str(after)],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('state', ['missing', 'negative', 'borrowed'])
@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_actual_foreign_publication_retires_before_owner_undo(state, error, stage, after, tmp_path):
    _exercise(tmp_path, error, stage, after, state=state)


@pytest.mark.parametrize('state', ['missing', 'negative', 'borrowed'])
def test_original_publication_and_exact_owner_restoration(state, tmp_path):
    _exercise(tmp_path, 'none', 'normal', False, state=state)


@pytest.mark.parametrize('state', ['missing', 'negative', 'borrowed'])
@pytest.mark.parametrize('outcome', ['normal', 'error', 'interrupt'])
@pytest.mark.parametrize('count', [1, 3])
def test_existing_selected_slot_caller_controls(state, outcome, count, tmp_path):
    _exercise(tmp_path, 'none', f'control-{outcome}-{count}', False, state=state)


@pytest.mark.parametrize('error', ['RuntimeError', 'KeyboardInterrupt'])
@pytest.mark.parametrize('stage', ['start', 'join'])
@pytest.mark.parametrize('after', [False, True])
def test_foreign_mock_publisher_retires_after_caller_fault(tmp_path, error, stage, after):
    _exercise(tmp_path, error, stage, after)


def test_foreign_mock_publication_and_owner_restoration(tmp_path):
    _exercise(tmp_path, 'none', 'normal', False)


@pytest.mark.parametrize('outcome', ['normal', 'error', 'interrupt'])
def test_existing_dependency_mock_caller(tmp_path, outcome):
    _exercise(tmp_path, 'none', 'control-' + outcome, False)
