"""Check descriptor ownership in JSON append, reader and bounded reader fixtures."""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env

pytestmark = pytest.mark.slow


def _run_json_transfer(
    tmp_path: Path, consumer: str, outcome: str,
    *, child: str, expected: str,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [sys.executable, "-I", str(script), str(root), str(tmp_path), consumer, outcome, "candidate"],
            timeout=40, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.parametrize('consumer', ['borrow-once', 'borrow-twice'])
@pytest.mark.parametrize('outcome', ['normal', 'error', 'interrupt'])
def test_consumed_append_generations_preserve_same_inode_reopen(tmp_path, consumer, outcome):
    _run_json_transfer(
        tmp_path, consumer, outcome,
        child="_json_append_fixture_transfers.py",
        expected="JSON_APPEND_FIXTURE_OK",
    )


@pytest.mark.parametrize('consumer', ['observe-before', 'observe-after'])
@pytest.mark.parametrize('outcome', ['error', 'interrupt'])
def test_observer_metadata_failure_retires_before_handoff(tmp_path, consumer, outcome):
    _run_json_transfer(
        tmp_path, consumer, outcome,
        child="_json_append_fixture_transfers.py",
        expected="JSON_APPEND_FIXTURE_OK",
    )


class TestJsonReaderFixture:
    @pytest.mark.parametrize('consumer', ['borrow-once', 'borrow-twice'])
    @pytest.mark.parametrize('outcome', ['normal', 'error', 'interrupt'])
    def test_consumed_reader_generations_preserve_same_inode_reopen(self, tmp_path, consumer, outcome):
        _run_json_transfer(
            tmp_path, consumer, outcome,
            child="_json_reader_fixture_transfers.py",
            expected="JSON_READER_FIXTURE_OK",
        )

    @pytest.mark.parametrize('consumer', ['observe-before', 'observe-after'])
    @pytest.mark.parametrize('outcome', ['error', 'interrupt'])
    def test_observer_metadata_failure_retires_before_handoff(self, tmp_path, consumer, outcome):
        _run_json_transfer(
            tmp_path, consumer, outcome,
            child="_json_reader_fixture_transfers.py",
            expected="JSON_READER_FIXTURE_OK",
        )


class TestBoundedReaderFixture:
    @pytest.mark.parametrize('consumer', ['borrow-once', 'borrow-twice'])
    @pytest.mark.parametrize('outcome', ['normal', 'error', 'interrupt'])
    def test_consumed_reader_generations_preserve_same_inode_reopen(self, tmp_path, consumer, outcome):
        _run_json_transfer(
            tmp_path, consumer, outcome,
            child="_bounded_reader_fixture_transfers.py",
            expected="BOUNDED_READER_FIXTURE_OK",
        )

    @pytest.mark.parametrize('consumer', ['observe-before', 'observe-after'])
    @pytest.mark.parametrize('outcome', ['error', 'interrupt'])
    def test_observer_metadata_failure_retires_before_handoff(self, tmp_path, consumer, outcome):
        _run_json_transfer(
            tmp_path, consumer, outcome,
            child="_bounded_reader_fixture_transfers.py",
            expected="BOUNDED_READER_FIXTURE_OK",
        )
