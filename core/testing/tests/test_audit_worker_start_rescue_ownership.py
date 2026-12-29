"""Check audit fixtures after single and partial worker starts."""


from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _run_worker_case(
    tmp_path: Path, mode: str, kind: str, index: int, *, child: str, expected: str,
) -> None:
    root = Path(__file__).resolve().parents[3]
    script = Path(__file__).with_name(child)
    with standalone_cli_env() as env:
        result = run_in_process_group(
            [
                sys.executable,
                "-I",
                str(script),
                str(root),
                str(tmp_path),
                mode,
                kind,
                "candidate",
                str(index),
            ],
            timeout=20,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


@pytest.mark.slow
@pytest.mark.parametrize(
    "mode,kind,index",
    [
        (mode, kind, index)
        for mode in ("before", "after")
        for kind in ("error", "interrupt")
        for index in (0, 1)
    ]
    + [("normal", "error", 0)],
)
def test_audit_multi_worker_rescue_preserves_partial_start_failure(
    tmp_path, mode, kind, index
):
    _run_worker_case(
        tmp_path, mode, kind, index,
        child="_audit_multi_worker_start_rescue.py",
        expected="AUDIT_MULTI_START_RESCUE_OK",
    )


@pytest.mark.slow
@pytest.mark.parametrize("index", range(5))
@pytest.mark.parametrize(
    "mode,kind",
    [
        ("before", "error"),
        ("before", "interrupt"),
        ("after", "error"),
        ("after", "interrupt"),
        ("normal", "error"),
    ],
)
def test_audit_worker_start_failure_preserves_primary_and_restores_state(
    tmp_path, index, mode, kind
):
    _run_worker_case(
        tmp_path, mode, kind, index,
        child="_audit_worker_start_rescue.py",
        expected="AUDIT_START_RESCUE_OK",
    )
