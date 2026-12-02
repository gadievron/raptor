"""Bounded failure diagnostics only; sandbox transport is incidental and scripted."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.run.scratch import scratch_dir
from packages.ghidra import headless


def test_import_failure_keeps_crash_context_after_private_scratch_cleanup(tmp_path, monkeypatch):
    import core.sandbox

    binary = tmp_path / 'owned.bin'
    binary.write_bytes(b'owned diagnostic fixture')
    launcher = tmp_path / 'analyzeHeadless'
    launcher.write_text('owned transport fixture; never executed')
    launcher.chmod(0o700)
    calls, reports = [], []

    def failed_import(command, **kwargs):
        calls.append(command)
        report = Path(kwargs['output']) / 'hs_err_pid123.log'
        report.write_bytes(b'Native allocation failed\nRESOURCE_DETAIL\x1b[31m\n')
        reports.append(report)
        return SimpleNamespace(returncode=1, stdout=f'# {report}\n', stderr='failed import')

    monkeypatch.setattr(core.sandbox, 'run', failed_import)
    with scratch_dir('owned-jvm-diagnostic-', dir=tmp_path) as work:
        with pytest.raises(headless.GhidraError) as caught:
            headless.create_project_from_binary(binary, Path(work) / 'project', backend_path=launcher)
    assert len(calls) == 1 and reports and not reports[0].exists()
    message = str(caught.value)
    assert 'analyzeHeadless -import exited 1' in message
    assert 'RESOURCE_DETAIL' in message and 'hs_err_pid123.log' in message
    assert '\x1b' not in message


def test_crash_context_does_not_follow_report_symlink_or_output_path(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    foreign = tmp_path / 'hs_err_pid1.log'
    foreign.write_text('OUTSIDE_REPORT_MUST_NOT_BE_READ')
    (project / foreign.name).symlink_to(foreign)
    assert headless._jvm_crash_context(project, str(foreign), '') == ''
    (project / foreign.name).unlink()
    assert headless._jvm_crash_context(project, str(foreign), '') == ''


def test_crash_context_read_is_bounded_and_reports_truncation(tmp_path):
    (tmp_path / 'hs_err_pid2.log').write_bytes(b'a' * 16384 + b'MUST_NOT_BE_INCLUDED')
    message = headless._jvm_crash_context(tmp_path, 'hs_err_pid2.log', '')
    assert 'truncated to 16384 bytes' in message
    assert 'MUST_NOT_BE_INCLUDED' not in message
    assert len(message) < 16500


def test_crash_context_checks_at_most_four_distinct_named_candidates(tmp_path):
    (tmp_path / 'hs_err_pid5.log').write_text('FIFTH_CANDIDATE')
    output = ' '.join(f'hs_err_pid{index}.log' for index in range(1, 6))
    assert headless._jvm_crash_context(tmp_path, output, '') == ''
