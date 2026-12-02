"""Report delivery errors remain visible after an audit finishes its lifecycle."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from core.audit.tests.test_finalize_interrupt_lifecycle import (
    _fake_lifecycle,
    _load_cli,
    _private_finalize_run as _private_finalize_run,
    finalize_env as finalize_env,
)


@pytest.mark.parametrize("stop,expected", [("complete", 1), ("sigterm", 130)])
@pytest.mark.parametrize("stderr_failure,stderr_error", [
    (None, OSError), ("write", OSError), ("flush", OSError),
    ("write", ValueError), ("flush", ValueError),
], ids=["writable", "write-oserror", "flush-oserror", "write-closed", "flush-closed"])
def test_report_capture_failure_keeps_analysis_and_finishes_lifecycle(
        finalize_env, monkeypatch, capsys, _private_finalize_run, stop, expected,
        stderr_failure, stderr_error):
    import core.audit.report as report
    import core.audit.report_document as report_document

    mod = _load_cli()
    out_dir, result = finalize_env
    result.terminated_by = stop
    saved = out_dir / "audit-report.json"
    saved.write_text('{"analysis": "retained"}\n')
    calls = []
    _private_finalize_run(mod, _fake_lifecycle(calls, returncode=0))

    def unavailable_capture(*args, **kwargs):
        raise OSError("report capture unavailable")

    # Exercise the real writer's captured-error result, rather than an
    # exception escaping to the finalizer. This used to be silently ignored.
    monkeypatch.setattr(report_document, "build_audit_document", unavailable_capture)
    actual_writer = report.write_markdown_report
    receipts = []

    def observe_writer(*args, **kwargs):
        sink = kwargs.pop("reporting_sink", None)
        local = []
        answer = actual_writer(*args, **kwargs, reporting_sink=local)
        receipts.extend(local)
        if sink is not None:
            sink.extend(local)
        return answer

    monkeypatch.setattr(report, "write_markdown_report", observe_writer)
    diagnostic_attempts = []
    if stderr_failure is not None:
        class UnwritableDiagnostic:
            def write(self, value):
                diagnostic_attempts.append("write")
                if stderr_failure == "write":
                    raise stderr_error("diagnostic write failed")
                return len(value)

            def flush(self):
                diagnostic_attempts.append("flush")
                raise stderr_error("diagnostic flush failed")

        # Replace only this private CLI module's lookup, never the test
        # process's shared sys.stderr or the reporting service's logger.
        monkeypatch.setattr(mod, "sys", SimpleNamespace(stderr=UnwritableDiagnostic()))
    assert mod._finalize_run(out_dir, result, "model-x") == expected
    assert receipts and receipts[0].errors
    assert saved.read_text() == '{"analysis": "retained"}\n'
    assert len(calls) == 1
    assert ("interrupt" if stop == "sigterm" else "complete") in calls[0]
    captured = capsys.readouterr()
    if stderr_failure is None:
        assert "Audit report delivery failed" in captured.err
    else:
        assert stderr_failure in diagnostic_attempts


def test_successful_report_delivery_keeps_completed_exit_status(
        finalize_env, monkeypatch, capsys, _private_finalize_run):
    from core.reporting.service import ReportingResult
    from core.reporting.summary import OperatorSummary
    import core.audit.report as report

    mod = _load_cli()
    out_dir, result = finalize_env
    result.terminated_by = "complete"
    calls = []
    _private_finalize_run(mod, _fake_lifecycle(calls, returncode=0))

    def delivered(value, output, *, reporting_sink, **kwargs):
        reporting_sink.append(ReportingResult(
            OperatorSummary("Audit", "target", "complete", 0, [], {})))
        return Path(output) / "audit-report.md"

    monkeypatch.setattr(report, "write_markdown_report", delivered)
    assert mod._finalize_run(out_dir, result, "model-x") == 0
    assert len(calls) == 1 and "complete" in calls[0]
    assert "Audit report delivery failed" not in capsys.readouterr().err
