"""Pure logging controls; no sandbox probe or protected execution is called."""

import logging
import os
from pathlib import Path

import conftest as SOURCE
import pytest

ROOT = Path(__file__).resolve().parents[2]
if Path(SOURCE.__file__).resolve() != ROOT / "conftest.py":
    raise ImportError("session logging source belongs to a different checkout")


def test_probe_retention_is_absent_by_default(monkeypatch, tmp_path):
    monkeypatch.delenv("RAPTOR_CI_SANDBOX_PROBE_LOG", raising=False)
    root = logging.getLogger()
    loggers = [logging.getLogger(name) for name in ("core.sandbox.probes", "raptor.core.sandbox.probes")]
    before = [(logger.level, list(logger.filters), list(logger.handlers)) for logger in loggers]
    assert SOURCE._start_probe_diagnostic_retention() is None
    assert [(logger.level, list(logger.filters), list(logger.handlers)) for logger in loggers] == before
    assert list(tmp_path.iterdir()) == []
    assert root.level == logging.getLogger().level


@pytest.mark.parametrize("name", ["core.sandbox.probes", "raptor.core.sandbox.probes"])
def test_probe_records_keep_only_safe_decision_labels(monkeypatch, tmp_path, caplog, name, request):
    prefix = tmp_path / "probe"
    monkeypatch.setenv("RAPTOR_CI_SANDBOX_PROBE_LOG", str(prefix))
    logger = logging.getLogger(name)
    old_level = logger.level
    request.addfinalizer(lambda: logger.setLevel(old_level))
    logger.setLevel(logging.WARNING)
    original_filters = list(logger.filters)
    root_level = logging.getLogger().level
    close = SOURCE._start_probe_diagnostic_retention()
    assert close is not None
    try:
        logger.debug("Sandbox: network test failed: %s", b"PRIVATE-STDERR")
        logger.debug("Sandbox: unprivileged user namespaces disabled (sysctl)")
        logger.debug("unknown template %s", "PRIVATE-ARGUMENT")
        logging.getLogger("unrelated.producer").debug("PRIVATE-UNRELATED")
        logger.error("original error output")
        report = Path(f"{prefix}-{os.getpid()}.log")
        assert report.read_text().splitlines() == [
            f"pid={os.getpid()} event=network-test-refused",
            f"pid={os.getpid()} event=user-namespace-sysctl-disabled",
        ]
        assert "PRIVATE" not in report.read_text()
        assert [record.getMessage() for record in caplog.records if record.name == name] == ["original error output"]
        assert logging.getLogger().level == root_level
        assert report.stat().st_mode & 0o777 == 0o600
    finally:
        close()
        assert logger.level == logging.WARNING
        assert logger.filters == original_filters


def test_exception_records_never_render_exception_payload(monkeypatch, tmp_path):
    prefix = tmp_path / "probe"
    monkeypatch.setenv("RAPTOR_CI_SANDBOX_PROBE_LOG", str(prefix))
    logger = logging.getLogger("core.sandbox.probes")
    close = SOURCE._start_probe_diagnostic_retention()
    assert close is not None
    try:
        logger.debug("Sandbox: network probe failed: %s", "PermissionError")
        logger.debug("Sandbox: network probe failed: %s", "PRIVATE-UNRECOGNIZED")
        report = Path(f"{prefix}-{os.getpid()}.log")
        assert report.read_text().splitlines() == [
            f"pid={os.getpid()} event=network-probe-exception:PermissionError",
            f"pid={os.getpid()} event=network-probe-exception",
        ]
        assert "PRIVATE" not in report.read_text()
    finally:
        close()


def test_existing_diagnostic_file_is_never_replaced(monkeypatch, tmp_path):
    prefix = tmp_path / "probe"
    monkeypatch.setenv("RAPTOR_CI_SANDBOX_PROBE_LOG", str(prefix))
    report = Path(f"{prefix}-{os.getpid()}.log")
    report.write_text("existing-owned-sentinel")
    logger = logging.getLogger("core.sandbox.probes")
    before = (logger.level, list(logger.filters))
    with pytest.raises(FileExistsError):
        SOURCE._start_probe_diagnostic_retention()
    assert report.read_text() == "existing-owned-sentinel"
    assert (logger.level, list(logger.filters)) == before


def test_retention_cleanup_removes_only_owned_filters(monkeypatch, tmp_path):
    prefix = tmp_path / "probe"
    monkeypatch.setenv("RAPTOR_CI_SANDBOX_PROBE_LOG", str(prefix))
    logger = logging.getLogger("core.sandbox.probes")
    before = (logger.level, list(logger.filters))
    close = SOURCE._start_probe_diagnostic_retention()
    assert close is not None
    close()
    assert (logger.level, list(logger.filters)) == before
    report = Path(f"{prefix}-{os.getpid()}.log")
    original = report.read_bytes()
    logger.debug("Sandbox: unprivileged user namespaces disabled (sysctl)")
    assert report.read_bytes() == original
