"""Ordinary journal failures expose bounded diagnostics without publication credit."""

import logging

import pytest

from core.audit import collector as collector_mod
from core.audit.journal import load_entries
from core.audit.tests.test_collector_acknowledgement import owned as owned

pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")


class _UnprintableError(Exception):
    def __str__(self):
        raise ValueError("message formatting failed")


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (OSError("unavailable\n\x1b[31m" + "x" * 400), "unavailable\\x0a\\x1b[31m"),
        (_UnprintableError(), "exception message unavailable"),
    ],
)
def test_journal_failure_warns_without_granting_acknowledgement(
    owned, monkeypatch, caplog, error, expected,
):
    collector, outcome, gap = owned

    def fail_append(*args, **kwargs):
        raise error

    def forbidden(*args, **kwargs):
        pytest.fail("unacknowledged assessment reached optional collection")

    monkeypatch.setattr(collector_mod, "append_entry", fail_append)
    monkeypatch.setattr(collector, "_record_acknowledged_outcome", forbidden)
    with caplog.at_level(logging.WARNING, logger=collector_mod.__name__):
        assert collector.submit(outcome, gap) is None
    assert not load_entries(collector.out_dir)
    assert collector.pending_count() == 0
    warnings = [record for record in caplog.records if record.name == collector_mod.__name__]
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert expected in message
    assert type(error).__name__ in message
    assert "DEBUG" in message
    assert len(message) < 450
    assert "\n" not in message
    assert "\x1b" not in message
    assert warnings[0].exc_info is None


def test_protected_message_formatting_stop_preserves_identity(owned, monkeypatch):
    collector, outcome, gap = owned
    stop = KeyboardInterrupt("scripted protected formatting stop")

    class ProtectedFormattingError(Exception):
        def __str__(self):
            raise stop

    def fail_append(*args, **kwargs):
        raise ProtectedFormattingError()

    def forbidden(*args, **kwargs):
        pytest.fail("unacknowledged assessment reached optional collection")

    monkeypatch.setattr(collector_mod, "append_entry", fail_append)
    monkeypatch.setattr(collector, "_record_acknowledged_outcome", forbidden)
    with pytest.raises(KeyboardInterrupt) as caught:
        collector.submit(outcome, gap)
    assert caught.value is stop
    assert not load_entries(collector.out_dir)
    assert collector.pending_count() == 0
