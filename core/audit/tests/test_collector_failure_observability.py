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


def test_collector_pending_rows_can_be_copied_independently(tmp_path):
    from copy import deepcopy
    from dataclasses import asdict

    original = collector_mod.Collector(out_dir=tmp_path, target_path=tmp_path)
    original._log_entries.append({"seq": 1})
    snapshot = deepcopy(original)

    assert asdict(snapshot) == asdict(original)
    snapshot._log_entries[0]["seq"] = 2
    snapshot._log_entries.append({"seq": 3})
    assert original._log_entries == [{"seq": 1}]
    assert snapshot.pending_count() == 2


def test_copy_during_append_coordinates_only_shared_rows(tmp_path, monkeypatch):
    from copy import copy, deepcopy

    original = collector_mod.Collector(out_dir=tmp_path, target_path=tmp_path)
    original._log_entries.append({"seq": 1})
    alias = copy(original)
    stop = KeyboardInterrupt("append interrupted")
    attempts = []

    def append(directory, entry):
        attempts.append((directory, entry["seq"]))
        if len(attempts) == 1:
            # The shallow copy must leave this write to its current owner.
            alias.flush()
            assert alias.pending_count() == 1
            snapshot = deepcopy(original)
            snapshot.out_dir = tmp_path / "snapshot"
            snapshot.flush()
            assert snapshot.pending_count() == 0
            raise stop

    monkeypatch.setattr(collector_mod, "flush_journal", lambda directory: None)
    monkeypatch.setattr("core.audit.record.append_audit_log", append)
    with pytest.raises(KeyboardInterrupt) as caught:
        original.flush()
    assert caught.value is stop
    assert original._log_entries == [{"seq": 1}]
    assert attempts == [(tmp_path, 1), (tmp_path / "snapshot", 1)]

    alias.flush()
    assert attempts == [(tmp_path, 1), (tmp_path / "snapshot", 1), (tmp_path, 1)]
    assert original.pending_count() == alias.pending_count() == 0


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


@pytest.mark.parametrize("error", [OSError("owned fsync failure"), ValueError("owned flush failure")])
def test_journal_flush_failure_warns_and_continues_audit_log(
    tmp_path, monkeypatch, caplog, error,
):
    collector = collector_mod.Collector(out_dir=tmp_path, target_path=tmp_path)
    calls = []
    retained = {"action": "owned buffered row"}
    collector._log_entries.append(retained)

    def fail_journal(out_dir):
        assert out_dir == tmp_path
        calls.append("journal")
        raise error

    def audit_log():
        calls.append("audit-log")

    monkeypatch.setattr(collector_mod, "flush_journal", fail_journal)
    monkeypatch.setattr(collector, "_flush_audit_log", audit_log)
    with caplog.at_level(logging.WARNING, logger=collector_mod.__name__):
        assert collector.flush() is None
    assert calls == ["journal", "audit-log"]
    assert collector._log_entries == [retained]
    warnings = [record for record in caplog.records if record.name == collector_mod.__name__]
    assert len(warnings) == 1
    assert warnings[0].levelno == logging.WARNING
    assert warnings[0].getMessage() == "journal fsync failed"
    assert warnings[0].exc_info is not None
    assert warnings[0].exc_info[1] is error


def test_journal_flush_protected_stop_preserves_identity(tmp_path, monkeypatch, caplog):
    collector = collector_mod.Collector(out_dir=tmp_path, target_path=tmp_path)
    stop = KeyboardInterrupt("owned flush stop")
    calls = []

    def stop_journal(out_dir):
        assert out_dir == tmp_path
        calls.append("journal")
        raise stop

    def audit_log():
        calls.append("audit-log")

    monkeypatch.setattr(collector_mod, "flush_journal", stop_journal)
    monkeypatch.setattr(collector, "_flush_audit_log", audit_log)
    with caplog.at_level(logging.WARNING, logger=collector_mod.__name__):
        with pytest.raises(KeyboardInterrupt) as caught:
            collector.flush()
    assert caught.value is stop
    assert calls == ["journal"]
    assert not [record for record in caplog.records if record.name == collector_mod.__name__]


def test_nested_flush_does_not_replay_a_row_or_drop_the_next(tmp_path, monkeypatch):
    collector = collector_mod.Collector(out_dir=tmp_path, target_path=tmp_path)
    collector._log_entries.append({"seq": 1})
    synced = []
    written = []
    pending = []

    def append(directory, entry):
        written.append(entry["seq"])
        if len(written) == 1:
            # A shutdown hook can run before the outer append returns.
            collector.flush()
            pending.append(collector.pending_count())
            collector._log_entries.append({"seq": 2})

    monkeypatch.setattr(collector_mod, "flush_journal", synced.append)
    monkeypatch.setattr("core.audit.record.append_audit_log", append)
    collector.flush()

    assert written == [1, 2]
    assert pending == [1]
    assert synced == [tmp_path, tmp_path]
    assert collector.pending_count() == 0


@pytest.mark.parametrize("stop", [OSError("write failed"), KeyboardInterrupt("cancelled")])
def test_nested_flush_keeps_failed_tail_until_retry(tmp_path, monkeypatch, stop):
    collector = collector_mod.Collector(out_dir=tmp_path, target_path=tmp_path)
    collector._log_entries.extend({"seq": number} for number in (1, 2, 3))
    attempted = []
    written = []

    def append(directory, entry):
        attempted.append(entry["seq"])
        if len(attempted) == 2:
            collector.flush()
            raise stop
        written.append(entry["seq"])

    monkeypatch.setattr(collector_mod, "flush_journal", lambda directory: None)
    monkeypatch.setattr("core.audit.record.append_audit_log", append)
    with pytest.raises(type(stop)) as caught:
        collector._flush_audit_log()
    assert caught.value is stop
    assert attempted == [1, 2]
    assert written == [1]
    assert collector._log_entries == [{"seq": 2}, {"seq": 3}]

    collector.flush()
    assert written == [1, 2, 3]
    assert collector.pending_count() == 0


def test_nested_flush_of_another_collector_still_writes(tmp_path, monkeypatch):
    first = collector_mod.Collector(out_dir=tmp_path / "first", target_path=tmp_path)
    second = collector_mod.Collector(out_dir=tmp_path / "second", target_path=tmp_path)
    first._log_entries.append({"seq": 1})
    second._log_entries.append({"seq": 2})
    written = []

    def append(directory, entry):
        written.append((directory, entry["seq"]))
        if directory == first.out_dir:
            second.flush()

    monkeypatch.setattr(collector_mod, "flush_journal", lambda directory: None)
    monkeypatch.setattr("core.audit.record.append_audit_log", append)
    first.flush()

    assert written == [(first.out_dir, 1), (second.out_dir, 2)]
    assert first.pending_count() == second.pending_count() == 0
