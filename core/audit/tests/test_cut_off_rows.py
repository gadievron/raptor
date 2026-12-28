"""A last row that was not written completely is set aside, and nothing else."""
import json
import os

import pytest

from core.audit import attempt_reservations
from core.audit.record import append_audit_log
from core.audit.resume import RAPTOR_VERSION_ACTION, progress_not_checkable, set_aside_cut_off_rows
from core.coverage import journal_mac
from core.json.utils import save_json
from core.run.report_identity import fresh_identity

LOG = ".audit-log.jsonl"
DELTA = ".knowledge-resume-0a1b.delta.{:06}.jsonl"


@pytest.mark.parametrize("tail", [b'{"action":"x","a', b'{"action":"x"}', b"\0\0\0"])
@pytest.mark.parametrize("name", [LOG, DELTA.format(1), "review-journal.jsonl", "review-journal.002.jsonl"])
def test_a_row_without_its_line_end_is_moved(tmp_path, name, tail):
    if name == "review-journal.002.jsonl":
        (tmp_path / "review-journal.jsonl").write_bytes(b"{}\n")
    path = tmp_path / name
    path.write_bytes(b'{"n":1}\n{"n":2}\n' + tail)
    assert set_aside_cut_off_rows(tmp_path) == [name]
    assert path.read_bytes() == b'{"n":1}\n{"n":2}\n'
    assert (tmp_path / f"{name}.cut-off").read_bytes() == tail + b"\n"
    assert set_aside_cut_off_rows(tmp_path) == []
    with path.open("ab") as stream:
        stream.write(b"second")
    assert set_aside_cut_off_rows(tmp_path) == [name]
    assert (tmp_path / f"{name}.cut-off").read_bytes() == tail + b"\nsecond\n"


def test_a_long_review_row_is_moved_too(tmp_path):
    path, tail = tmp_path / "review-journal.jsonl", b'{"body":"' + b"x" * (3 * 1024 * 1024)
    path.write_bytes(b'{"n":1}\n' + tail)
    assert set_aside_cut_off_rows(tmp_path) == [path.name]
    assert path.read_bytes() == b'{"n":1}\n'
    assert (tmp_path / f"{path.name}.cut-off").read_bytes() == tail + b"\n"


def test_damage_before_the_end_stays_for_the_strict_readers(tmp_path):
    contents = {
        LOG: b'{"n":1}\n{"n"\n{"n":3}\n', DELTA.format(1): b'{"n":1}\n{"n', DELTA.format(2): b'{"n":3}\n'}
    for name, content in contents.items():
        (tmp_path / name).write_bytes(content)
    assert set_aside_cut_off_rows(tmp_path) == []
    assert {name: (tmp_path / name).read_bytes() for name in contents} == contents
    assert sorted(os.listdir(tmp_path)) == sorted(contents)


def test_links_and_special_files_are_left_alone(tmp_path):
    other = tmp_path / "other"
    other.write_bytes(b"not a row")
    (tmp_path / LOG).symlink_to(other)
    os.link(other, tmp_path / DELTA.format(1))
    os.mkfifo(tmp_path / DELTA.replace("0a1b", "0c").format(1))
    assert set_aside_cut_off_rows(tmp_path) == []
    assert other.read_bytes() == b"not a row"


def test_a_side_file_that_is_a_link_is_not_followed(tmp_path):
    (tmp_path / LOG).write_bytes(b"cut")
    (tmp_path / "victim").write_bytes(b"")
    (tmp_path / f"{LOG}.cut-off").symlink_to(tmp_path / "victim")
    with pytest.raises(OSError):
        set_aside_cut_off_rows(tmp_path)
    assert (tmp_path / LOG).read_bytes() == b"cut" and (tmp_path / "victim").read_bytes() == b""


def test_a_call_is_admitted_only_after_its_row_is_on_disk(tmp_path, monkeypatch):
    save_json(tmp_path / ".raptor-run.json", {
        "command": "audit", "status": "running", "reporting_identity": fresh_identity()})
    store = attempt_reservations.AttemptReservations(tmp_path, resume=False)
    synced, real = [], os.fsync

    def observe(fd):
        synced.append(os.fstat(fd).st_ino)
        return real(fd)

    def call(name):
        return {"attempt_id": name, "call_id": "c", "work_id": "w", "call_class": "review",
                "reservation_usd": 0.1, "reservation_tokens": 10, "beneficiaries": [], "provider": "p", "model": "m"}
    monkeypatch.setattr(attempt_reservations.os, "fsync", observe)
    assert store.admit(call("a"))
    assert synced[:2] == [(tmp_path / LOG).stat().st_ino, tmp_path.stat().st_ino]

    def fail(_fd):
        raise OSError("disk")
    monkeypatch.setattr(attempt_reservations.os, "fsync", fail)
    with pytest.raises(ValueError, match="attempt_recovery_write_failed"):
        store.admit(call("b"))
    assert store.gap


def test_a_journal_needs_a_signed_version_row(tmp_path):
    save_json(tmp_path / ".raptor-run.json", {
        "command": "audit", "status": "running", "reporting_identity": fresh_identity()})
    assert progress_not_checkable(tmp_path) == ""  # No progress was recorded yet.
    (tmp_path / DELTA.format(1)).touch()
    assert progress_not_checkable(tmp_path) == ""
    (tmp_path / DELTA.format(1)).write_bytes(b"{}\n")
    assert progress_not_checkable(tmp_path) == "version"  # No log at all.
    row = {"action": RAPTOR_VERSION_ACTION, "run_binding": journal_mac.audit_log_run_binding(tmp_path)}
    (tmp_path / LOG).write_text(json.dumps(row) + "\n")
    assert progress_not_checkable(tmp_path) == "key"  # No row is signed with this key.
    append_audit_log(tmp_path, {**row, "run_binding": "/somewhere/else"})
    assert progress_not_checkable(tmp_path) == "version"
    append_audit_log(tmp_path, row)
    assert progress_not_checkable(tmp_path) == ""
