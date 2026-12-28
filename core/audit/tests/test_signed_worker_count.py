"""How many unconfirmed reviews a resume expects comes from a signed row."""
import json

import pytest

from core.audit.knowledge_resume_normal import _record_raptor_version
from core.audit.record import append_audit_log
from core.audit.resume import RAPTOR_VERSION_ACTION, reviews_at_once
from core.coverage import journal_mac


def test_only_the_newest_signed_row_of_this_run_counts(tmp_path):
    (tmp_path / "audit-run-config.json").write_text(json.dumps({"max_workers": 32}))
    assert reviews_at_once(tmp_path) == 1
    row = {"action": RAPTOR_VERSION_ACTION, "run_binding": journal_mac.audit_log_run_binding(tmp_path)}
    append_audit_log(tmp_path, {**row, "segment": 1, "workers": 8})
    assert reviews_at_once(tmp_path) == 8
    append_audit_log(tmp_path, {**row, "segment": 2, "workers": 4})
    log = tmp_path / ".audit-log.jsonl"
    log.write_text(log.read_text() + log.read_text().splitlines()[0] + "\n")  # The first one again.
    append_audit_log(tmp_path, {**row, "segment": 3, "run_binding": "/somewhere/else", "workers": 9})
    with log.open("a") as stream:
        stream.write(json.dumps({**row, "segment": 3, "workers": 32}) + "\n")
    assert reviews_at_once(tmp_path) == 4


@pytest.mark.parametrize("workers", [None, 0, -1, True, 2.0, "4"])
def test_a_row_without_a_usable_number_means_one(tmp_path, workers):
    row = {"action": RAPTOR_VERSION_ACTION, "run_binding": journal_mac.audit_log_run_binding(tmp_path)}
    append_audit_log(tmp_path, {**row, "segment": 1, "workers": 8})
    append_audit_log(tmp_path, {**row, "segment": 2, "workers": workers})
    assert reviews_at_once(tmp_path) == 1


def test_a_segment_with_another_number_is_recorded(tmp_path, capsys):
    for segment, workers in ((1, 2), (2, 2), (3, 5), (4, 1)):
        _record_raptor_version(tmp_path, {"segment": segment}, {"policy": "a"}, workers)
        assert reviews_at_once(tmp_path) == workers
    assert len((tmp_path / ".audit-log.jsonl").read_text().splitlines()) == 3
    assert "RAPTOR itself changed" not in capsys.readouterr().out
    _record_raptor_version(tmp_path, {"segment": 5}, {"policy": "b"}, 1)
    assert "RAPTOR itself changed" in capsys.readouterr().out
