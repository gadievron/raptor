"""Only the sandbox's own cover over the run record counts as withheld."""

import os
from types import SimpleNamespace

from core.run import metadata


def test_only_an_empty_file_of_another_read_only_device_is_a_cover(tmp_path, monkeypatch):
    record = tmp_path / metadata.RUN_METADATA_FILE
    assert not metadata.run_record_withheld(tmp_path)
    record.write_text("")
    assert not metadata.run_record_withheld(tmp_path)

    native = os.lstat

    def other_device(path):
        found = native(path)
        return SimpleNamespace(st_mode=found.st_mode, st_size=found.st_size,
                               st_dev=found.st_dev + 1)

    monkeypatch.setattr(metadata.os, "lstat", other_device)
    # As on an overlay file system.
    assert not metadata.run_record_withheld(tmp_path)
    monkeypatch.setattr(metadata.os, "statvfs",
                        lambda _path: SimpleNamespace(f_flag=os.ST_RDONLY))
    assert metadata.run_record_withheld(tmp_path)
    record.write_text("{}")
    assert not metadata.run_record_withheld(tmp_path)
