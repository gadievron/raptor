"""Inventory frame preparation precedes extraction dispatch, without running it."""
import os
from pathlib import Path
import stat

import pytest

from core.inventory import builder, checklist_frame_mac
from core.security.mac_key import ExistingKeyRefused
from core.testing.key_metadata import _owned_test_key_metadata


class StopBeforeParsing(BaseException):
    """Stop the original builder at its first extraction boundary."""


def _source_tree(tmp_path, count=1):
    source = tmp_path / "source"
    source.mkdir()
    for index in range(count):
        (source / f"owned{index}.py").write_text("def owned(): return 1\n")
    return source


def _dispatch_sentinels(monkeypatch, events):
    def serial(*args, **kwargs):
        events.append("serial")
        raise StopBeforeParsing

    def pool(*args, **kwargs):
        events.append("pool")
        raise StopBeforeParsing

    monkeypatch.setattr(builder, "_process_one_with_gap_context", serial)
    monkeypatch.setattr(builder, "_make_extractor_pool", pool)


@pytest.mark.parametrize("parallel", [False, True])
@pytest.mark.parametrize("prepared", [False, True])
def test_prepare_precedes_original_dispatch(tmp_path, monkeypatch, parallel, prepared):
    source = _source_tree(tmp_path, count=11 if parallel else 1)
    events = []

    def prepare():
        events.append("prepare")
        return prepared

    monkeypatch.setattr(checklist_frame_mac, "prepare_frame_key", prepare)
    _dispatch_sentinels(monkeypatch, events)
    with pytest.raises(StopBeforeParsing):
        builder.build_inventory(str(source), str(tmp_path / "inventory"), parallel=parallel)
    assert events == ["prepare", "pool" if parallel else "serial"]


@pytest.mark.parametrize("error_type", [ExistingKeyRefused, KeyboardInterrupt])
def test_prepare_refusal_propagates_before_dispatch(tmp_path, monkeypatch, error_type):
    source = _source_tree(tmp_path)
    events = []
    refusal = error_type("original preparation refusal")

    def prepare():
        events.append("prepare")
        raise refusal

    monkeypatch.setattr(checklist_frame_mac, "prepare_frame_key", prepare)
    _dispatch_sentinels(monkeypatch, events)
    with pytest.raises(error_type) as caught:
        builder.build_inventory(str(source), str(tmp_path / "inventory"), parallel=False)
    assert caught.value is refusal
    assert events == ["prepare"]


def test_invalid_scope_refuses_before_preparation(tmp_path, monkeypatch):
    source = _source_tree(tmp_path)
    events = []
    monkeypatch.setattr(checklist_frame_mac, "prepare_frame_key", lambda: events.append("prepare"))
    _dispatch_sentinels(monkeypatch, events)
    output = tmp_path / "inventory"
    with pytest.raises(ValueError, match="escapes"):
        builder.build_inventory(str(source), str(output), scope=["../outside"], parallel=False)
    assert events == []
    assert not output.exists()


def test_invalid_target_refuses_before_preparation(tmp_path, monkeypatch):
    events = []
    monkeypatch.setattr(checklist_frame_mac, "prepare_frame_key", lambda: events.append("prepare"))
    _dispatch_sentinels(monkeypatch, events)
    output = tmp_path / "inventory"
    with pytest.raises(FileNotFoundError):
        builder.build_inventory(str(tmp_path / "missing"), str(output), parallel=False)
    assert events == []
    assert not output.exists()


def test_output_creation_failure_precedes_preparation(tmp_path, monkeypatch):
    source = _source_tree(tmp_path)
    events = []
    monkeypatch.setattr(checklist_frame_mac, "prepare_frame_key", lambda: events.append("prepare"))
    _dispatch_sentinels(monkeypatch, events)
    output = tmp_path / "inventory"
    output.write_text("original occupied output")
    with pytest.raises(FileExistsError):
        builder.build_inventory(str(source), str(output), parallel=False)
    assert events == []
    assert output.read_text() == "original occupied output"


def test_original_frame_material_exists_before_dispatch(tmp_path, monkeypatch):
    source = _source_tree(tmp_path)
    observed = []
    path = checklist_frame_mac._key_path()

    def serial(*args, **kwargs):
        if path.exists():
            info = path.stat(follow_symlinks=False)
            observed.append((stat.S_ISREG(info.st_mode), info.st_size,
                             stat.S_IMODE(info.st_mode), info.st_uid))
        else:
            observed.append(None)
        raise StopBeforeParsing

    monkeypatch.setattr(builder, "_process_one_with_gap_context", serial)
    with _owned_test_key_metadata(Path(os.environ["XDG_DATA_HOME"]), tmp_path):
        assert not path.exists()
        with pytest.raises(StopBeforeParsing):
            builder.build_inventory(str(source), str(tmp_path / "inventory"), parallel=False)
        assert observed == [(True, 32, 0o600, os.geteuid())]
