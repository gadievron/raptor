"""Finite file-descriptor validation controls."""
import os

import pytest

from core.source import gated


def test_validator_gets_open_inode_after_gate_and_before_payload(tmp_path):
    path = tmp_path / "owned"
    path.write_bytes(b"abc")
    observed = []

    def validate(fd):
        info = os.fstat(fd)
        assert info.st_size == 3
        observed.append((info.st_dev, info.st_ino))

    assert gated.read_bytes_gated(path, 3, descriptor_validator=validate) == b"abc"
    info = path.stat()
    assert observed == [(info.st_dev, info.st_ino)]


def test_size_budget_refuses_before_validator(tmp_path):
    path = tmp_path / "owned"
    path.write_bytes(b"oversize")
    entered = []
    with pytest.raises(gated.ReadBudgetExceededError):
        gated.read_bytes_gated(path, 1, descriptor_validator=entered.append)
    assert entered == []


def test_validator_growth_keeps_original_growth_budget(tmp_path):
    path = tmp_path / "owned"
    path.write_bytes(b"ab")
    entered = []

    def grow(fd):
        entered.append(os.fstat(fd).st_size)
        with path.open("ab") as stream:
            stream.write(b"cdefghijkl")

    with pytest.raises(gated.ReadBudgetExceededError, match="grew"):
        gated.read_bytes_gated(path, 4, descriptor_validator=grow)
    assert entered == [2]


def test_text_default_keeps_old_forwarding_callshape(tmp_path, monkeypatch):
    seen = []

    def original_shape(path, max_bytes, *, follow_symlinks, budget_error, stat_validator):
        seen.append((path, max_bytes, follow_symlinks, budget_error, stat_validator))
        return b"ordinary"

    monkeypatch.setattr(gated, "read_bytes_gated", original_shape)
    path = tmp_path / "not-opened"
    assert gated.read_text_gated(path, 12) == "ordinary"
    assert seen == [(path, 12, True, gated.ReadBudgetExceededError, None)]


def test_generic_jsonc_default_keeps_old_read_callshape(tmp_path, monkeypatch):
    from core.json import utils
    path = tmp_path / "ordinary.json"
    path.write_text("{}")
    seen = []

    def original_shape(supplied, budget):
        seen.append((supplied, budget))
        return '{}'

    monkeypatch.setattr(utils, "_read_text_gated", original_shape)
    assert utils.load_json_with_comments(path) == {}
    assert seen == [(path, utils.DEFAULT_JSON_MAX_BYTES)]
