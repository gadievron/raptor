"""Lossless conversion and structural checks for launch review data."""

import json

import pytest

from core.testing.launch_catalogue import convert, load


@pytest.fixture
def sample(tmp_path):
    paths = ["z/test.py", "root.py", ".hidden/test.py", "z/a.py"]
    catalogue = {
        "version": 1, "note": "Reviewed", "sources": dict.fromkeys(paths, "a" * 64),
        "shell_routers": {"bin/router": "c" * 64},
        "sites": [{"path": path, "scope": "", "signature": "b" * 64, "count": 2,
                   "contract": "non-cli-probe", "purpose": "Probe"} for path in paths],
    }
    source = tmp_path / "input.json"
    source.write_text(json.dumps(catalogue))
    target = tmp_path / "catalogue"
    convert(source, target)
    return source, target


def test_lossless_sorted_repeatable_conversion(sample, tmp_path):
    source, target = sample
    assert load(target) == json.loads(source.read_text())
    assert (target / "root.json").is_file()
    assert (target / "folder-.hidden.json").is_file()
    shard = json.loads((target / "folder-z.json").read_text())
    assert list(shard["sources"]) == [r["path"] for r in shard["sites"]] == ["z/a.py", "z/test.py"]
    second = tmp_path / "copy"
    convert(source, second)
    assert {p.name: p.read_bytes() for p in target.iterdir()} == {
        p.name: p.read_bytes() for p in second.iterdir()}
    with pytest.raises(FileExistsError):
        convert(source, target)


@pytest.mark.parametrize("error", ["missing", "extra", "duplicate", "moved", "unsorted",
                                   "missing-pin", "bad-count", "bad-index", "duplicate-site"])
def test_corrupt_catalogue_fails_closed(sample, error):
    _, target = sample
    path = target / "folder-z.json"
    shard = json.loads(path.read_text())
    if error == "missing":
        path.unlink()
    elif error == "extra":
        (target / "extra.json").write_text("{}")
    elif error == "duplicate":
        path.write_text('{"sources": {},' + path.read_text()[1:])
    else:
        if error == "moved":
            shard["sites"][0]["path"] = "root.py"
        elif error == "unsorted":
            shard["sites"].reverse()
        elif error == "missing-pin":
            del shard["sources"]["z/a.py"]
        elif error == "bad-count":
            shard["sites"][0]["count"] = True
        elif error == "bad-index":
            shard["sites"][0]["index"] = 1
        else:
            shard["sites"][0] = dict(shard["sites"][1], index=0)
            shard["sites"][1]["index"] = 3
        path.write_text(json.dumps(shard))
    with pytest.raises(ValueError):
        load(target)


def test_conversion_escapes_controls_without_losing_text(sample, tmp_path):
    source, _ = sample
    data = json.loads(source.read_text())
    data["sites"][0]["purpose"] = "Café\x1b\x9b\u202e"
    source.write_text(json.dumps(data))
    target = tmp_path / "escaped"
    convert(source, target)
    shard = (target / "folder-z.json").read_bytes()
    assert shard.isascii() and b"\x1b" not in shard
    assert load(target) == data
