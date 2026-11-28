"""The CodeQL src.zip index refuses bomb-shaped archives up front.

A CodeQL database is attacker-influenced (built over the scanned repo;
importable artifact). ``zipfile.ZipFile.__init__`` materialises the
FULL declared central directory into memory before any per-entry check
runs, so the EOCD pre-flight must fire before construction — parity
with the sibling consumer in ``core/audit/codeql_dbs.py``.
"""
from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from packages.llm_analysis.dataflow_validation import _db_indexed_files


def _forge_bomb_eocd(zip_path: Path) -> None:
    """Patch the archive's EOCD into bomb shape: a forged 60 000-entry
    count (non-sentinel, above core.zip's 10k default but checked here
    against the ratio/byte caps) backed by a 2 GiB cd-size claim."""
    data = bytearray(zip_path.read_bytes())
    eocd = data.rindex(b"PK\x05\x06")
    struct.pack_into("<HHI", data, eocd + 8, 60_000, 60_000, 0x7FFF_FFFF)
    zip_path.write_bytes(data)


def test_bomb_shaped_src_zip_refused_before_cd_parse(tmp_path, monkeypatch):
    db = tmp_path / "fake-db"
    db.mkdir()
    src_zip = db / "src.zip"
    with zipfile.ZipFile(src_zip, "w") as zf:
        zf.writestr("repo/x.py", "def handler():\n    pass\n")
    _forge_bomb_eocd(src_zip)
    _db_indexed_files.cache_clear()

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("ZipFile constructed over a bomb-shaped src.zip")

    monkeypatch.setattr(zipfile, "ZipFile", _boom)
    assert _db_indexed_files(db) == frozenset()


def test_legitimate_src_zip_still_indexed(tmp_path):
    db = tmp_path / "fake-db"
    db.mkdir()
    with zipfile.ZipFile(db / "src.zip", "w") as zf:
        zf.writestr("repo/x.py", "def handler():\n    pass\n")
    _db_indexed_files.cache_clear()
    try:
        assert "repo/x.py" in _db_indexed_files(db)
    finally:
        _db_indexed_files.cache_clear()


@pytest.fixture(autouse=True)
def _clear_index_cache():
    _db_indexed_files.cache_clear()
    yield
    _db_indexed_files.cache_clear()
