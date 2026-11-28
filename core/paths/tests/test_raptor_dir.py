"""Tests for the hard ``raptor_dir`` accessor.

Doctrine: the launcher always exports RAPTOR_DIR; reads are hard
lookups and unset surfaces as KeyError — never a fallback to cwd or
``__file__`` (on multi-checkout hosts a guess silently anchors state
to the wrong tree). The repo-root conftest pins RAPTOR_DIR for all
pytest runs, so the unset case must be exercised via delenv.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.paths import raptor_dir


class TestRaptorDir:
    def test_returns_path_of_env_value(self, monkeypatch, tmp_path):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        assert raptor_dir() == Path(str(tmp_path))

    def test_unset_raises_keyerror(self, monkeypatch):
        monkeypatch.delenv("RAPTOR_DIR", raising=False)
        with pytest.raises(KeyError):
            raptor_dir()

    def test_no_caching_reads_live_environment(self, monkeypatch, tmp_path):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path / "a"))
        assert raptor_dir() == tmp_path / "a"
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path / "b"))
        assert raptor_dir() == tmp_path / "b"
