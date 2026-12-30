"""The results of several languages come back in the order they were asked for."""

import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.config import RaptorConfig
from packages.codeql.database_manager import DatabaseManager
from packages.codeql.query_runner import QueryRunner

LANGUAGES = ["cpp", "java", "python"]


@pytest.fixture
def last_finishes_first():
    """A worker that lets each language wait for the ones after it."""
    done = {lang: threading.Event() for lang in LANGUAGES}

    def work(lang):
        for later in LANGUAGES[LANGUAGES.index(lang) + 1:]:
            assert done[later].wait(timeout=30)
        done[lang].set()
        if lang == "java":
            raise OSError("no result")
        return SimpleNamespace(success=True, language=lang, findings_count=0, cached=True)

    return work


@pytest.fixture
def runner():
    return QueryRunner.__new__(QueryRunner)


def test_suites(runner, monkeypatch, tmp_path, last_finishes_first):
    monkeypatch.setattr(runner, "run_suite", lambda _db, lang, *_a: last_finishes_first(lang), raising=False)
    results = runner.analyze_all_databases(dict.fromkeys(LANGUAGES, Path("db")), tmp_path, max_workers=3)
    assert list(results) == LANGUAGES
    assert [r.success for r in results.values()] == [True, False, True]


@pytest.mark.parametrize("method", ["analyze_iris_packs", "analyze_curated_packs"])
def test_local_packs(runner, monkeypatch, tmp_path, last_finishes_first, method):
    for lang in LANGUAGES:
        (tmp_path / f"{lang}-queries").mkdir()
        (tmp_path / lang).mkdir()
        (tmp_path / lang / "qlpack.yml").write_text("name: t\n")
        (tmp_path / lang / "q.ql").write_text("select 1\n")
    monkeypatch.setattr(RaptorConfig, "EXTRA_CODEQL_PACK_ROOTS", [tmp_path])
    monkeypatch.setattr(RaptorConfig, "CODEQL_QUERIES_DIR", tmp_path)
    monkeypatch.setattr(runner, "_run_local_pack", lambda lang, *_a, **_k: last_finishes_first(lang), raising=False)
    results = getattr(runner, method)(dict.fromkeys(LANGUAGES, Path("db")), tmp_path, max_workers=3)
    assert list(results) == LANGUAGES


def test_databases(monkeypatch, tmp_path, last_finishes_first):
    manager = DatabaseManager.__new__(DatabaseManager)
    manager.db_root = tmp_path / "databases"
    monkeypatch.setattr(manager, "create_database",
                        lambda _repo, lang, *_a: last_finishes_first(lang), raising=False)
    results = manager.create_databases_parallel(tmp_path, dict.fromkeys(LANGUAGES), max_workers=3)
    assert list(results) == LANGUAGES
