"""What a CodeQL scan tells the user while it runs and in its report."""
import threading

import pytest

from packages.codeql import query_runner
from packages.codeql.query_runner import QueryRunner


@pytest.fixture
def said(monkeypatch):
    lines = []
    for level in ("info", "warning"):
        monkeypatch.setattr(query_runner.logger, level, lambda message, *args: lines.append(message % args))
    return lines


def test_a_note_is_said_once_and_kept_for_the_report(said):
    runner = QueryRunner(codeql_cli="/opt/codeql/codeql")
    said.clear()
    runner._note("older queries")
    runner._note("older queries")
    assert said == ["older queries"]
    assert runner.notes == ("older queries",)


def test_long_own_queries_show_that_they_still_run(monkeypatch, said):
    monkeypatch.setattr(query_runner, "_SIGN_OF_LIFE_S", 0.001)
    second_minute = threading.Event()
    record = query_runner.logger.info

    def info(message, *args):
        record(message, *args)
        if "(2 min)" in said[-1]:
            second_minute.set()

    monkeypatch.setattr(query_runner.logger, "info", info)
    with query_runner._signs_of_life("python"):
        assert second_minute.wait(5)
    assert "the first run prepares them" in said[0]
    assert "(1 min)" in said[1] and "(2 min)" in said[2]


def test_short_own_queries_show_only_the_start(said):
    with query_runner._signs_of_life("python"):
        pass
    assert len(said) == 1
    assert not [thread for thread in threading.enumerate() if thread.name == "codeql-signs-of-life"]
