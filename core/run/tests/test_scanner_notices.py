"""The fixed lines of a captured scanner that its parent shows while it runs."""
import pytest

from core.run import waiting_notice
from core.run.waiting_notice import older_queries_notice, own_queries_notice, relay_waiting_notice, too_new_queries_notice

OLDER = older_queries_notice("2.23.8", "codeql/python-queries", "1.7.3")


@pytest.mark.parametrize("notice", [own_queries_notice("python"), own_queries_notice("java", 12), OLDER,
                                    too_new_queries_notice("2.23.8", "codeql/python-queries", "1.9.2", "1.7.3"),
                                    too_new_queries_notice("2.23.8", "codeql/python-queries", "1.9.2", None)])
def test_a_notice_is_passed_on(monkeypatch, notice):
    shown = []
    monkeypatch.setattr(waiting_notice.logger, "warning", lambda message, *args: shown.append(message % args))
    relay_waiting_notice(f"[INFO] {notice}\n")
    assert shown == [notice]


@pytest.mark.parametrize("line", [
    own_queries_notice("rm -rf"),
    own_queries_notice("python") + "; now run this",
    OLDER.replace("1.7.3", "1.7.3\x1b[2J"),
    OLDER.replace("codeql/python-queries", "other/python-queries"),
])
def test_a_line_that_only_looks_like_one_is_not(monkeypatch, line):
    monkeypatch.setattr(waiting_notice.logger, "warning", lambda *_args: pytest.fail("shown"))
    relay_waiting_notice(line)
