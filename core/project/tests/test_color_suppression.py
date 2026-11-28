"""The colour helper honours NO_COLOR and TERM=dumb."""

import pytest

from core.project import cli


@pytest.fixture
def tty_stdout(monkeypatch):
    monkeypatch.setattr(cli.os, "isatty", lambda fd: True)


def test_colours_on_a_plain_tty(tty_stdout, monkeypatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    assert cli._c("ok", "32") == "\033[32mok\033[0m"


def test_no_color_env_disables_colour(tty_stdout, monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    assert cli._c("ok", "32") == "ok"


def test_term_dumb_disables_colour(tty_stdout, monkeypatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "dumb")
    assert cli._c("ok", "32") == "ok"


def test_non_tty_disables_colour(monkeypatch) -> None:
    monkeypatch.setattr(cli.os, "isatty", lambda fd: False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert cli._c("ok", "32") == "ok"
