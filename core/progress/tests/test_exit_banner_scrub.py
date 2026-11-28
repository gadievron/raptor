"""The failure banner scrubs attacker-influenced exception text.

Exceptions that abort a scan routinely quote target-derived bytes —
paths, parse errors quoting content, subprocess stderr. A scanned repo
containing an OSC 52 clipboard-write sequence must land in the
operator's terminal escaped (``\\x1b``), never live.
"""
import io

import pytest

from core import progress
from core.testing.module_bindings import patch_module_attribute

# OSC 52 clipboard write + CSI clear-screen — the finding's scenario.
_HOSTILE = "parse error near \x1b]52;c;ZXZpbA==\x07 then \x1b[2J done"


@pytest.fixture
def stream(monkeypatch) -> io.StringIO:
    out = io.StringIO()
    patch_module_attribute(monkeypatch, progress, 'sys', 'stderr', out)
    return out


def test_exit_banner_escapes_exception_repr(stream: io.StringIO) -> None:
    with pytest.raises(ValueError):
        with progress.HackerProgress(operation='owned-op'):
            raise ValueError(_HOSTILE)
    text = stream.getvalue()
    assert 'owned-op failed:' in text
    assert '\x1b' not in text
    assert '\\x1b' in text


def test_exit_banner_bounds_flood(stream: io.StringIO) -> None:
    with pytest.raises(ValueError):
        with progress.HackerProgress(operation='owned-op'):
            raise ValueError('A' * 100_000)
    banner = stream.getvalue().splitlines()[-1]
    # _scrub truncates with an explicit elision marker.
    assert len(banner) < 1_000
    assert 'chars]' in banner
