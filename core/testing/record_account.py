"""A stand-in Linux account for tests that run the real ``raptor-audit record``.

``record`` finds its registration through the system account file, so without
this a test would need the real account's ``~/.config``. Only two things are
redirected, and only in the process that asks: the home directory found in the
account file, and the group/other-write bits of directories *above* the test's
own state (for example ``/tmp``, or a checkout made with umask 002), which a
test cannot choose. Everything below them meets the unchanged checks.

As a script: ``record_account.py HOME DATA_HOME CLI [ARGS...]``.
"""
from __future__ import annotations

from contextlib import contextmanager
import dataclasses
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

_KEY_BYTES = 32


def redirect_account(home, *roots, patch=setattr) -> None:
    """Point the account lookup at home; accept the ancestors of home and roots."""
    from core.config import _journal_account_location as location
    original_parse, original_fstat = location._parse_local_account, os.fstat
    outside = set()
    for root in (home, *roots):
        for ancestor in Path(root).parents:
            info = os.stat(ancestor)
            if info.st_mode & 0o022:
                outside.add((info.st_dev, info.st_ino))

    def parse(data, **identity):
        return dataclasses.replace(original_parse(data, **identity), home=str(home))

    def fstat(fd):
        info = original_fstat(fd)
        if (info.st_dev, info.st_ino) not in outside:
            return info
        fields, extra = info.__reduce__()[1]
        return os.stat_result((info.st_mode & ~0o022, *fields[1:]), extra)

    patch(location, "_parse_local_account", parse)
    patch(os, "fstat", fstat)


@contextmanager
def registered_account(data_home):
    """Yield a temporary account home whose registration names data_home."""
    data_home = Path(data_home)
    with TemporaryDirectory(prefix="raptor-record-account-") as home:
        config = Path(home)
        for name in (".config", "raptor"):
            config /= name
            config.mkdir(mode=0o700)
        _write(config / "journal-owner.json", json.dumps(
            {"version": 1, "journal_data_home": str(data_home)}).encode())
        store = data_home / "raptor"
        if not (store / "journal-mac.key").exists():
            # What a completed `register` leaves for a session's first record.
            data_home.mkdir(mode=0o700, exist_ok=True)
            store.mkdir(mode=0o700, exist_ok=True)
            _write(store / "journal-mac.key", os.urandom(_KEY_BYTES))
            if not (store / ".journal-mac.lock").exists():  # Shared with other keys.
                _write(store / ".journal-mac.lock", b"")
        yield home


def _write(path, content):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(content)


def run_registered_cli(args, *, data_home, **kwargs):
    """``run_standalone_cli`` for ``[python, script, ...]`` with a registration."""
    from core.testing.standalone_cli import run_standalone_cli
    if sys.platform != "linux":
        return run_standalone_cli(args, data_home=data_home, **kwargs)
    script = next(index for index, value in enumerate(args[1:], 1) if not value.startswith("-"))
    with registered_account(data_home) as home:
        return run_standalone_cli(
            [*args[:script], __file__, home, str(data_home), *args[script:]],
            data_home=data_home, **kwargs)


def _main():
    home, data_home, script = sys.argv[1:4]
    # The CLI sets up its own import path; this file's directory is not on it.
    sys.path[0] = str(Path(__file__).resolve().parents[2])
    redirect_account(home, data_home)
    import runpy
    sys.argv = [script, *sys.argv[4:]]
    runpy.run_path(script, run_name="__main__")


if __name__ == "__main__":
    _main()
