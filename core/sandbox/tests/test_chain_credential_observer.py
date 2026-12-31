"""Controls for the credential watcher's namespace attribution."""

import io
import os
import threading
import time
from types import SimpleNamespace

import pytest

from core.testing.module_views import module_function_view

from . import test_fresh_procfs_contract as contract


def _observe(tmp_path, scenario):
    stop = threading.Event()
    targets = []
    images = {}
    namespaces = {}
    opened = {}
    closed = []
    scrubbed = []

    class Thread:
        def __init__(self, *, target):
            targets.append(target)

        def start(self):
            pass

        def join(self):
            assert stop.is_set()

    def open_namespace(path, _flags):
        fd = 100 + len(opened)
        opened[fd] = namespaces[path.split("/")[2]][0]
        return fd

    def sleep(_seconds):
        if scenario == "late-scrub" and images["101"] != scrubbed[0]:
            images["101"] = scrubbed[0]  # The next sample finds the values gone.
        else:
            stop.set()

    def open_image(path, mode):
        assert mode == "rb"
        assert path.endswith("/environ")
        return io.BytesIO(images[path.split("/")[2]])

    def driver(path, beacon, payload, *, timeout, extra_env):
        assert path == tmp_path and timeout == 150
        names = tuple(extra_env)

        def image(live):
            entries = [beacon.encode() + b"=1"]
            entries.extend(
                name.encode() + b"="
                + (extra_env[name].encode() if live else b"")
                for name in names
                if scenario != "missing-name" or name != "GITHUB_TOKEN"
            )
            return b"\0".join(entries) + b"\0"

        images["101"] = image(scenario in {"payload-leak", "late-scrub"})
        scrubbed.append(image(False))
        namespaces["101"] = (1, 1)
        if scenario == "sibling":
            images["102"] = image(True)
            namespaces["102"] = (2, 2)
        elif scenario in {"transition", "payload-transition"}:
            images["102"] = image(True)
            namespaces["102"] = (
                (1, 2)
                if scenario == "payload-transition"
                else (3, 1)
            )
        (tmp_path / "credential-payload-userns").write_text(
            "user:[1]\n", encoding="utf-8",
        )
        assert len(targets) == 1
        targets[0]()
        return SimpleNamespace(stdout="RC=0", stderr="")

    private = module_function_view(contract, bindings={
        "os": module_function_view(os, bindings={
            "getpid": lambda: 999,
            "listdir": lambda path: list(images),
            "open": open_namespace,
            "fstat": lambda fd: SimpleNamespace(st_ino=opened[fd]),
            "stat": lambda path: SimpleNamespace(st_ino=namespaces[path.split("/")[2]][1]),
            "close": closed.append,
        }),
        "threading": module_function_view(threading, bindings={
            "Thread": Thread,
            "Event": lambda: stop,
        }),
        "time": module_function_view(time, bindings={
            "sleep": sleep,
        }),
        "open": open_image,
        "_drive_run_in_subprocess": driver,
    })
    try:
        private.test_agent_credentials_scrubbed_from_chain_environ(tmp_path)
    finally:
        assert sorted(closed) == sorted(opened)


@pytest.mark.parametrize(
    "scenario", ["clean", "sibling", "transition", "payload-transition"],
)
def test_observer_accepts_only_stable_payload_namespace(tmp_path, scenario):
    _observe(tmp_path, scenario)


@pytest.mark.parametrize("scenario", ["payload-leak", "late-scrub"])
def test_observer_still_rejects_payload_credentials(tmp_path, scenario):
    with pytest.raises(AssertionError) as caught:
        _observe(tmp_path, scenario)
    message = str(caught.value)
    for name in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN",
                 "ANTHROPIC_CUSTOM_HEADERS", "GITHUB_TOKEN"):
        assert "101:" + name in message


def test_observer_still_requires_credential_names(tmp_path):
    with pytest.raises(AssertionError, match="empty the value, not remove the name"):
        _observe(tmp_path, "missing-name")
