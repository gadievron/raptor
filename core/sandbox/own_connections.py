"""The connections that RAPTOR's own code makes through its proxy during a run.

``proxy-events.jsonl`` holds what sandboxed programs did. Model requests and
downloads by RAPTOR itself use the proxy's main entry and are noted here. Each
process writes one file into the run folder; the end of the run adds them to
``egress-summary.json``.

Diagnostics, not evidence: the files are unsigned, and a connection that does
not use the proxy (a model on this computer, a NO_PROXY host) is not seen.
"""
from __future__ import annotations

import atexit
import logging
import os
from pathlib import Path
import sys
import threading
from typing import Any
import uuid

from core.json import load_json, save_json
from core.security.log_sanitisation import sanitise_for_terminal
from core.startup import air_gap

logger = logging.getLogger(__name__)

#: In the run folder; one file per process.
FOLDER = "own-connections"
#: The run folder for programs that raptor.py starts.
RUN_FOLDER_VARIABLE = "RAPTOR_RUN_FOLDER"
_MAX_EVENTS = 20_000
_MAX_HOSTS = 1_000
_MAX_FILES = 1_000
_MAX_FILE_BYTES = 1024 * 1024
_COUNTS = ("connected", "refused", "failed", "maybe_sandboxed", "bytes_in", "bytes_out")

_lock = threading.Lock()
_name = ""
_registered = False
#: Run folder -> events, each with whether a sandboxed program could have made
#: it. The proxy completes an event when its connection closes.
_events: dict[str, list[tuple[dict[str, Any], bool]]] = {}
_dropped: dict[str, int] = {}


def _run_folder() -> str:
    """The folder of the run that this process works for, or ''."""
    from core.sandbox.summary import get_active_run_dir
    active = get_active_run_dir()
    telemetry = sys.modules.get("core.llm.telemetry")
    if active is None and telemetry is not None and (sink := telemetry.current_sink()) is not None:
        active = sink.path.parent
    named = os.environ.get(RUN_FOLDER_VARIABLE, "")
    if active is None and named and (Path(named) / ".raptor-run.json").is_file():
        active = Path(named)
    return os.path.abspath(active) if active is not None else ""


def note(event: dict[str, Any], *, shared: bool, otherwise: str = "") -> None:
    """Keep *event* of the proxy's main entry. Never raises.

    *shared*: a sandbox without an entry of its own, as on macOS, was open.
    *otherwise*: the run folder if this process works for none at the moment.
    """
    global _registered
    try:
        folder = _run_folder() or otherwise
        with _lock:
            kept = _events.setdefault(folder, [])
            if len(kept) < _MAX_EVENTS:
                kept.append((event, shared))
            else:
                _dropped[folder] = _dropped.get(folder, 0) + 1
            if not _registered:
                _registered = True
                atexit.register(write_all)
    except Exception:  # noqa: BLE001 - a record must not end a connection
        logger.debug("own connection not recorded", exc_info=True)


def _count(events: list[tuple[dict[str, Any], bool]]) -> list[dict[str, Any]]:
    """One row per host and port."""
    rows: dict[tuple[str, int], dict[str, Any]] = {}
    for event, shared in events:
        key = (str(event.get("host") or "<unknown>"), int(event.get("port") or 0))
        row = rows.setdefault(key, {"host": key[0], "port": key[1], **dict.fromkeys(_COUNTS, 0)})
        result = str(event.get("result"))
        if result in ("allowed", "timed_out"):
            row["connected"] += 1
        elif result.startswith("denied_") or event.get("audit_enforce"):
            row["refused"] += 1
        elif result.startswith("would_deny_"):
            continue  # The connection itself has an event of its own.
        else:
            row["failed"] += 1
        row["maybe_sandboxed"] += shared
        row["bytes_in"] += event.get("bytes_u2c") or 0
        row["bytes_out"] += event.get("bytes_c2u") or 0
    return sorted((row for row in rows.values() if row["connected"] + row["refused"] + row["failed"]),
                  key=lambda row: (row["host"], row["port"]))


def _adopt_refused(run_dir: str = "") -> None:
    """Connections that the air gap mode refused before they reached a proxy."""
    refused, more = air_gap.take_refused()
    for event in refused:
        note(event, shared=False, otherwise=run_dir)
    if more:
        folder = _run_folder() or run_dir
        with _lock:
            _dropped[folder] = _dropped.get(folder, 0) + more


def write(run_dir: Path) -> None:
    """Write what this process has noted for *run_dir*. May be repeated."""
    global _name
    _adopt_refused(os.path.abspath(run_dir))
    with _lock:
        kept, dropped = list(_events.get(os.path.abspath(run_dir), ())), _dropped.get(os.path.abspath(run_dir), 0)
        if not _name.startswith(f"{os.getpid()}-"):  # A forked child writes its own file.
            _name = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        name = _name
    if not kept or not Path(run_dir).is_dir():
        return
    rows = _count(kept)
    folder = Path(run_dir) / FOLDER
    # Sandboxed programs can write into the run folder, and plant a link there.
    if not folder.is_symlink():
        folder.mkdir(mode=0o700, exist_ok=True)
    if folder.is_symlink():
        logger.warning("RAPTOR's own connections are not recorded: %s is a link.",
                       sanitise_for_terminal(str(folder), max_len=500))
        return
    save_json(folder / f"{name}.json", {
        "hosts": rows[:_MAX_HOSTS], "not_listed": dropped + sum(
            row["connected"] + row["refused"] + row["failed"] for row in rows[_MAX_HOSTS:])}, mode=0o600)


def write_all() -> None:
    """At exit: write every run's file; name hosts that belong to no run folder."""
    _adopt_refused()
    for folder in list(_events):
        try:
            if folder:
                write(Path(folder))
            elif rows := [row for row in _count(_events[folder]) if row["connected"]]:
                logger.info("RAPTOR connected to %s. This process has no run folder to record it in.",
                            sanitise_for_terminal(", ".join(row["host"] for row in rows), max_len=500))
        except Exception:  # noqa: BLE001 - the record never changes how a command ends
            logger.debug("own connections not written", exc_info=True)


def _usable(row: Any) -> bool:
    return (isinstance(row, dict) and isinstance(row.get("host"), str) and type(row.get("port")) is int
            and all(type(row.get(name)) is int and row[name] >= 0 for name in _COUNTS))


def collect(run_dir: Path) -> dict[str, Any]:
    """The files of all processes of a run as one table."""
    rows: dict[tuple[str, int], dict[str, Any]] = {}
    processes = unreadable = not_listed = 0
    # Programs that a run starts may keep their results in a folder of their own in it.
    folders = [Path(run_dir), *(path for path in sorted(Path(run_dir).glob("*")) if path.is_dir())]
    files = [file for parent in folders if not parent.is_symlink() and not (parent / FOLDER).is_symlink()
             for file in sorted((parent / FOLDER).glob("*.json"))]
    for file in files[:_MAX_FILES]:
        found = None if file.is_symlink() else load_json(file, max_bytes=_MAX_FILE_BYTES)
        if not isinstance(found, dict):
            found = {}
        hosts = found.get("hosts")
        if not isinstance(hosts, list) or not all(map(_usable, hosts)):
            unreadable += 1
            continue
        processes += 1
        more = found.get("not_listed")
        not_listed += more if type(more) is int and more > 0 else 0
        for row in hosts:
            total = rows.setdefault((row["host"], row["port"]),
                                    {"host": row["host"], "port": row["port"], **dict.fromkeys(_COUNTS, 0)})
            for name in _COUNTS:
                total[name] += row[name]
    return {"processes": processes, **{name: sum(row[name] for row in rows.values()) for name in _COUNTS},
            "not_listed": not_listed, "unreadable_records": unreadable + max(0, len(files) - _MAX_FILES),
            "hosts": [rows[key] for key in sorted(rows)]}
