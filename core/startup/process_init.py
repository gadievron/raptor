"""Common process-level initialisation for RAPTOR scripts.

Importing this module enables:

- ``faulthandler``: dumps all thread stacks on SIGUSR1 (Linux/macOS)
  and on fatal signals (SIGSEGV, SIGBUS, SIGABRT, SIGFPE). Only when
  ``sys.stderr`` has a real file descriptor — under a captured /
  in-memory stderr (e.g. some test harnesses), ``init()`` silently
  does nothing.
- ``~/.config/raptor`` and ``~/.local/share/raptor`` are made private when
  RAPTOR itself is the running program (``core.startup.config_folder``).
- Future: structured logging setup, locale normalisation, etc.

Usage in libexec scripts (one import, no function call needed)::

    import core.startup.process_init  # noqa: F401,E402
"""

from __future__ import annotations

import faulthandler
import importlib.util
import io
import os
import shlex
import signal
import sys
from pathlib import Path

from core.startup import python_version

# Before anything that an older Python cannot even import.
python_version.require()


def _install_protection_active() -> bool:
    """True when this process runs inside the protected launch namespace.

    The env marker alone is display/convenience state: any in-namespace
    process controls its own environ, so a stripped variable must not
    skip import hardening while the read-only mounts still apply. When
    the marker is absent, derive the posture from kernel facts —
    ``verify_inside()`` requires read-only installation mounts,
    no_new_privs and empty capability sets, a conjunction ordinary
    sessions fail at the first cheap probe. On success the marker is
    restored so downstream gates (and child processes) see a consistent
    posture again.
    """
    if os.environ.get("RAPTOR_INSTALL_PROTECTED") == "1":
        return True
    try:
        from core.startup.install_guard import verify_inside
        verify_inside()
    except (ImportError, OSError, RuntimeError, ValueError):
        return False
    os.environ["RAPTOR_INSTALL_PROTECTED"] = "1"
    return True


# Run before dependency discovery: writable search paths must not satisfy
# the protected helper's package checks. This does not cover startup hooks
# that ran before this file; isolated entry points close that earlier route.
if _install_protection_active():
    try:
        from core.security.python_imports import harden_import_paths
        harden_import_paths()
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        raise SystemExit("RAPTOR: protected Python import paths could not be established; "
                         "restart through bin/raptor --protect-install") from exc


if (
    not os.environ.get("CI")
    and not os.environ.get("RAPTOR_CI")
    and os.environ.get("_RAPTOR_DEP_CHECK", "1") != "0"
):
    _REQUIRED_DEPS = ("requests", "pydantic", "openai", "yaml")
    _missing = [m for m in _REQUIRED_DEPS if importlib.util.find_spec(m) is None]
    if _missing:
        _in_venv = sys.prefix != sys.base_prefix
        _hint = "uv sync --locked" if _in_venv else "source .venv/bin/activate"
        _advice = f"  run: {_hint}\n"
        _left_out = "".join(filter(str.isprintable, os.environ.get("_RAPTOR_LEFT_OUT", "")))
        if _left_out:
            # Set where PATH is cleaned (core/startup/project_path.py). To
            # activate the same environment again would not help.
            _advice = (
                f"  not used, because it lies in or beside the scanned project: {_left_out}\n"
                "  if RAPTOR's virtual environment is among these, make it in RAPTOR's own folder:\n"
                f"  cd {shlex.quote(str(Path(__file__).resolve().parents[2]))} && uv sync --locked && source .venv/bin/activate\n"
            )
        sys.stderr.write(
            f"raptor: missing dependencies: {', '.join(_missing)}\n"
            f"{_advice}"
            f"  interpreter: {sys.executable}\n"
        )
        raise SystemExit(1)
    del _missing, _REQUIRED_DEPS


def _stderr_has_fileno() -> bool:
    try:
        sys.stderr.fileno()
        return True
    except (OSError, io.UnsupportedOperation):
        return False


def init() -> None:
    """One-shot process bootstrap — safe to call multiple times."""
    from core.security.launch_scratch import restore
    try:
        restore()
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        raise SystemExit('RAPTOR: temporary directory or launch metadata unavailable or invalid; '
                         'check TMPDIR and restart launcher sessions through bin/raptor') from exc
    if not _stderr_has_fileno():
        return
    faulthandler.enable()
    if hasattr(signal, "SIGUSR1"):
        faulthandler.register(signal.SIGUSR1, all_threads=True, file=sys.stderr)


init()

# Here, because every entry point imports this module before anything that can
# register a key or start a child. Not for a test or library that imports it.
from core.startup import config_folder  # noqa: E402

if config_folder.started_as_program():
    config_folder.at_process_start()
