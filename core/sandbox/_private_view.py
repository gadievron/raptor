"""Say early, and in one message, that this host cannot protect the keys.

Beside a models config or a signing key every sandboxed command needs its own
view of the filesystem. Stock containers do not allow one.
"""

from __future__ import annotations

from collections.abc import Callable
import contextlib
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
import threading

from core.sandbox.errors import (
    SANDBOX_ENGAGE_EXIT_CODE, PrivateViewRefused, SandboxSetupError, StreamRefused,
)
from core.sandbox.mount_ns import NO_FRESH_SYSFS

logger = logging.getLogger(__name__)

DOCKER_OPTIONS = ("--security-opt seccomp=raptor-seccomp.json --security-opt apparmor=unconfined "
                  "--security-opt systempaths=unconfined")
_PROFILE = ("The file is core/container/raptor-seccomp.json from RAPTOR's folder. Docker reads it "
            "on the computer where you type docker run, so give its path there.")
_APPARMOR_SETTING = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
_REFUSALS = {one.__name__: one for one in (PrivateViewRefused, StreamRefused)}
_CHOOSE_USER = "In a container, choose one with docker run --user."
_SEE = 'See "Mount namespace unavailable" in docs/sandbox.md.'


def _reason(*, config: bool, key: bool) -> str:
    if config and key:
        return "A models config is present and RAPTOR's own signing key is in use"
    if config:
        return "A models config is present"
    if key:
        return "RAPTOR's own signing key is in use, which protects its saved results"
    return "A models config or RAPTOR's own signing key is in use"


def _remedy(container: str | None) -> str:
    if container == "podman":
        return (
            "this container does not allow it. Podman's options --security-opt "
            "seccomp=unconfined, apparmor=unconfined and unmask=ALL switch off the limits of "
            "the whole container that can prevent it. If you cannot use them, or they do not "
            "help, run RAPTOR on the host or in a virtual machine.")
    if container == "docker":
        return (
            f"this container does not allow it. Start the container with {DOCKER_OPTIONS}. "
            f"{_PROFILE} The other two options switch off limits of the whole container.")
    return (
        "this host could not give it one. Allow unprivileged user namespaces and install "
        f"newuidmap and newgidmap. A Docker container needs the options {DOCKER_OPTIONS}. "
        f"{_PROFILE}")


def _host_setting() -> str:
    """The setting of Ubuntu's kernel that can prevent it too, also in a container."""
    try:
        with open(_APPARMOR_SETTING, encoding="ascii") as setting:
            if setting.read().strip() != "1":
                return ""
    except (OSError, ValueError):
        return ""
    return (" The host's setting kernel.apparmor_restrict_unprivileged_userns is 1, which "
            "can be a further reason. The host's administrator can set it to 0.")


def _container() -> str | None:
    if os.path.exists("/run/.containerenv"):
        return "podman"
    return "docker" if os.path.exists("/.dockerenv") else None


def _what_is_protected() -> tuple[bool, bool]:
    """Whether there is a models config, and whether a signing key is loaded."""
    from core.llm.detection import _models_config_path
    from core.security import mac_key
    config = _models_config_path()
    try:
        own = mac_key._retained_fd_identity(os.stat(config, follow_symlinks=False))
    except OSError:
        own = None
    return os.path.lexists(config), bool(
        tuple(mac_key._RETAINED_KEYS)
        or any(identity != own for identity in tuple(mac_key._NORMAL_DENIAL_RECORDS)))


def _as_root() -> str:
    """What root is told: beside a config or key nothing is started as root."""
    if os.getuid() != 0:
        return ""
    return f" RAPTOR also has to run as an ordinary user, not as root. {_CHOOSE_USER}"


def advice() -> str:
    """The reason that holds now, and what the operator can do about it."""
    config, key = _what_is_protected()
    return (f"{_reason(config=config, key=key)}. Every sandboxed command then needs its own "
            f"view of the filesystem, without the keys, and {_remedy(_container())}"
            f"{_host_setting()}{_as_root()} {_SEE}")


def refusal(reason: str, *, host_failed: bool = False) -> SandboxSetupError:
    """The error for a command that got no private view.

    The host is named as the cause only if it is. On a host that can give the
    view, the command itself is the cause, for example a program in a folder
    that the call did not declare.
    """
    from . import context
    if host_failed or not (context.check_net_available() and context.check_mount_available()):
        return PrivateViewRefused(reason, advice())
    return SandboxSetupError(reason)


def refusal_of_root(reason: str) -> SandboxSetupError:
    """The error for a protected command of a user that cannot have one."""
    if os.getuid() != 0:
        return SandboxSetupError(reason)
    config, key = _what_is_protected()
    return PrivateViewRefused(
        reason, f"{_reason(config=config, key=key)}. Then RAPTOR has to run as an "
                f"ordinary user, not as root. {_CHOOSE_USER} {_SEE}")


@contextlib.contextmanager
def _notices_after():
    """Hold back what this thread logs to the terminal until it is not refused.

    After a refusal nothing runs, and notices about a weaker sandbox would only
    stand before the message. Log files get every line at once.
    """
    held: list[tuple[logging.Handler, logging.LogRecord]] = []
    thread = threading.get_ident()
    loggers = [logging.getLogger(), *(
        one for one in tuple(logging.Logger.manager.loggerDict.values())
        if isinstance(one, logging.Logger))]
    handlers = {handler for one in loggers for handler in one.handlers
                if isinstance(handler, logging.StreamHandler)
                and not isinstance(handler, logging.FileHandler)}
    filters = []
    for handler in handlers:
        def hold(record, handler=handler):
            if record.thread != thread:
                return True
            held.append((handler, record))
            return False
        handler.addFilter(hold)
        filters.append((handler, hold))
    refused = False
    try:
        yield
    except (PrivateViewRefused, StreamRefused):
        refused = True
        raise
    finally:
        for handler, hold in filters:
            handler.removeFilter(hold)
        if not refused:
            for handler, record in held:
                handler.handle(record)


def _trial(folder: str, stdin) -> None:
    from .context import run
    run(["/usr/bin/true"], target=folder, output=folder, restrict_reads=True,
        block_network=True, capture_output=True, timeout=60, stdin=stdin)


def _ask(key: str, *, stdin=subprocess.DEVNULL, stage: str = "") -> None:
    """Try a command in a process of its own, and raise what it was refused with.

    A process that has started a sandboxed command may not use further signing
    keys for the first time. So this one starts none: the run that asks still
    has keys to load. *key* names the kind that the other process loads, to be
    under the same rules as the run, or is empty.
    """
    from core.config import RaptorConfig
    env = RaptorConfig.get_safe_env()
    if config := os.environ.get("RAPTOR_CONFIG"):
        env["RAPTOR_CONFIG"] = os.path.abspath(config)
    try:
        done = subprocess.run(
            [sys.executable, "-m", "core.sandbox._private_view", key],
            cwd=Path(__file__).resolve().parents[2], env=env, stdin=stdin,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            timeout=120, check=False)
        if done.returncode != SANDBOX_ENGAGE_EXIT_CODE:
            return
        kind, reason, instructions = json.loads(done.stdout)
        refusal_type = _REFUSALS[kind]
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        logger.debug("the trial command gave no answer: %s", error)
        return
    raise refusal_type(reason, f"{stage}{instructions}")


def require_codeql_view(has_work: Callable[[], bool]) -> None:
    """Refuse now what a CodeQL stage in another process would refuse later.

    That stage uses a signing key even if this run does not. *has_work* tells
    whether the stage will start a command at all, that is whether CodeQL knows
    a language of the project. It is asked only if the answer is a refusal.
    """
    from core.security.operator_folders import nothing_to_guard
    if sys.platform != "linux" or not nothing_to_guard():
        return  # require_private_view has asked already.
    with _notices_after():
        try:
            _ask("codeql", stage="For the CodeQL stage: ")
        except PrivateViewRefused:
            if has_work():
                raise


def require_private_view(*, stdin=subprocess.DEVNULL, key: str = "journal") -> None:
    """Refuse now what the first sandboxed command of this run would refuse.

    One harmless command is started the way the real ones are, in a process that
    does not get this run's --sandbox and --sandbox-floor. The real command still
    has the last word. *stdin* is what the run gives its commands, None if they
    get its own input. *key* is a kind that the run has loaded, if it has
    loaded any. Call this after that and before the run works. Without a config
    or a key nothing is started. Any other fault is left to the real command.
    """
    from core.security.operator_folders import nothing_to_guard
    if sys.platform != "linux" or nothing_to_guard():
        return
    _config, loaded = _what_is_protected()
    _ask(key if loaded else "", stdin=stdin)


def _try() -> None:
    from core.run.scratch import scratch_dir
    with scratch_dir("raptor-view-") as folder:
        try:
            _trial(str(folder), None)
        except StreamRefused as stream:
            try:
                _trial(str(folder), subprocess.DEVNULL)
            except PrivateViewRefused as host:
                raise PrivateViewRefused(
                    host.reason, f"{host.instructions}\n  → {stream.instructions}") from stream
            raise


def _answer(key: str) -> int:
    if key == "codeql":
        from packages.codeql import cache_integrity
        cache_integrity.prepare_for_run()
    elif key == "journal":
        from core.coverage import journal_mac
        journal_mac.prepare_for_run()
    try:
        _try()
    except (PrivateViewRefused, StreamRefused) as error:
        if NO_FRESH_SYSFS in str(error.__cause__):
            return 0  # Parts of the run can work without. The real command says it.
        json.dump([type(error).__name__, error.reason, error.instructions], sys.stdout)
        return SANDBOX_ENGAGE_EXIT_CODE
    except (SandboxSetupError, OSError, ValueError, subprocess.SubprocessError):
        pass  # The real command says it.
    return 0


if __name__ == "__main__":
    # The class that run() raises, not the copy of this module.
    from core.sandbox import _private_view
    sys.exit(_private_view._answer(sys.argv[1]))
