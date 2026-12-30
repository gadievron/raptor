"""Parent-side paths whose contents read-restricted children do not need."""

from __future__ import annotations

import contextlib
import logging
import os
import stat
import subprocess
import sys
from dataclasses import dataclass


def _stream_advice(name: str | None, descriptor: int, info) -> str:
    """Name the refused stream of RAPTOR or of the command, and a way out."""
    mode = info.st_mode
    kind = ("a socket" if stat.S_ISSOCK(mode)
            else "a terminal" if stat.S_ISCHR(mode) and os.isatty(descriptor)
            else "a device" if stat.S_ISCHR(mode) or stat.S_ISBLK(mode)
            else "a folder" if stat.S_ISDIR(mode)
            else "a file outside the local disks")
    if name == "stdin":
        return (f"The input (stdin) is {kind}, which a sandboxed command must not get beside "
                "a models config or signing key. Start RAPTOR again with `< /dev/null`.")
    if name in ("stdout", "stderr"):
        return (f"The output ({name}) is {kind}, which a sandboxed command must not get beside "
                "a models config or signing key. Send it to a file on a local disk or through "
                "a pipe.")
    return ""


def require_key_descriptor_exclusion(descriptors, identities, *, names=None) -> None:
    """Refuse actual descriptors for held keys or their directory ancestors.

    The trusted parent obtains identities from original key custody, never
    from child DATA. A caller declaration cannot waive this check. Descriptors
    remain borrowed: this function neither reads nor closes them.
    """
    if not identities:
        return
    from .errors import SandboxSetupError, StreamRefused
    from ._fd_sweep import require_plain_data_descriptor

    for descriptor in descriptors:
        try:
            info = os.fstat(descriptor)
        except (OSError, TypeError, ValueError) as error:
            raise SandboxSetupError(
                "protected-key descriptor admission could not be verified"
            ) from error
        if (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) in identities:
            raise SandboxSetupError(
                "child descriptor would expose protected key custody"
            )
        try:
            require_plain_data_descriptor(descriptor)
        except (OSError, TypeError, ValueError, OverflowError, MemoryError) as error:
            raise StreamRefused(
                "child descriptor capability is not admitted under key protection",
                _stream_advice((names or {}).get(descriptor), descriptor, info)
            ) from error


def _refused_source(descriptor: int, asked: str | None) -> tuple[str, str]:
    """Reason and way out for a source that is or holds a protected file.

    *asked* is the path under which the program would have got it.
    """
    from core.security.log_sanitisation import escape_nonprintable
    from ._storage_location import name_of

    try:
        real = name_of(descriptor)
    except OSError:
        real = asked or "a folder of this launch"
    asked, real = escape_nonprintable(asked or real), escape_nonprintable(real)
    leads = "" if asked == real else f", which leads to {real}"
    return (f"the program would be able to read {asked}{leads}. That is, or contains, RAPTOR's "
            "models config or signing key",
            f"choose a target, output or tool folder without them in place of {asked}. "
            "If it is a link, point it to a folder of its own.")


def require_key_mount_source_exclusion(descriptors, identities, *, names=None) -> None:
    """Check internal pinned bind objects, which never become target handles.

    *names* maps a descriptor to the path that was asked for.
    """
    if not identities:
        return
    from .errors import SandboxSetupError

    for descriptor in descriptors:
        try:
            info = os.fstat(descriptor)
        except (OSError, TypeError, ValueError, OverflowError, MemoryError) as error:
            raise SandboxSetupError("protected-key bind source is uncertain") from error
        if (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) in identities:
            raise SandboxSetupError(*_refused_source(descriptor, (names or {}).get(descriptor)))
        from ._fd_sweep import require_local_data_filesystem

        try:
            require_local_data_filesystem(descriptor)
        except (OSError, TypeError, ValueError, OverflowError, MemoryError) as error:
            raise SandboxSetupError(
                "bind source filesystem is not admitted under key protection"
            ) from error


def require_other_storage(descriptors, folders, identities) -> None:
    """Refuse a grant that shows a protected file under another name.

    Once per launch, beside a protected file: ``descriptors`` are the pinned
    grants, ``folders`` the system folders that the child binds by path.
    """
    from core.security.config_location import ConfigLocationError, config_location
    from core.security.log_sanitisation import escape_nonprintable
    from ._storage_location import StorageView, held_files, name_of, shows
    from .errors import SandboxSetupError

    opened = []
    try:
        for folder in folders:
            try:
                opened.append(os.open(folder, os.O_PATH | os.O_CLOEXEC))
            except FileNotFoundError:
                continue
        view = StorageView()
        # A missing config may appear while the child runs.
        config = os.path.realpath(config_location().file)
        protected = {config: view.places_of_path(config), **held_files(view, identities)}
        refused = next(((name_of(descriptor), name)
                        for descriptor in (*descriptors, *opened)
                        for granted in (view.places(descriptor),)
                        for name, places in protected.items() if shows(granted, places)), None)
        view.require_unchanged()
    except (ConfigLocationError, OSError, ValueError) as error:
        raise SandboxSetupError(
            f"granted folders could not be compared with the protected files: {error}",
            "stop whatever is changing mounts or folders, then try again") from error
    finally:
        for descriptor in opened:
            os.close(descriptor)
    if refused is not None:
        source, name = map(escape_nonprintable, refused)
        raise SandboxSetupError(
            f"the sandboxed program would be able to read {name} through {source}: both "
            "lead to the same storage, by a bind mount or an overlay",
            f"do not give {source} to the program, or keep {name} in a folder that is "
            "not stored below it")


def prepare_key_descriptor_exclusion(kwargs):
    """Bind caller streams once and check all forwarded parent descriptors.

    This covers original inputs before dispatch. Backends must independently
    check their final duplicated streams and final grant objects. No guarantee
    about unregistered keys or hostile in-process FD replacement is made.
    """
    from core.security.mac_key import existing_key_launch_exclusions

    identities = existing_key_launch_exclusions()
    if not identities:
        return identities
    from .errors import SandboxSetupError

    descriptors = tuple(kwargs.get("pass_fds") or ())
    if "pass_fds" in kwargs:
        kwargs["pass_fds"] = descriptors
    descriptors = list(descriptors)
    names: dict[int, str] = {}
    if (kwargs.get("stdin") is None and kwargs.get("input") is None
            and os.isatty(0)):
        # An operator's terminal is never admitted. A caller that merely
        # inherited it did not ask to share it, so give the child no input
        # rather than refuse. An explicit terminal is still refused below.
        kwargs["stdin"] = subprocess.DEVNULL
    for index, name in enumerate(("stdin", "stdout", "stderr")):
        value = kwargs.get(name)
        if value is None:
            if name in ("stdout", "stderr") and kwargs.get("capture_output"):
                continue  # Backend-created pipes are checked after installation.
            if name == "stdin" and kwargs.get("input") is not None:
                continue
            descriptors.append(index)
            names.setdefault(index, name)
        elif type(value) is int:
            if value >= 0:
                descriptors.append(value)
                names.setdefault(value, name)
        else:
            try:
                descriptor = value.fileno()
                if type(descriptor) is not int or descriptor < 0:
                    raise ValueError("invalid stream descriptor")
            except (AttributeError, OSError, TypeError, ValueError) as error:
                raise SandboxSetupError(
                    "protected-key stream admission could not be verified"
                ) from error
            kwargs[name] = descriptor
            descriptors.append(descriptor)
            names.setdefault(descriptor, name)
    require_key_descriptor_exclusion(descriptors, identities, names=names)
    return identities


def require_config_outside_writable(paths, *, descriptors=()) -> None:
    """Refuse a writable grant that is the models config folder or above it.

    A child that can write there chooses the config of every later run, with
    or without a key or a config today. Callers leave out grants served by the
    launch's own private filesystem. ``descriptors`` are the objects actually
    pinned for the grants, checked by identity.
    """
    from core.security.config_location import ConfigLocationError, config_location
    from core.security.log_sanitisation import escape_nonprintable
    from .errors import SandboxSetupError

    host = [os.fspath(path) for path in paths if path]
    descriptors = tuple(descriptors)
    if not host and not descriptors:
        return
    try:
        location = config_location()
        refused = next((path for path in host if location.covered_by(path)), None)
        if refused is None and any(map(location.covered_by_descriptor, descriptors)):
            refused = "a folder that changed during setup"
        if refused is None:
            refused = _other_name_of_config(host, descriptors, location)
    except (ConfigLocationError, OSError) as error:
        raise SandboxSetupError(
            f"writable folders could not be checked against the models config: {error}",
            "check that HOME and RAPTOR_CONFIG name folders you can read, then "
            "try again") from error
    if refused is None:
        return
    name = escape_nonprintable(refused)
    raise SandboxSetupError(
        f"the sandboxed program would be able to write to {name}, which holds or leads "
        f"to the models config location ({location}), and so "
        "could replace that config",
        "choose an output folder that does not contain the config, for example a "
        "subfolder of your home directory such as ~/raptor-out. If the folder named "
        "above is the temporary folder, set TMPDIR to another one")


def _other_name_of_config(paths, descriptors, location) -> str | None:
    """A grant whose storage holds the config location, though its path does not.

    Only a proven match counts here: this runs for every launch, with or
    without a config. Beside a credential, uncertainty is refused as well, by
    ``require_other_storage``.
    """
    if sys.platform != "linux":
        return None
    from ._storage_location import StorageView, name_of, shows

    opened, places = [], set()
    try:
        view = StorageView()
        # Also the folders and links on the way: they decide what the file is.
        for place in location.places:
            with contextlib.suppress(OSError):
                places |= view.places_of_path(place)
        for path in paths:
            with contextlib.suppress(OSError):
                opened.append(os.open(path, os.O_PATH | os.O_CLOEXEC))
        for descriptor in (*descriptors, *opened):
            with contextlib.suppress(OSError):
                granted = view.places(descriptor)
                granted |= view.places_mounted_below(name_of(descriptor))
                if shows(granted, places):
                    return f"{name_of(descriptor)}, another name for the same storage"
    except OSError:
        pass  # No usable mount table.
    finally:
        for descriptor in opened:
            os.close(descriptor)
    return None


def models_config_read_paths() -> tuple[str, ...]:
    """Snapshot the active config's spellings before changing child HOME/env.

    Resolve location only: never open the configuration or discover models.
    The LLM resolver remains the authority for RAPTOR_CONFIG and the default.
    Backends without an overriding read denial retain their existing policy.
    """
    from core.llm.detection import _models_config_path
    from core.llm.budget_errors import LLMBudgetExceededError

    try:
        path = _models_config_path()
        lexical = os.path.abspath(os.environ.get("RAPTOR_CONFIG") or os.fspath(path))
        resolved = os.path.realpath(path)
    except LLMBudgetExceededError:
        raise
    except (OSError, RuntimeError, ValueError):
        logging.getLogger(__name__).warning(
            "Sandbox: models config path could not be resolved; existing read policy retained"
        )
        return ()
    return tuple(dict.fromkeys((lexical, resolved)))


@dataclass(frozen=True)
class HiddenConfig:
    """An existing secret file, and what to cover to hide it from a child."""

    file: str  # resolved path
    file_identity: tuple[int, int]
    cover: str  # the file, or the directory that exists only to hold it
    cover_identity: tuple[int, int]
    identities: frozenset[tuple[int, int]]  # the file and its ancestors, by every name
    other_names: tuple[str, ...] = ()  # where else a mount shows the file or the cover


def legacy_config_to_hide() -> HiddenConfig | None:
    """The old LiteLLM config, for as long as it exists.

    It can hold provider keys, and unlike a models.json it does not put a
    launch under key protection: people keep the file for other tools, and
    that must not make their launches refuse. It is read by nobody here.

    The whole ``litellm`` directory is covered when the file really is in it.
    Saving a file by renaming a new one over it removes a cover on the file
    itself, in every mount namespace. The directory's cover stays.
    """
    from core.llm.litellm_migration import legacy_config_path
    from .errors import SandboxSetupError

    try:
        path = legacy_config_path()
        file = os.path.realpath(path)
        info = os.stat(file)
        if not stat.S_ISREG(info.st_mode):
            return None
        parent = os.path.dirname(file)
        cover = parent if parent == os.path.realpath(path.parent) else file
        ancestors = []
        step = file
        while step != os.path.dirname(step):
            step = os.path.dirname(step)
            ancestors.append(os.stat(step))
        cover_info = os.stat(cover)
    except (FileNotFoundError, NotADirectoryError, RuntimeError):
        return None  # No such file, or no home directory.
    except OSError as error:
        raise SandboxSetupError(
            f"RAPTOR cannot check whether there is an old LiteLLM config at {path}: "
            f"{error.strerror}",
            "make that location accessible to you, or remove what is there") from error
    others = _other_names(cover, file)
    for step in others:
        while True:
            with contextlib.suppress(OSError):
                ancestors.append(os.stat(step))
            if step == os.path.dirname(step):
                break
            step = os.path.dirname(step)
    return HiddenConfig(
        file=file, file_identity=(info.st_dev, info.st_ino), cover=cover,
        cover_identity=(cover_info.st_dev, cover_info.st_ino),
        identities=frozenset((item.st_dev, item.st_ino) for item in (info, *ancestors)),
        other_names=others)


def _other_names(cover: str, file: str) -> tuple[str, ...]:
    """Other paths to the same storage. Never a reason to refuse a launch."""
    if sys.platform != "linux":
        return ()
    from ._storage_location import StorageView

    try:
        view = StorageView()
        covers = view.names(view.places_of_path(cover))
        files = view.names(view.places_of_path(file)) if file != cover else ()
    except OSError as error:
        logging.getLogger(__name__).info(
            "Sandbox: other mounts of the old LiteLLM config were not looked for: %s", error)
        return ()
    names = [name for name in covers if name != cover]
    names += [name for name in files if os.path.dirname(name) not in (cover, *names)]
    return tuple(names)


def require_hidden_config_descriptors(hidden: HiddenConfig, stdin, stdout, stderr,
                                      pass_fds) -> None:
    """Refuse to pass a child an open file that leads around the cover.

    A descriptor keeps the parent's view of the filesystem. One for the file,
    or for a directory above it, would still reach the contents.
    """
    from .errors import SandboxSetupError

    streams = [number if stream is None else stream
               for number, stream in enumerate((stdin, stdout, stderr))]
    for value in (*streams, *(pass_fds or ())):
        try:
            descriptor = value if isinstance(value, int) else value.fileno()
            if descriptor < 0:
                continue  # PIPE, DEVNULL and STDOUT.
            info = os.fstat(descriptor)
        except (AttributeError, OSError, ValueError):
            continue  # Not open: the launch itself reports that.
        if (info.st_dev, info.st_ino) in hidden.identities:
            raise SandboxSetupError(
                "an open file passed to the child would expose the old LiteLLM config",
                "close it, or do not pass it to the child")


def report_exposed_legacy_config(hidden: HiddenConfig | None, reason: str,
                                 read_grants=None) -> bool:
    """Whether a launch without a cover leaves the file readable; warn once.

    ``read_grants`` is the read allowlist the kernel enforces on the child, or
    None when there is none.
    """
    if hidden is None:
        return False
    if read_grants is not None:
        roots = [os.path.realpath(grant) for grant in read_grants if grant]
        if not any(os.path.commonpath((root, name)) == root
                   for root in roots for name in (hidden.file, *hidden.other_names)):
            return False
    from . import state
    from core.security.log_sanitisation import escape_nonprintable

    if state.warn_once("_legacy_config_exposed_warned"):
        logging.getLogger(__name__).warning(
            "Sandbox: programs started here can read the old LiteLLM config %s: "
            "%s. Migrate it (raptor migrate-config), then delete it.",
            escape_nonprintable(hidden.file), reason)
    return True


def key_protected_exec_environment(environment):
    """Apply the existing safe-name policy even to explicit child mappings.

    This is not content-based secret discovery: a trusted parent must not
    deliberately place secrets under innocent data names or in command text.
    """
    from core.config import RaptorConfig
    from core.llm.budget_errors import LLMBudgetExceededError
    from .errors import SandboxSetupError

    try:
        source = RaptorConfig.get_safe_env() if environment is None else dict(environment)
        credentials = frozenset(RaptorConfig._metadata_credential_names())
    except LLMBudgetExceededError:
        raise
    except (OSError, TypeError, ValueError, RuntimeError) as error:
        raise SandboxSetupError("protected child environment policy is unavailable") from error
    safe = {}
    for name, value in source.items():
        if type(name) is not str or type(value) is not str:
            raise SandboxSetupError("protected child environment requires text pairs")
        if not (name in RaptorConfig.SAFE_ENV_ALLOWLIST
                or name.startswith(RaptorConfig.SAFE_ENV_PREFIXES)):
            continue
        if (RaptorConfig.is_dangerous_env_name(name) or name in credentials
                or name.endswith(("_API_KEY", "_API_TOKEN"))
                or name in RaptorConfig.PROXY_ENV_VARS):
            continue
        safe[name] = value
    # These are original fixed isolation values, not caller overrides. The
    # native strict filter already recognizes this exact exception.
    safe.update(RaptorConfig.GIT_ENV_VARS)
    return safe
