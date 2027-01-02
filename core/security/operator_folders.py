"""Which files and folders an agent-run command may open or hand to a program.

``libexec/raptor-run-sandboxed`` may be run by an agent with any arguments,
so a path in its arguments, environment or working folder is a request, never
a permission. This module decides on the request and returns the opened
object, so that the object that was checked is the object that is used.

Always refused, whoever asks:

* the home folder and every folder above it;
* known credential locations, and RAPTOR's own data and configuration;
* every folder that contains one of those;
* for writing, RAPTOR's own installation, apart from its output folder. A
  program that could write there could change what RAPTOR runs next;
* everything that is not on an ordinary file system. The kernel's own file
  systems show the memory and environment of other programs as files.

The rules apply beside a models config or a key in use
(:func:`nothing_to_guard`). Every other folder then needs permission from a
source that an agent's commands do not write
(:func:`_operator_sources`): RAPTOR's output folder, or a folder the operator
started the session with. The latter is read from the environment that the
front end's process was started with, never from a file: other commands write
files where their caller says. A source is a path and may have been exchanged
since, so its identity at the start is part of it.

The checks compare resolved paths and also file identity, so another spelling
or a bind mount of the same folder does not avoid them. Uncertainty refuses.
"""

from __future__ import annotations

import errno
import os
import re
import shlex
import stat
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, NamedTuple

__all__ = ["FolderRefused", "Opened", "authorize", "how_to_continue",
           "judge_folder", "judge_new_folder", "nothing_to_guard",
           "operator_path", "permitted_folders", "program_path"]

Use = Literal["input file", "output folder", "working folder", "program folder",
              "tool folder", "tool file"]
Identity = tuple[int, int]

#: Below the home folder. Existing or not, linked or not, each is protected.
_HOME_LOCATIONS = (
    # RAPTOR's own data, registries and configuration.
    ".raptor", ".local/share/raptor", ".sage",
    # Every program keeps settings here, many of them with login data, and
    # some are run at login. RAPTOR's own configuration is here too.
    ".config",
    # Model front ends and providers.
    ".claude", ".claude.json", ".codex", ".gemini", ".anthropic",
    # Keys and cloud accounts.
    ".ssh", ".gnupg", ".aws", ".azure", ".oci", ".kube", ".docker",
    ".terraform.d", ".vault-token",
    # Source hosting, package registries and generic login files.
    ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".pgpass",
    ".cargo/credentials", ".cargo/credentials.toml", ".gem/credentials",
    ".m2/settings.xml", ".gradle/gradle.properties", ".bigqueryrc",
    # Password stores, keyrings and browser profiles.
    ".password-store", ".local/share/keyrings", ".mozilla",
    "Library/Keychains", "Library/Application Support",
)

#: Variables that move one of those locations. They can only add refusals.
_LOCATION_VARIABLES = (
    "RAPTOR_CONFIG", "RAPTOR_EF_CONFIG",
    "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GNUPGHOME",
    "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "KUBECONFIG",
    "GOOGLE_APPLICATION_CREDENTIALS", "DOCKER_CONFIG", "NETRC",
    "NPM_CONFIG_USERCONFIG", "PGPASSFILE",
)
_BASE_VARIABLES = (("XDG_DATA_HOME", ("raptor", "keyrings")),
                   ("XDG_CONFIG_HOME", ("",)))


class FolderRefused(ValueError):
    """The request is refused. The text says why and what to do instead."""


@dataclass
class Opened:
    """An opened file or folder. ``path`` names it without any link."""

    fd: int
    path: str
    #: Identity of every folder from the root down to and including this one.
    chain: tuple[Identity, ...] = field(repr=False)

    @property
    def identity(self) -> Identity:
        return self.chain[-1]

    def close(self) -> None:
        fd, self.fd = self.fd, -1
        if fd >= 0:
            os.close(fd)


def _account_home() -> str:
    import pwd
    return pwd.getpwuid(os.getuid()).pw_dir


def _homes() -> list[str]:
    """The home folder by environment and by account; both are protected."""
    homes = [os.environ.get("HOME", "")]
    try:
        homes.append(_account_home())
    except (ImportError, KeyError):
        pass  # No account entry (a container uid): HOME alone remains.
    homes = [home for home in dict.fromkeys(homes) if os.path.isabs(home)]
    if not homes:
        raise FolderRefused("the home folder cannot be determined")
    return homes


def _moved_registries() -> list[str]:
    """RAPTOR's registries where RAPTOR_REGISTRY_HOME puts them.

    The folder itself may hold other things, for example RAPTOR's output.
    """
    base = os.environ.get("RAPTOR_REGISTRY_HOME", "")
    return [os.path.abspath(os.path.join(base, name))
            for name in ("projects", "sessions.d")] if base else []


def _protected_locations(homes: list[str]) -> list[str]:
    paths = [os.path.join(home, name)
             for home in homes for name in _HOME_LOCATIONS]
    for variable in _LOCATION_VARIABLES:
        paths.extend(
            os.path.abspath(value)
            for value in os.environ.get(variable, "").split(os.pathsep) if value)
    paths += _moved_registries()
    for variable, names in _BASE_VARIABLES:
        base = os.environ.get(variable, "")
        if base:
            paths.extend(os.path.abspath(os.path.join(base, name)) for name in names)
    return list(dict.fromkeys(paths))


def _identity(info: os.stat_result) -> Identity:
    return info.st_dev, info.st_ino


def _spellings(path: str) -> list[str]:
    return list(dict.fromkeys((os.path.abspath(path), os.path.realpath(path))))


def _ancestors(path: str) -> Iterator[str]:
    yield path
    while path != os.path.dirname(path):
        path = os.path.dirname(path)
        yield path


def _existing_identity(path: str) -> Identity | None:
    try:
        return _identity(os.stat(path))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        raise FolderRefused(
            f"a protected location cannot be checked ({error.strerror})") from error


def _within(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


#: File systems that hold ordinary files, local, shared, or of a container.
_FILE_SYSTEMS = frozenset((
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "jfs",
    "reiserfs", "ecryptfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk",
    "squashfs", "erofs", "iso9660", "udf", "tmpfs", "ramfs", "overlay", "aufs",
    "fuse.fuse-overlayfs", "nfs", "nfs4", "cifs", "smb3", "ceph", "9p",
    "virtiofs", "fuse.grpcfuse", "fuse.osxfs", "fakeowner", "vboxsf",
    "fuse.vmhgfs-fuse",
))


def _mount_table() -> list[tuple[bytes, bytes, str]]:
    """Mount number, mount point and file system type of every mount."""
    if sys.platform != "linux":
        return []
    try:
        with open("/proc/self/mountinfo", "rb") as table:
            return [(fields[0], fields[4],
                     os.fsdecode(fields[fields.index(b"-", 6) + 1]))
                    for fields in map(bytes.split, table)]
    except (OSError, IndexError, ValueError) as error:
        raise FolderRefused("the mount table cannot be read") from error


def _require_file_system(fd: int, path: str) -> None:
    """Refuse an opened object that is not on an ordinary file system."""
    if sys.platform != "linux":
        return  # Elsewhere the kernel does not show processes as files.
    try:
        with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
            number = next(line.split()[1] for line in stream
                          if line.startswith(b"mnt_id:"))
    except (OSError, StopIteration, IndexError) as error:
        raise FolderRefused(f"the file system of {path!r} is unknown") from error
    kind = next((kind for mount, _point, kind in _mount_table()
                 if mount == number), "unknown")
    if kind not in _FILE_SYSTEMS:
        raise FolderRefused(
            f"{path!r} is on a {kind!r} file system, which does not hold "
            "ordinary files")


def _mounts_below(path: str) -> list[str]:
    """Mount points inside *path*; a sandbox view of the folder shows them."""
    points = [point for _number, point, _kind in _mount_table()]
    # The kernel writes space, tab, newline and backslash as \\ooo.
    names = [os.fsdecode(re.sub(rb"\\([0-7]{3})",
                                lambda match: bytes([int(match[1], 8)]), point))
             for point in points]
    return [name for name in names if name != path and _within(name, path)]


def judge_folder(path: str, chain: tuple[Identity, ...],
                 *, new: bool = False) -> None:
    """Refuse a folder that is, holds or lies in a protected location.

    With ``new`` the folder does not exist yet and *chain* ends at its parent.
    """
    homes = _homes()
    here = None if new else chain[-1]
    protected: set[Identity | None] = set()
    copy = "Use a separate folder, or copy the input into the run folder first."
    for home in homes:
        for spelled in _spellings(home):
            for above in _ancestors(spelled):
                identity = _existing_identity(above)
                protected.add(identity)
                if path == above or (identity is not None and identity == here):
                    raise FolderRefused(
                        f"{path!r} is the home folder or a folder above it. {copy}")
    for location in _protected_locations(homes):
        for spelled in _spellings(location):
            identity = _existing_identity(spelled)
            protected.add(identity)
            if _within(path, spelled) or (identity is not None and identity in chain):
                raise FolderRefused(
                    f"{path!r} is inside {location!r}, which holds credentials "
                    "or RAPTOR's own data. It is never available here.")
            for above in _ancestors(os.path.dirname(spelled)):
                above_identity = _existing_identity(above)
                protected.add(above_identity)
                if path == above or (above_identity is not None
                                     and above_identity == here):
                    raise FolderRefused(
                        f"{path!r} contains {location!r}, a location for "
                        f"credentials or RAPTOR's own data. {copy}")
    for point in _mounts_below(path):
        # A view of the folder shows what is mounted in it.
        if _existing_identity(point) in protected - {None}:
            raise FolderRefused(
                f"{path!r} has a protected folder mounted inside it, at {point!r}")


#: This file is <installation>/core/security/operator_folders.py.
_INSTALLATION = Path(__file__).resolve().parents[2]


def _judge_writable(path: str, chain: tuple[Identity, ...],
                    *, new: bool = False) -> None:
    """Refuse a writable folder that is, holds or lies in the installation."""
    root = str(_INSTALLATION)
    if new and path == os.path.join(root, "out"):
        return
    output = _existing_identity(os.path.join(root, "out"))
    if output is not None and output in chain:
        return
    if (_within(path, root) or _existing_identity(root) in chain
            or any(path == above
                   or (not new and _existing_identity(above) == chain[-1])
                   for above in _ancestors(root))):
        raise FolderRefused(
            f"{path!r} is, or contains, RAPTOR's own installation, which a "
            f"program may not write to. Use a folder under {root + '/out'!r}.")


_FOLDER = (getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY
           | os.O_NOFOLLOW | os.O_CLOEXEC)


def _open_folder(path: str, *, create: bool = False,
                 asked: bool = False) -> Opened:
    """Open an already resolved folder, one part at a time, following no link."""
    fd = os.open("/", _FOLDER)
    try:
        chain = [_identity(os.fstat(fd))]
        parts = [part for part in path.split("/") if part]
        for position, part in enumerate(parts, start=1):
            try:
                child = os.open(part, _FOLDER, dir_fd=fd)
            except FileNotFoundError:
                if not create or position != len(parts):
                    raise
                # Judged before anything is created, and again when opened.
                judge_folder(path, tuple(chain), new=True)
                _judge_writable(path, tuple(chain), new=True)
                if not asked and path != os.path.join(_INSTALLATION, "out"):
                    _require_permission(Opened(-1, path, tuple(chain)),
                                        "output folder")
                os.mkdir(part, dir_fd=fd)
                child = os.open(part, _FOLDER, dir_fd=fd)
            os.close(fd)
            fd = child
            chain.append(_identity(os.fstat(fd)))
        return Opened(fd, "/" + "/".join(parts), tuple(chain))
    except BaseException:
        os.close(fd)
        raise


#: Set in every command either front end runs for an agent, or by the launcher.
_SESSION_VARIABLES = (
    "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SESSION_ID",
    "CODEX_THREAD_ID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
    "CODEX_CI", "RAPTOR_SESSION_PID",
)
#: Program names of the front ends and of Codex's sandbox helpers.
_SESSION_PROGRAMS = ("claude", "codex", "bwrap")
#: Codex's helper that starts a command in its sandbox, as a program of its own
#: or as Codex under this name. It belongs to a session but is no front end, so
#: its variables may be those that the agent chose.
_SANDBOX_HELPER = "codex-linux"

#: Set by bin/raptor, which then becomes the front end's process:
#: ``pid:start time:device:inode:path``. The first two name that process.
_START_VARIABLES = ("_RAPTOR_START_FOLDER", "_RAPTOR_START_OUTPUT")

#: Also set by bin/raptor: ``pid:start time:PATH``, with the PATH it was started
#: with. The front end's own PATH lacks the tools of the scanned project.
_START_PATH = "_RAPTOR_START_PATH"


def _process_above(pid: int) -> tuple[str, int]:
    """Name and parent of *pid*."""
    if sys.platform == "linux":
        with open(f"/proc/{pid}/stat", "rb") as stream:
            text = os.fsdecode(stream.read())
        opening, closing = text.index("("), text.rindex(")")
        return text[opening + 1:closing], int(text[closing + 2:].split()[1])
    import subprocess
    text = subprocess.run(
        ["/bin/ps", "-o", "ppid=,comm=", "-p", str(pid)], check=True,
        capture_output=True, text=True, timeout=10).stdout.strip()
    parent, name = text.split(None, 1)
    return os.path.basename(name), int(parent)


def in_agent_session() -> bool:
    """Whether an agent may have started this process. Uncertainty says yes."""
    return agent_session_found() is not False


def agent_session_found() -> bool | None:
    """Whether an agent session started this process, None if that cannot be seen."""
    if any(os.environ.get(name) for name in _SESSION_VARIABLES):
        return True
    pid = os.getpid()
    try:
        for _step in range(256):
            name, parent = _process_above(pid)
            if name.startswith(_SESSION_PROGRAMS):
                return True
            if parent <= 0 or pid == 1:
                return False
            pid = parent
    except Exception:  # noqa: BLE001 - an unreadable parent proves nothing
        pass
    return None


def _process_status(process: int) -> tuple[str, int, int]:
    """Name, parent and start time of an opened process."""
    with open(os.open("stat", os.O_RDONLY, dir_fd=process), "rb") as stream:
        text = os.fsdecode(stream.read())
    opening, closing = text.index("("), text.rindex(")")
    rest = text[closing + 2:].split()
    return text[opening + 1:closing], int(rest[1]), int(rest[19])


def _is_sandbox_helper(name: str, process: int) -> bool:
    """Whether an opened process is Codex's sandbox helper, not a front end."""
    if name.startswith(_SANDBOX_HELPER):
        return True
    with open(os.open("cmdline", os.O_RDONLY, dir_fd=process), "rb") as stream:
        called = stream.read().split(b"\0", 1)[0]
    return os.path.basename(os.fsdecode(called)).startswith(_SANDBOX_HELPER)


def _front_ends() -> list[tuple[bytes, dict[bytes, bytes]]]:
    """Process and start environment of each front end above, outermost last.

    An agent chooses the variables of the commands it starts, but not those of
    the front end above them. The kernel shows the environment a process was
    started with; what the process sets later does not appear there.
    """
    found = []
    pid, process = os.getpid(), os.open("/proc/self", os.O_RDONLY | os.O_DIRECTORY)
    try:
        while True:
            name, parent, started = _process_status(process)
            if name.startswith(_SESSION_PROGRAMS[:2]) and not _is_sandbox_helper(name, process):
                with open(os.open("environ", os.O_RDONLY, dir_fd=process),
                          "rb") as stream:
                    entries = stream.read().split(b"\0")
                found.append((b"%d:%d:" % (pid, started), dict(
                    entry.split(b"=", 1) for entry in entries if b"=" in entry)))
            if parent <= 0:
                return found
            above = os.open(f"/proc/{parent}", os.O_RDONLY | os.O_DIRECTORY)
            # Still the parent, so the number was not given to another process.
            unchanged = _process_status(process)[1] == parent
            os.close(process)
            pid, process = parent, above
            if not unchanged:
                raise ProcessLookupError("a parent process has ended")
    finally:
        os.close(process)


#: Below the home folder.
_DEFAULT_CONFIG = ".config/raptor/models.json"


def _absent(path: str) -> bool:
    """Whether *path* is certain not to exist, nor a link in its place."""
    if not os.path.isabs(path):
        return False  # Where it was meant to lead is not known here.
    try:
        os.lstat(path)
    except FileNotFoundError:
        # A folder above that is a link to nowhere may lead there again.
        return os.path.isdir(next(filter(os.path.lexists, _ancestors(path))))
    return False


def _config_named_by(variables: Mapping[str, str]) -> str:
    """Where a process started with these variables looks for the config."""
    return (variables.get("RAPTOR_CONFIG")
            or os.path.join(variables.get("HOME", ""), _DEFAULT_CONFIG))


def nothing_to_guard() -> bool:
    """Whether there is no models config and no key in use, for certain.

    The commands then run without the rules of this module. The launch asks
    again, with ``require_no_key``. An agent chooses the command's variables,
    so the config must be absent for the account too, and the front end must
    have been started with the same place for it. Doubt answers no.
    """
    from core.llm.detection import _models_config_path
    from core.security import mac_key
    from core.security._private_key_store import selected_store_launch_exclusions
    try:
        if (selected_store_launch_exclusions() or tuple(mac_key._RETAINED_KEYS)
                or mac_key._NORMAL_DENIAL_RECORDS or mac_key._NORMAL_DENIAL_FAILURE
                or mac_key._launch_would_register_config()):
            return False
        own = _config_named_by(os.environ)
        places = [own, os.fspath(_models_config_path())]
        try:
            places.append(os.path.join(_account_home(), _DEFAULT_CONFIG))
        except KeyError:
            pass  # No account entry (a container uid), so no such place.
        if in_agent_session():
            ends = _front_ends() if sys.platform == "linux" else []
            if any(own != _config_named_by(
                    {os.fsdecode(name): os.fsdecode(value)
                     for name, value in started.items()}) for _process, started in ends):
                return False
            if not ends and os.environ.get("RAPTOR_CONFIG") not in (None, *places[2:]):
                return False  # What the front end was started with is not known.
        return all(map(_absent, places))
    except Exception:  # noqa: BLE001 - any fault is doubt
        return False


def _start_values() -> dict[str, str]:
    """What bin/raptor gave the session's front end, or a refusal.

    A name alone proves nothing: a value counts only for the process it names.
    """
    if sys.platform != "linux":
        raise FolderRefused(
            "Beside a models config a folder needs the operator's permission, and "
            "on this system RAPTOR cannot tell for certain which folder the "
            "session was started with. The operator can run the command in a "
            "terminal, outside the session, or copy what is needed into RAPTOR's "
            "out folder.")
    try:
        ends = [{name: value.removeprefix(process)
                 for name in map(os.fsencode, _START_VARIABLES)
                 if (value := started.get(name, b"")).startswith(process)}
                for process, started in _front_ends()]
    except (OSError, ValueError) as error:
        raise FolderRefused(
            "the program that runs this session cannot be examined, so the folder "
            "it was started with is unknown. Beside a models config, only RAPTOR's "
            f"own output folder {os.path.join(_INSTALLATION, 'out')!r} can be used "
            "here. Copy what is needed into the run folder. If the run folder lies "
            "elsewhere, the operator can start RAPTOR without RAPTOR_OUT_DIR"
            ) from error
    if any(ends[:-1]):
        raise FolderRefused(
            "RAPTOR was started again inside this session, so which folder the "
            "operator started it with is not certain")
    return {os.fsdecode(name): os.fsdecode(value)
            for name, value in (ends[-1] if ends else {}).items()}


def _session_paths() -> tuple[str, str]:
    """The PATH RAPTOR was started with, and the one it gave the front end.

    Both are empty where that is not certain. As with the folders, a value
    counts only for the process it names. Without one the two are the same.
    """
    try:
        ends = _front_ends() if sys.platform == "linux" else []
    except (OSError, ValueError):
        ends = []
    if not ends:
        return "", ""
    process, started = ends[-1]
    given = started.get(b"PATH", b"")
    recorded = started.get(os.fsencode(_START_PATH), b"")
    chosen = recorded.removeprefix(process) if recorded.startswith(process) else given
    return os.fsdecode(chosen), os.fsdecode(given)


def operator_path() -> str:
    """The PATH the operator chose; empty where that is not certain.

    The scanned project's tools may be on it. So it only tells whether the
    operator's own PATH leads to a program that the user asked for.
    """
    if in_agent_session():
        return _session_paths()[0]
    from core.startup.project_path import path_before
    return path_before()


def program_path() -> str:
    """Where to look up a program that the user asked for by its name.

    This is the command's own PATH, with the folders in their old places that
    were left out because they belong to the scanned project. It permits
    nothing, and RAPTOR's own tools are never looked up here.
    """
    from core.startup.project_path import path_before
    entries = list(filter(os.path.isabs, path_before().split(os.pathsep)))
    if in_agent_session():
        chosen, given = (path.split(os.pathsep) for path in _session_paths())
        # A command with a PATH of its own gets nothing added to it.
        if set(filter(os.path.isabs, given)) <= set(entries):
            for index in range(len(chosen) - 1, -1, -1):
                entry = chosen[index]
                if os.path.isabs(entry) and entry not in given and entry not in entries:
                    after = next((other for other in chosen[index + 1:] if other in entries), None)
                    entries.insert(len(entries) if after is None else entries.index(after), entry)
    return os.pathsep.join(entries)


def how_to_continue(folder: str) -> str:
    """What an agent can do, and what it can ask the operator to do."""
    return ("Only the operator can permit it, by starting RAPTOR with it: "
            f"bin/raptor {shlex.quote(folder)}. "
            "Or copy what is needed into the run folder.")


def _own_sources(use: Use) -> list[str]:
    """RAPTOR's own folders. They need nobody's permission."""
    folders = [os.path.join(_INSTALLATION, "out")]
    if use != "output folder":
        # Commands normally run from the checkout. Reading it is no risk.
        folders.append(str(_INSTALLATION))
    return folders


class _Source(NamedTuple):
    """One permission: a folder as it was when the operator named it."""

    path: str
    #: None for a folder that this command itself was given or started in.
    identity: Identity | None
    #: What to say when the folder there is not the permitted one.
    exchanged: str


def _open_source(source: _Source) -> Opened | None:
    """The permitted folder, or None when it is gone.

    No link is followed, in any part of the path: a program that may write to
    a folder above could otherwise put one there that leads anywhere.
    """
    try:
        opened = _open_folder(os.path.normpath(source.path))
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise FolderRefused(source.exchanged) from error
        return None
    if source.identity is not None and opened.identity != source.identity:
        opened.close()
        raise FolderRefused(source.exchanged)
    return opened


def _start_sources(variables: tuple[str, ...] = _START_VARIABLES) -> list[_Source]:
    """The folders the session was started with, with their identity then."""
    found = []
    for name, value in _start_values().items():
        if name not in variables:
            continue
        device, inode, path = [*value.split(":", 2), "", ""][:3]
        if not (device.isdecimal() and inode.isdecimal() and os.path.isabs(path)):
            raise FolderRefused(
                "the folder this session was started with is not recorded in a "
                "form RAPTOR knows. The operator can start RAPTOR again.")
        found.append(_Source(
            path, (int(device), int(inode)),
            f"{path!r} was replaced after RAPTOR was started with it. "
            "The operator can start RAPTOR again."))
    return found


def _operator_sources() -> list[_Source]:
    """Folders the operator permitted, with their subfolders."""
    if in_agent_session():
        return _start_sources()
    # The operator or a CI job typed this command and chose its folder.
    from core.config import RaptorConfig
    return [_Source(os.path.realpath(path), None, f"{path!r} was replaced.")
            for path in (os.getcwd(), str(RaptorConfig.get_out_dir()))]


def _identities(sources: list[_Source]) -> tuple[list[Identity], list[str]]:
    """The folders that are still the permitted ones; notes on exchanged ones."""
    found, exchanged = [], []
    for source in dict.fromkeys(sources):
        try:
            opened = _open_source(source)
        except FolderRefused as error:
            exchanged.append(str(error))
            continue
        if opened is None:
            continue  # Gone or unreadable: it permits nothing.
        try:
            judge_folder(opened.path, opened.chain)
            found.append(opened.identity)
        except FolderRefused:
            pass  # Never available, so approving it permits nothing.
        finally:
            opened.close()
    return found, exchanged


def _folders_leading_to(path: str) -> Iterator[Identity]:
    """Every folder in which a part of *path* is looked up, through all links."""
    here, parts = "/", [part for part in path.split("/") if part]
    for _step in range(1000):
        identity = _existing_identity(here)
        if identity is None or not parts:
            return
        yield identity
        part = parts.pop(0)
        step = os.path.join(here, part)
        if part == "..":
            here = os.path.dirname(here)
        elif os.path.islink(step):
            leads = os.readlink(step)
            parts = [item for item in leads.split("/") if item not in ("", ".")] + parts
            here = "/" if leads.startswith("/") else here
        else:
            here = step


def _is_blank(point: str) -> bool:
    """Whether an empty folder or file is mounted here that cannot be written.

    Codex covers names such as .codex and .agents in this way, and RAPTOR's own
    sandbox the record of the run.
    """
    try:
        # Looked at before it is opened: opening a device or a pipe has effects.
        seen = os.open(point, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, AttributeError):  # Only Linux has O_PATH and such covers.
        return False
    try:
        _require_file_system(seen, point)
        mode = os.fstat(seen).st_mode
        if not os.fstatvfs(seen).f_flag & os.ST_RDONLY:
            return False
        inside = f"/proc/self/fd/{seen}"
        if stat.S_ISDIR(mode):
            return not os.listdir(inside)
        if not stat.S_ISREG(mode):
            return False
        # Read, because the size may be wrong.
        file = os.open(inside, os.O_RDONLY | os.O_CLOEXEC)
        try:
            return not os.read(file, 1)
        finally:
            os.close(file)
    except (OSError, FolderRefused):
        return False
    finally:
        os.close(seen)


def _require_permission(opened: Opened, use: Use) -> None:
    """Refuse unless the folder lies in a source, on the same file system."""
    def covered() -> bool:
        return any(root in opened.chain and all(
            device == root[0]
            for device, _inode in opened.chain[opened.chain.index(root):])
            for root in roots)

    # RAPTOR's own folders first: they work whatever the operator's settings.
    roots, exchanged = _identities(
        [_Source(os.path.realpath(path), None, "") for path in _own_sources(use)])
    if not covered():
        more, exchanged = _identities(_operator_sources())
        roots += more
    if not covered():
        # After an exchange the refused folder may be the one a link leads to.
        # That is no moment to suggest permitting it.
        raise FolderRefused(
            f"{opened.path!r} is not a folder this session may use beside a "
            "models config. "
            + (" ".join(exchanged) or how_to_continue(opened.path)))
    for point in _mounts_below(opened.path):
        identity = _existing_identity(point)
        if (identity is not None and identity[0] != opened.identity[0]
                and identity not in roots and not _is_blank(point)):
            raise FolderRefused(
                f"{opened.path!r} has another file system mounted inside it, "
                f"at {point!r}, which needs its own permission")


def _authorize_folder(path: str, use: Use, *, asked: bool = False) -> Opened:
    # Resolved once. The walk then follows no link, and every rule is applied
    # to the folder that was opened, so a link can only lead to a folder that
    # would be accepted under its own name.
    opened = _open_folder(os.path.realpath(path), create=use == "output folder",
                          asked=asked)
    try:
        _require_file_system(opened.fd, opened.path)
        judge_folder(opened.path, opened.chain)
        if use == "output folder":
            _judge_writable(opened.path, opened.chain)
            output = os.path.join(_INSTALLATION, "out")
            if opened.identity in _folders_leading_to(output):
                # The link could be exchanged there, and with it what RAPTOR
                # takes for its own output folder.
                raise FolderRefused(
                    f"{opened.path!r} holds RAPTOR's output folder, or a link to "
                    "it, and so may not be written to. Use a folder in it.")
        # A tool folder comes from the operator's PATH.
        if use != "tool folder" and not asked:
            _require_permission(opened, use)
    except BaseException:
        opened.close()
        raise
    return opened


def _authorize_file(path: str, use: Use) -> Opened:
    # Of a tool only the file is granted, so its folder may be the home folder.
    folder = (_open_folder(os.path.dirname(path)) if use == "tool file"
              else _authorize_folder(os.path.dirname(path), use))
    name = os.path.basename(path)
    fd = -1
    try:
        # O_NONBLOCK: opening a named pipe must not wait for a writer.
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | os.O_CLOEXEC, dir_fd=folder.fd)
        info = os.fstat(fd)
        full = os.path.join(folder.path, name)
        if not stat.S_ISREG(info.st_mode):
            raise FolderRefused(f"{full!r} is not a regular file")
        # Installers link the files of a tool; an input may be anyone's.
        if use == "input file" and info.st_nlink != 1:
            raise FolderRefused(
                f"{full!r} has more than one name (a hard link), so where it "
                "belongs cannot be checked. Copy it into the run folder first.")
        _require_file_system(fd, full)
        opened = Opened(fd, full, (*folder.chain, _identity(info)))
        # A folder holding a protected input file was already refused above.
        if use == "tool file":
            judge_folder(full, opened.chain)
        return opened
    except BaseException:
        if fd >= 0:
            os.close(fd)
        raise
    finally:
        folder.close()


def judge_new_folder(path: str) -> None:
    """Refuse a folder that may not be created, before anything is created."""
    path = os.path.realpath(path)
    above = next(folder for folder in _ancestors(path) if os.path.isdir(folder))
    try:
        opened = _open_folder(above)
    except OSError as error:
        raise FolderRefused(f"cannot open {above!r}: {error.strerror}") from error
    try:
        judge_folder(path, opened.chain, new=above != path)
        _judge_writable(path, opened.chain, new=above != path)
    finally:
        opened.close()


def permitted_folders() -> list[Opened]:
    """The folders the operator permitted for this session, opened.

    A program that may be started in one of them, or write to one, may also
    read it from elsewhere. RAPTOR's output folder is not among them, because
    it holds the results of other runs.
    """
    if not in_agent_session():
        return []
    try:
        sources = _start_sources(_START_VARIABLES[:1])
    except FolderRefused:
        return []  # Nothing can be looked up, so nothing is permitted.
    found = []
    for source in dict.fromkeys(sources):
        try:
            permitted = _open_source(source)
            if permitted is None:
                continue
            permitted.close()
            opened = authorize(permitted.path, "working folder")
        except FolderRefused:
            continue  # Exchanged, or never available: it permits nothing.
        if opened.chain == permitted.chain:
            found.append(opened)
        else:
            opened.close()
    return found


def authorize(path: str | Path, use: Use, *, asked: bool = False) -> Opened:
    """Return the opened file or folder, or raise :class:`FolderRefused`.

    ``asked`` is for a command that no agent can start without the operator's
    answer. A folder it names then needs no other permission; every folder
    that is never available stays refused.

    The caller owns the result and uses it, not the path, from here on.
    """
    text = os.fspath(path)
    if not text or any(byte in text for byte in "\0\n\r"):
        raise FolderRefused(f"the {use} path is empty or contains control bytes")
    text = os.path.abspath(text)
    try:
        return (_authorize_file(text, use) if use in ("input file", "tool file")
                else _authorize_folder(text, use, asked=asked))
    except OSError as error:
        reason = ("it is a link; name the file itself"
                  if error.errno == errno.ELOOP else error.strerror)
        raise FolderRefused(f"cannot open the {use} {text!r}: {reason}") from error


def _start_value(process: str, path: str, *, make: bool = False) -> str:
    """The value for the launcher to set; empty for a folder never available.

    *process* is the launcher, which becomes the front end. The identity of the
    folder is part of the value, so that another folder, or a link, put there
    later is not taken for the one the operator named.
    """
    # One printable line, as the launcher reads it.
    if not os.path.isabs(path) or not (path := os.path.realpath(path)).isprintable():
        return ""
    try:
        if make and not os.path.exists(path):
            # A moved output folder may not exist before the first run.
            # Only a folder that exists has an identity.
            above = _open_folder(os.path.dirname(path))
            try:
                judge_folder(path, above.chain, new=True)
                os.mkdir(os.path.basename(path), dir_fd=above.fd)
            finally:
                above.close()
        opened = _open_folder(path)
        try:
            judge_folder(path, opened.chain)
        finally:
            opened.close()
        named = _name_process(process)
    except (OSError, ValueError, IndexError):
        return ""  # FolderRefused is a ValueError.
    return f"{named}{opened.identity[0]}:{opened.identity[1]}:{path}"


def _name_process(process: str) -> str:
    """The number and start time that begin each value for *process*."""
    with open(f"/proc/{int(process)}/stat", "rb") as stream:
        started = int(stream.read().rpartition(b")")[2].split()[19])
    return f"{int(process)}:{started}:"


def _main(arguments: list[str]) -> int:
    """For bin/raptor only, which runs this file with an isolated Python."""
    if arguments == ["--operator-launch"]:
        return 1 if in_agent_session() else 0
    if len(arguments) == 4 and arguments[0] == "--start-values" and arguments[3] == "--process":
        # A third line: what the launcher puts before PATH, which can hold any character.
        _main(arguments[:3])
        try:
            print(_name_process(arguments[1]))
        except (OSError, ValueError, IndexError):
            print()
        return 0
    if len(arguments) == 3 and arguments[0] == "--start-values":
        # In the order of _START_VARIABLES.
        print(_start_value(*arguments[1:]))
        print(_start_value(
            arguments[1], os.environ.get("RAPTOR_OUT_DIR", ""), make=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
