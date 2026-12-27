"""Where the models config is, or would be, and what may change that place.

Only the location is examined: the config is never opened. It is resolved by
``core.llm.detection._models_config_path``, the authority for ``RAPTOR_CONFIG``
and the default, so a missing config has a location too. The default location
always counts, also while ``RAPTOR_CONFIG`` points elsewhere: a file planted
there would be read by the next run that is started without the variable.

Whoever can write to a directory on the way to the file can decide what the
file is, whether or not it exists yet. A directory *beside* the file cannot,
so with ``RAPTOR_CONFIG=~/models.json`` every subfolder of home stays usable.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePath

_MAX_LINKS = 40


class ConfigLocationError(ValueError):
    """The location is uncertain, or an operation would reach it."""


@dataclass(frozen=True)
class ConfigLocation:
    file: str
    places: frozenset[str]  # Every directory and link leading to it, and itself.
    identities: frozenset[tuple[int, int]]
    folder: str  # RAPTOR's own default config folder, resolved.
    default: str  # The config read when RAPTOR_CONFIG is not set.

    def __str__(self) -> str:
        """For messages: the location in use, and the default when it differs."""
        from core.security.log_sanitisation import escape_nonprintable
        names = dict.fromkeys((self.file, self.default))
        return " or ".join(map(escape_nonprintable, names))

    def covered_by(self, path: str | os.PathLike) -> bool:
        """Is ``path`` the config, its folder or a directory above it?"""
        try:
            real = os.path.realpath(path)
            if any(_under(place, real) for place in self.places):
                return True
            return _identity(os.stat(path)) in self.identities
        except (FileNotFoundError, NotADirectoryError):
            return False
        except (OSError, RuntimeError, ValueError) as error:
            raise ConfigLocationError(
                f"{os.fspath(path)} could not be compared with the models config "
                "location") from error

    def covered_by_descriptor(self, descriptor: int) -> bool:
        """The same question for an object that is already open."""
        return _identity(os.fstat(descriptor)) in self.identities


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _walk(path: str) -> set[str]:
    """Every place the kernel passes through, links included, to reach ``path``."""
    pending = list(reversed(PurePath(path).parts[1:]))
    current, places, links = "/", {"/"}, 0
    while pending:
        name = pending.pop()
        if name == "..":
            current = os.path.dirname(current)
            continue
        current = os.path.join(current, name)
        places.add(current)
        try:
            info = os.lstat(current)
        except (FileNotFoundError, NotADirectoryError):
            continue  # Missing from here on: the rest is only a name.
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if links > _MAX_LINKS:
                raise OSError("too many symbolic links")
            link = PurePath(os.readlink(current))
            pending.extend(reversed(link.parts[1:] if link.is_absolute() else link.parts))
            current = "/" if link.is_absolute() else os.path.dirname(current)
    return places


def config_location() -> ConfigLocation:
    """Resolve the current location, or refuse when it is not certain."""
    from core.llm.detection import _models_config_path

    try:
        file = os.fspath(_models_config_path())
        spelled = os.environ.get("RAPTOR_CONFIG") or file
        default = os.path.abspath(Path.home() / ".config/raptor/models.json")
        places = _walk(file) | _walk(default) | _walk(
            os.path.join(os.getcwd(), spelled) if not os.path.isabs(spelled) else spelled)
        identities = set()
        for place in places:
            try:
                identities.add(_identity(os.stat(place)))
            except (FileNotFoundError, NotADirectoryError):
                continue
        folder = os.path.realpath(os.path.dirname(default))
    except (OSError, RuntimeError, ValueError) as error:
        raise ConfigLocationError(
            "the models config location could not be determined "
            f"({error.__class__.__name__}); check HOME and RAPTOR_CONFIG") from error
    return ConfigLocation(file, frozenset(places), frozenset(identities), folder, default)


def key_folder_locations() -> tuple[ConfigLocation, ...]:
    """The folders RAPTOR keeps its signing keys in, whether or not they exist.

    Most keys follow ``XDG_DATA_HOME`` and ``HOME``; some always live under
    the account's own home.
    """
    try:
        import pwd
        bases = [Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share"),
                 Path.home() / ".local/share",
                 Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".local/share"]
        result = []
        for base in dict.fromkeys(bases):
            folder = os.path.abspath(base / "raptor")
            places = _walk(folder)
            identities = set()
            for place in places:
                try:
                    identities.add(_identity(os.stat(place)))
                except (FileNotFoundError, NotADirectoryError):
                    continue
            result.append(ConfigLocation(
                folder, frozenset(places), frozenset(identities), folder, folder))
    except (KeyError, OSError, RuntimeError, ValueError) as error:
        raise ConfigLocationError(
            "the signing key folder could not be determined "
            f"({error.__class__.__name__}); check HOME and XDG_DATA_HOME") from error
    return tuple(result)


def refuse_credential_grant(paths) -> None:
    """Refuse a read grant from which the models config or a signing key is reachable."""
    from core.security.log_sanitisation import escape_nonprintable
    paths = [os.fspath(path) for path in paths]
    for what, location in (("models config", config_location()),
                           *(("signing key folder", place) for place in key_folder_locations())):
        for path in paths:
            if location.covered_by(path):
                raise ConfigLocationError(
                    f"reading {escape_nonprintable(path)} would give access to the {what} "
                    f"({location})")


def refuse_config_overlap(path: str | os.PathLike, *, what: str) -> None:
    """Refuse to put or take a directory at, above or inside the config location.

    "Inside" means inside RAPTOR's own ``~/.config/raptor``. Any other folder
    ``RAPTOR_CONFIG`` points into belongs to the user, possibly home itself.
    There, only the config's own path and what leads to it are refused.
    """
    location = config_location()
    real = os.path.realpath(path)
    reached = location.covered_by(path) or any(
        _under(real, own) for own in (location.folder, os.path.realpath(location.file)))
    if not reached:
        # The same folder under another name, for example a bind mount.
        try:
            own_folder = _identity(os.stat(location.folder))
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError as error:
            raise ConfigLocationError(f"{location.folder} could not be examined") from error
        for place in (Path(real), *Path(real).parents):
            try:
                if _identity(os.stat(place)) == own_folder:
                    reached = True
                    break
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as error:
                raise ConfigLocationError(f"{place} could not be examined") from error
    if reached:
        from core.security.log_sanitisation import escape_nonprintable
        raise ConfigLocationError(
            f"Refusing {what} {escape_nonprintable(os.fspath(path))}: it is at, above or "
            f"inside the location of the models config "
            f"({location}). Choose another folder; a subfolder "
            "of your home directory is fine.")
