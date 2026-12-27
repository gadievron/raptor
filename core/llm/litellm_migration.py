"""Conversion of an old LiteLLM config, only when the operator asks for it.

Detection used to write ``models.json`` by itself. That published credentials
while sandboxed programs could already be running. It now stops with
:class:`ModelsConfigMigrationRequired`; ``raptor migrate-config`` is the only
writer.

No message in this module contains text taken from the old config, because a
credential can sit in any of its fields. Entries are named by position.
"""

from __future__ import annotations

import os
import shlex
import stat
from pathlib import Path

COMMAND = "raptor migrate-config"

# LiteLLM knows many more providers. Only those the models.json loader
# handles can be carried over.
_SUPPORTED_PROVIDERS = frozenset({
    "anthropic", "openai", "gemini", "mistral", "ollama", "claudecode",
    "bedrock",
})
_MAX_OLD_CONFIG_BYTES = 1024 * 1024
_TEMPORARY_NAME = ".models.json.migrating"


class ModelsConfigMigrationRequired(RuntimeError, SystemExit):
    """An old LiteLLM config exists and ``models.json`` does not.

    An ordinary error, so optional features that tolerate a missing LLM stay
    without one. It is also a ``SystemExit``: a command that does not handle it
    ends with the message and status 1 instead of a traceback.
    """

    def __init__(self, message: str):
        super().__init__(message)
        self.code = message


class MigrationRefused(Exception):
    """The conversion did not take place. The message is safe to print."""


class OldConfigUnusable(MigrationRefused):
    """The old config was read, but nothing in it can be converted."""


def legacy_config_path() -> Path:
    """Location of the old LiteLLM config. ``Path.home`` errors propagate."""
    return Path.home() / ".config/litellm/config.yaml"


def _models_config_path() -> Path:
    from core.llm.detection import _models_config_path as resolve
    return resolve()


def migration_required() -> str | None:
    """Return the message for the operator, or None if nothing is pending."""
    try:
        old = legacy_config_path()
        new = _models_config_path()
    except RuntimeError:
        return None  # No home directory, so no default location either.
    try:
        os.stat(old)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        pass  # It cannot be ruled out, so it counts as present.
    try:
        os.stat(new)
        return None
    except OSError:
        pass
    return (
        "Migration required: an old LiteLLM config exists and there is no "
        "models.json.\n"
        f"  Found:    {_shown(old)}\n"
        f"  Expected: {_shown(new)}\n"
        "RAPTOR does not convert it by itself and does not use other "
        "credentials instead.\n"
        "  1. Finish other RAPTOR runs. RAPTOR cannot check this for you.\n"
        f"  2. In your own terminal, run: {COMMAND}\n"
        "     Or write models.json yourself (docs/llm.md), or delete the old "
        "file if you do not need it.\n"
        "Deleting the old file does not undo an earlier exposure of its keys."
    )


def require_migrated() -> None:
    """Refuse to select any LLM while a migration is pending."""
    message = migration_required()
    if message is not None:
        raise ModelsConfigMigrationRequired(message)


def _shown(path: object) -> str:
    from core.security.log_sanitisation import escape_nonprintable
    return escape_nonprintable(str(path))


def _trusted_directory(info: os.stat_result) -> bool:
    """Nobody but root and this user can replace entries in the directory."""
    if info.st_uid not in (0, os.geteuid()):
        return False
    return not info.st_mode & 0o022 or bool(info.st_mode & stat.S_ISVTX)


def _open_directory(path: Path, *, create: int = 0) -> int:
    """Open an absolute directory, checking every step from the root.

    Links are refused, except those root placed in a directory only root can
    change (some systems link ``/home``). The last ``create`` components are
    made with mode 0700 when absent. The caller closes the descriptor.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    pending = list(path.parts[1:])
    current = Path(path.anchor)
    descriptor = os.open(current, flags)
    links = 0
    try:
        while pending:
            info = os.fstat(descriptor)
            if not _trusted_directory(info):
                raise MigrationRefused(
                    f"{_shown(current)} can be changed by other users.")
            name = pending.pop(0)
            try:
                entry = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                if len(pending) >= create:
                    raise MigrationRefused(
                        f"The folder {_shown(current / name)} does not exist."
                    ) from None
                os.mkdir(name, 0o700, dir_fd=descriptor)
                entry = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if stat.S_ISLNK(entry.st_mode):
                links += 1
                if (entry.st_uid != 0 or info.st_uid != 0
                        or info.st_mode & 0o022 or links > 8):
                    raise MigrationRefused(
                        f"{_shown(current / name)} is a link.")
                target = Path(os.path.normpath(
                    current / os.readlink(name, dir_fd=descriptor)))
                pending = [*target.parts[1:], *pending]
                current = Path(target.anchor)
                following = os.open(current, flags)
            else:
                current = current / name
                following = os.open(name, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = following
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_old_config(path: Path) -> bytes:
    directory = _open_directory(path.parent)
    try:
        descriptor = os.open(
            path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise MigrationRefused(
                f"{_shown(path)} must be a regular file that belongs to you "
                "and that only you can change.")
        data = stream.read(_MAX_OLD_CONFIG_BYTES + 1)
    if len(data) > _MAX_OLD_CONFIG_BYTES:
        raise MigrationRefused(f"{_shown(path)} is too large.")
    return data


def convert(text: bytes) -> tuple[list[dict], list[str]]:
    """Convert LiteLLM YAML to models.json entries, plus notes to print."""
    try:
        import yaml
    except ImportError:
        raise OldConfigUnusable(
            "PyYAML is not installed, so the old config cannot be read.") from None
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, UnicodeError, ValueError, RecursionError):
        # The parser quotes the offending line, which can hold a key.
        raise OldConfigUnusable("The old config is not valid YAML.") from None

    entries = data.get("model_list") if isinstance(data, dict) else None
    models: list[dict] = []
    notes: list[str] = []
    for number, entry in enumerate(entries if isinstance(entries, list) else [], 1):
        params = entry.get("litellm_params") if isinstance(entry, dict) else None
        if not isinstance(params, dict):
            params = {}
        model = params.get("model")
        provider, _, name = (
            model.partition("/") if isinstance(model, str) else ("", "", ""))
        if not name or provider not in _SUPPORTED_PROVIDERS:
            notes.append(f"Entry {number} was left out: no supported provider/model.")
            continue
        converted = {"provider": provider, "model": name}

        # Without its endpoint, an entry would send its key somewhere else.
        base = params.get("api_base") or params.get("base_url")
        if base:
            if not isinstance(base, str) or not base.startswith(("http://", "https://")):
                notes.append(f"Entry {number} was left out: its api_base is not a plain URL.")
                continue
            base = base.rstrip("/")
            if provider == "ollama" and not base.endswith("/v1"):
                base += "/v1"
            converted["api_base"] = base

        key = params.get("api_key")
        if key and not isinstance(key, str):
            notes.append(f"Entry {number} has an api_key that is not text; add it by hand.")
        elif key and key.startswith("os.environ/"):
            from core.llm.model_data import PROVIDER_ENV_KEYS
            usual = PROVIDER_ENV_KEYS.get(provider)
            if key != f"os.environ/{usual}":
                notes.append(
                    f"Entry {number} takes its key from an environment variable that "
                    f"RAPTOR does not read. Set {usual or 'the one for its provider'} instead.")
        elif key:
            converted["api_key"] = key
        models.append(converted)
    if not models:
        raise OldConfigUnusable(
            "The old config has no model that RAPTOR can use. Nothing was written.")
    return models, notes


def _write_all(descriptor: int, data: bytes) -> None:
    os.fchmod(descriptor, 0o600)
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view):]
    os.fsync(descriptor)


def _publish(directory: int, folder: Path, name: str, data: bytes) -> None:
    """Make the complete file appear under ``name``, never replacing anything.

    The file has no name until it is complete, so an interruption leaves
    nothing behind. Where the filesystem cannot do that, a private temporary
    file is renamed exclusively, and an interruption can leave that file. It is
    reported by the next attempt; ``models.json`` itself is never partial.
    """
    descriptor = -1
    if hasattr(os, "O_TMPFILE"):
        try:
            descriptor = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC,
                                 0o600, dir_fd=directory)
        except OSError:
            descriptor = -1  # Not supported here; the named file follows.
    if descriptor >= 0:
        try:
            _write_all(descriptor, data)
            os.link(f"/proc/self/fd/{descriptor}", name,
                    dst_dir_fd=directory, follow_symlinks=True)
        finally:
            os.close(descriptor)
    else:
        from core.atomic_fs.directory import rename_without_replace
        descriptor = os.open(
            _TEMPORARY_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=directory)
        try:
            try:
                _write_all(descriptor, data)
            finally:
                os.close(descriptor)
            rename_without_replace(folder / _TEMPORARY_NAME, folder / name)
        except BaseException:
            os.unlink(_TEMPORARY_NAME, dir_fd=directory)
            raise
    os.fsync(directory)


def migrate() -> tuple[Path, int, list[str]]:
    """Convert the old config. Return the new path, model count and notes."""
    try:
        old = legacy_config_path()
        new = _models_config_path()
        override = os.environ.get("RAPTOR_CONFIG")
        if override and override.startswith("~"):
            raise MigrationRefused(
                "RAPTOR_CONFIG starts with ~, which not every part of RAPTOR "
                "expands. Set it to a full path.")
        lexical = Path(os.path.abspath(override)) if override else new
        # Only the default location may be created, below the home folder.
        directory = _open_directory(lexical.parent, create=0 if override else 2)
    except (OSError, RuntimeError) as error:
        raise MigrationRefused(_os_reason("Opening the folder for models.json", error)) from None
    try:
        folder = lexical.parent
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise MigrationRefused(
                f"The folder {_shown(folder)} must belong to you and be closed "
                f"to other users.\n  Run: chmod 700 {shlex.quote(_shown(folder))}")
        for name in (_TEMPORARY_NAME, lexical.name):
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                continue
            path = _shown(folder / name)
            raise MigrationRefused(
                f"{path} is left from an interrupted migration and can contain "
                "keys. Delete it, then try again." if name == _TEMPORARY_NAME
                else f"{path} already exists. It was not read or changed.")
        if not os.path.samestat(info, os.stat(new.parent)) or new.name != lexical.name:
            raise MigrationRefused(
                f"{_shown(lexical)} does not lead to the file RAPTOR reads.")
        try:
            data = _read_old_config(old)
        except FileNotFoundError:
            raise MigrationRefused(f"There is no old LiteLLM config at {_shown(old)}.") from None
        models, notes = convert(data)
        from core.json import dumps_display
        _publish(directory, folder, lexical.name,
                 (dumps_display({"models": models}) + "\n").encode("utf-8"))
    except FileExistsError:
        raise MigrationRefused(
            f"{_shown(lexical)} appeared during the migration. It was not changed.") from None
    except OSError as error:
        raise MigrationRefused(_os_reason("The migration", error)) from None
    finally:
        os.close(directory)
    return new, len(models), notes


def _os_reason(subject: str, error: Exception) -> str:
    reason = getattr(error, "strerror", None) or type(error).__name__
    return f"{subject} failed: {reason}."
