"""An old LiteLLM config without a ``models.json`` stops LLM selection.

Detection used to write ``models.json`` by itself. That published credentials
while sandboxed programs could already be running. It now stops with
:class:`ModelsConfigMigrationRequired`; ``raptor migrate-config`` is the only
writer.
"""

from __future__ import annotations

import os
from pathlib import Path

COMMAND = "raptor migrate-config"


class ModelsConfigMigrationRequired(RuntimeError, SystemExit):
    """An old LiteLLM config exists and ``models.json`` does not.

    An ordinary error, so optional features that tolerate a missing LLM stay
    without one. It is also a ``SystemExit``: a command that does not handle it
    ends with the message and status 1 instead of a traceback.
    """

    def __init__(self, message: str):
        super().__init__(message)
        self.code = message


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
