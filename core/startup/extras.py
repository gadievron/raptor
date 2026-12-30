"""The command that adds one of RAPTOR's optional Python modules."""

from __future__ import annotations

import shlex
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def extra_install_command(extra: str) -> str:
    """How to add ``extra`` (a name in pyproject.toml) to the Python in use.

    ``--inexact`` keeps the other optional modules that are installed.
    """
    folder = f"cd {shlex.quote(str(_ROOT))} && "
    sync = f"{folder}uv sync --locked --inexact --extra {extra}"
    if sys.prefix == sys.base_prefix:
        return f"{sync} && source .venv/bin/activate"
    if Path(sys.prefix).resolve() == (_ROOT / ".venv").resolve():
        return sync
    # Another environment: ``uv sync`` would not change it.
    return (f"{folder}uv pip install --python {shlex.quote(sys.executable)} "
            f"-r pyproject.toml --extra {extra}")


__all__ = ["extra_install_command"]
