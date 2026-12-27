"""Hypothesis-driven, tool-grounded security review of coverage gaps.

Core flow (a small slice of the package — see docs/audit.md for the
full pipeline): ``gaps`` computes what to review from inventory +
coverage records, ``context`` assembles the per-function slice,
``strategy`` picks review strategies, ``record`` tracks source hashes
and the audit log, and ``report``/``findings`` emit the results.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

# Retain every published genuine lifecycle binding without loading the engine.
# The stable history survives late imports and package re-execution.
if "_SIGTERM_LIFECYCLE" not in globals():
    _SIGTERM_LIFECYCLE: list[tuple[Callable[[], bool], Callable[..., None]] | None] = []
