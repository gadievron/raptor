"""Keep the current folder out of the module search of worker processes.

``multiprocessing`` starts its helper programs and workers with ``python -c``,
which looks for modules in the current folder first, before the standard
library. That folder can be the scanned project. Standard library only.
"""

from __future__ import annotations

_OPTION = "-P"


def leave_out_current_folder() -> None:
    """Call this before a pool, queue or lock of ``multiprocessing`` is made.

    It holds for the whole process. The workers pass the option on themselves.
    """
    from multiprocessing import util

    options = util._args_from_interpreter_flags  # type: ignore[attr-defined]
    if _OPTION in options():
        return
    util._args_from_interpreter_flags = lambda: [  # type: ignore[attr-defined]
        _OPTION, *options()]
