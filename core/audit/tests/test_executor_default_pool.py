"""The async review path's default executor is sized to max_workers.

``run_in_executor(None, ...)`` uses the loop's default executor, whose
stdlib cap is ``min(32, cpu + 4)`` — on a small-CPU host that hidden
cap silently under-runs a larger configured ceiling while the throttle
admits that many tasks. The executor must pin the default pool to the
configured ``max_workers``.
"""

from __future__ import annotations

import asyncio
import threading

from core.audit.executor import _install_review_executor


def test_default_executor_sized_to_max_workers() -> None:
    loop = asyncio.new_event_loop()
    pool = None
    try:
        # 40 exceeds the stdlib default-executor cap on any host
        # (min(32, cpu + 4) <= 32): proves the configured ceiling is
        # applied verbatim, not the hidden stdlib one.
        pool = _install_review_executor(loop, 40)
        assert pool._max_workers == 40

        # run_in_executor(None, ...) must dispatch into THIS pool.
        thread = loop.run_until_complete(
            loop.run_in_executor(None, threading.current_thread),
        )
        assert thread.name.startswith("audit-review")
    finally:
        loop.close()
        if pool is not None:
            pool.shutdown(wait=True)


def test_small_ceiling_applies_too() -> None:
    # Two-direction check: the pool honours a ceiling BELOW the stdlib
    # default as well — the configured value is authoritative both ways.
    loop = asyncio.new_event_loop()
    pool = None
    try:
        pool = _install_review_executor(loop, 2)
        assert pool._max_workers == 2
    finally:
        loop.close()
        if pool is not None:
            pool.shutdown(wait=True)
