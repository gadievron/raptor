"""Child payloads for isolate tests; importable without pytest in -I workers.

Only stdlib imports run during module loading. The existing worker confinement,
result decoder and all original payload/assertion semantics remain unchanged.
"""
from __future__ import annotations

import tempfile


def _probe_isolation(shared_tmp, outside):
    from core.symbolic._types import SymbolicResult
    private_tmp = tempfile.gettempdir()
    report = {'gettempdir': private_tmp}
    def create(directory):
        try:
            with tempfile.NamedTemporaryFile(dir=directory):
                return True
        except OSError:
            return False
    report['private_write'] = create(private_tmp)
    report['shared_tmp_write'] = create(shared_tmp)
    report['outside_write'] = create(outside)
    with tempfile.NamedTemporaryFile() as stream:
        stream.write(b'probe')
        report['scratch_in_private'] = stream.name.startswith(private_tmp)
    try:
        import angr  # noqa: F401
        report['angr_import'] = 'ok'
    except BaseException as exc:
        report['angr_import'] = f'{type(exc).__name__}: {exc}'
    return SymbolicResult(succeeded=True, reason='owned confinement probe',
                          wall_seconds=0, metadata=report)


def _hang_forever() -> None:
    """Child payload for the budget-kill direction test."""
    import time as _time
    _time.sleep(300)


def _exit_child() -> None:
    """Exit before writing a result, without a native crash report."""
    import os
    os._exit(23)


def _signal_child() -> None:
    """Unexpected signal death without a core dump or crash dialog."""
    import os
    import signal
    os.kill(os.getpid(), signal.SIGTERM)


def _benign_result() -> "object":
    """Child payload: a representative legitimate result (bytes witness
    + nested builtin metadata, the richest shape engines produce)."""
    from core.symbolic._types import SymbolicResult
    return SymbolicResult(
        succeeded=True,
        reason="found reaching input",
        wall_seconds=0.25,
        concrete_input=b"\x00AAAA\xff",
        states_explored=7,
        metadata={"target_address": 0x401000,
                  "register_snapshot": {"rip": "0x41414141"},
                  "paths": [{"constraints": ["a<b"], "branch_count": 2}]},
    )


def _wrong_type_result() -> dict:
    """Child payload for the shape-check direction: allowed pieces,
    wrong top-level type."""
    return {"succeeded": True, "reason": "not a SymbolicResult"}


class _NotAResult:
    """Child payload whose class the restricted decoder must refuse."""


def _foreign_class_result() -> "_NotAResult":
    return _NotAResult()


def _nested_probe():
    from core.symbolic._availability import angr_available
    from core.symbolic._types import SymbolicResult
    return SymbolicResult(succeeded=angr_available(), reason='nested dependency probe',
                          wall_seconds=0, metadata={'scratch': tempfile.gettempdir()})


def _read_target(binary_path, sibling):
    from pathlib import Path
    from core.symbolic._types import SymbolicResult
    assert Path(binary_path).read_bytes() == b'owned target'
    try:
        Path(sibling).read_bytes()
    except OSError:
        return SymbolicResult(succeeded=True, reason='sibling read denied', wall_seconds=0)
    return SymbolicResult(succeeded=False, reason='sibling exposed', wall_seconds=0)


def _nested_user_probe():
    import importlib
    from core.symbolic import _availability
    from core.symbolic._types import SymbolicResult
    name = 'raptor_owned_symbolic_dep'
    module = importlib.import_module(name)
    _availability._ALLOWED_PROBE_MODULES |= {name}
    return SymbolicResult(succeeded=(_availability._import_probe_child(name, name)
                                    and module.SCRATCH == tempfile.gettempdir()),
                          reason='explicit user dependency and nested import', wall_seconds=0)
