"""The definition checks read the module table while other threads import."""
from __future__ import annotations

import sys
from threading import Event, Thread
from types import ModuleType

from core.audit import orchestrator as _seals_the_definitions  # noqa: F401
from core.audit import original_source_continuation as scalar


def test_the_reference_check_survives_imports_in_another_thread():
    """A size change of ``sys.modules`` during the check lost a paid review."""
    assert scalar._reference_definition_current()
    stop, names = Event(), [f"_raptor_import_probe_{index}" for index in range(50)]

    def import_and_forget():
        while not stop.is_set():
            for name in names:
                sys.modules[name] = ModuleType(name)
            for name in names:
                sys.modules.pop(name, None)

    worker = Thread(target=import_and_forget)
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    worker.start()
    try:
        assert all([scalar._reference_definition_current() for _ in range(300)])
    finally:
        stop.set()
        worker.join()
        sys.setswitchinterval(interval)
        for name in names:
            sys.modules.pop(name, None)
