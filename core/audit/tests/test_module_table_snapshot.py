"""The definition checks read the module table while other code imports."""
from __future__ import annotations

import sys
from types import ModuleType

from core.audit import orchestrator as _seals_the_definitions  # noqa: F401
from core.audit import original_source_continuation as scalar


def test_the_reference_check_survives_imports_while_it_reads():
    """A size change of ``sys.modules`` during the check lost a paid review.

    Another thread can import between any two steps of the check. Here the
    table changes its size at every step, so one check meets every such place.
    """
    assert scalar._reference_definition_current()
    names = [f"_raptor_import_probe_{index}" for index in range(3)]
    changes = 0

    def import_or_forget(_frame, event, _argument):
        nonlocal changes
        if event != "call":
            return
        position = changes % (len(names) + 1)
        if position < len(names):
            sys.modules[names[position]] = ModuleType(names[position])
        else:
            for name in names:
                sys.modules.pop(name, None)
        changes += 1

    previous = sys.getprofile()
    sys.setprofile(import_or_forget)
    try:
        current = scalar._reference_definition_current()
    finally:
        sys.setprofile(previous)
        for name in names:
            sys.modules.pop(name, None)
    assert current
    assert changes > len(sys.modules), "the table did not change during the check"
