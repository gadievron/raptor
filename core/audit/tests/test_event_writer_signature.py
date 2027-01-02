"""The audit's checks of its own event writer know the writer's parameters.

A new optional parameter of ``append_audit_log`` makes these checks refuse
every time, and reviews of an interrupted follow-up are then lost to the report.
"""
import inspect

from core.audit import orchestrator as _orchestrator  # noqa: F401  Completes the definitions checked here.
from core.audit import ordinary_primary_publication as publication
from core.audit import original_caller_panel_continuation, original_study_failure_data


def test_the_checks_accept_the_event_writer():
    writer, reader = original_study_failure_data._SEAL[7]
    current = publication._original_scalar_function_binding_current
    assert current(writer, (("expected_data_home", None),))
    assert current(reader, None)
    for check in (original_study_failure_data.retain_original_study_failure,
                  original_caller_panel_continuation._retain_original_caller_DATA):
        source = "".join(inspect.getsource(check).split())
        assert "binding_current(writer,(('expected_data_home',None),))" in source
