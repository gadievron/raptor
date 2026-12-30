"""The audit log writer is recognised, and only in its original form."""
import pytest

from core.audit import orchestrator  # noqa: F401  # its import binds the writer
from core.audit import original_panel_publication as panel
from core.audit import ordinary_primary_publication as publication

_KEYWORDS = (("expected_data_home", None),)
_current = publication._original_scalar_function_binding_current


@pytest.fixture(params=["caller review", "panel"])
def writer(request):
    if request.param == "panel":
        return panel._CUSTODY[15]
    return publication._CALLER_PANEL_RETAINED_CUSTODY[3]


def test_the_original_writer_is_recognised(writer):
    assert writer[1] == "append_audit_log"
    assert _current(writer, _KEYWORDS)


@pytest.mark.parametrize("keywords", [None, (), (("expected_data_home", False),), (("other", None),),
                                      (*_KEYWORDS, ("other", None))])
def test_another_signature_is_refused(writer, keywords):
    assert not _current(writer, keywords)


@pytest.mark.parametrize("default", ["/elsewhere", 0, True])
def test_a_changed_default_is_refused(writer, monkeypatch, default):
    monkeypatch.setitem(writer[2].__kwdefaults__, "expected_data_home", default)
    assert not _current(writer, _KEYWORDS)


def test_a_replaced_writer_is_refused(writer, monkeypatch):
    monkeypatch.setitem(writer[0], writer[1], lambda *_args, **_options: None)
    assert not _current(writer, _KEYWORDS)
