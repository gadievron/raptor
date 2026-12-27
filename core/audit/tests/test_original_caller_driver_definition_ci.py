"""Definition-only custody controls; no driver entry or native authority."""
import contextlib
import inspect
from types import FunctionType
import pytest
from core.audit import original_caller_panel_continuation as caller

def test_actual_original_driver_accepts_original_contextlib_metaclass_and_refuses_changed_slot():
    processing = caller.original_caller_processing_driver
    assert type(processing) is FunctionType
    values = dict(zip(processing.__code__.co_freevars,
        (cell.cell_contents for cell in processing.__closure__)))
    cls = values['context_class']
    assert cls is contextlib._GeneratorContextManager
    assert type(cls) is values['context_metaclass']
    assert type(cls) is not type
    wrapper = processing(None, None)
    assert type(wrapper) is cls
    assert inspect.getgeneratorstate(wrapper.gen) == inspect.GEN_CREATED
    wrapper.gen.close()
    original = type.__getattribute__(cls, '__dict__')['__enter__']
    called = []
    def foreign(self):
        called.append(self)
        raise AssertionError('foreign context entry must not run')
    try:
        type.__setattr__(cls, '__enter__', foreign)
        with pytest.raises(ValueError) as caught:
            processing(None, None)
        assert caught.value.args == ('original_caller_driver_definition_changed',)
        assert not called
    finally:
        type.__setattr__(cls, '__enter__', original)
    assert type.__getattribute__(cls, '__dict__')['__enter__'] is original
    restored = processing(None, None)
    restored.gen.close()
