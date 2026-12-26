"""Original logger fixtures restore their caller's propagation on every exit."""

import importlib
import logging

import pytest

from core.logging import RaptorLogger


@pytest.mark.parametrize("module_name", [
    "core.logging.tests.test_logger_reserved_kwargs",
    "core.logging.tests.test_logger_format_args",
])
@pytest.mark.parametrize("incoming", [True, False])
@pytest.mark.parametrize("phase", ["normal", "body", "constructor", "close"])
def test_original_fixture_restores_propagation(tmp_path, monkeypatch, module_name, incoming, phase):
    module = importlib.import_module(module_name)
    logger = logging.getLogger("raptor")
    error = RuntimeError("owned logger fixture control")
    handlers = ()
    with monkeypatch.context() as owner:
        owner.setattr(logger, "propagate", incoming)
        scope = module._owned_logger_output.__wrapped__(tmp_path)
        next(scope)
        try:
            with monkeypatch.context() as fault:
                if phase == "constructor":
                    original_init = RaptorLogger.__init__

                    def construct(self):
                        original_init(self)
                        raise error

                    fault.setattr(RaptorLogger, "__init__", construct)
                    with pytest.raises(RuntimeError) as caught:
                        RaptorLogger()
                    assert caught.value is error
                else:
                    RaptorLogger()
                handlers = tuple(logger.handlers)
                assert logger.propagate is False
                if phase == "body":
                    with pytest.raises(RuntimeError) as caught:
                        scope.throw(error)
                    assert caught.value is error
                elif phase == "close":
                    original_close = handlers[-1].close

                    def close():
                        original_close()
                        raise error

                    fault.setattr(handlers[-1], "close", close)
                    with pytest.raises(RuntimeError) as caught:
                        scope.close()
                    assert caught.value is error
                else:
                    scope.close()
        finally:
            scope.close()
            for handler in handlers:
                handler.close()
        assert logger.propagate is incoming
