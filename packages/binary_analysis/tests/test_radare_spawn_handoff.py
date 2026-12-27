"""Private dependency-view spawn tests; real environment and modules stay intact."""

import os
import sys
from types import ModuleType
from unittest.mock import Mock

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
from core.testing.module_views import module_function_view
from packages.binary_analysis import radare2_understand as product


_KEYS = ("R2PIPE_R2", "OUTPUT_DIR", "R2_TARGET_DIR", "_RAPTOR_TRUSTED")


@pytest.mark.parametrize(
    ("spawn_type", "restore_type", "quit_type", "mode", "selected"),
    [(None, OSError, None, "present", "restore"),
     (None, LLMBudgetExceededError, OSError, "present", "restore"),
     (None, OSError, KeyboardInterrupt, "present", "quit"),
     (KeyboardInterrupt, OSError, None, "present", "spawn"),
     (OSError, LLMBudgetExceededError, None, "present", "restore"),
     (OSError, None, None, "present", "spawn"),
     (None, None, None, "present", "success"),
     (None, OSError, None, "absent", "restore"),
     (LLMBudgetExceededError, None, None, "update", "spawn"),
     (None, OSError, LLMBudgetExceededError, "multiple", "second")],
)
def test_spawn_handoff_owns_handle_through_restoration(
    tmp_path, spawn_type, restore_type, quit_type, mode, selected,
):
    spawn_error = spawn_type("owned spawn refusal") if spawn_type else None
    restore_error = restore_type("owned environment restore refusal") if restore_type else None
    quit_error = quit_type("owned handle quit refusal") if quit_type else None
    second_error = SystemExit("owned second restoration refusal")
    original = {key: "borrowed-" + str(index) for index, key in enumerate(_KEYS)}
    if mode == "absent":
        original.pop(_KEYS[0])
    attempts = []

    class Environment(dict):
        restoring = False

        def update(self, values):
            if mode == "update":
                dict.__setitem__(self, _KEYS[0], values[_KEYS[0]])
                self.restoring = True
                raise spawn_error
            super().update(values)

        def refuse(self, key):
            if self.restoring:
                attempts.append(key)
                if key == _KEYS[0] and restore_error is not None:
                    raise restore_error
                if mode == "multiple" and key == _KEYS[1]:
                    raise second_error

        def __setitem__(self, key, value):
            self.refuse(key)
            super().__setitem__(key, value)

        def pop(self, key, default=None):
            self.refuse(key)
            return super().pop(key, default)

    environment = Environment(original)
    handle = Mock()
    handle.quit.side_effect = quit_error
    opened = []
    real_environ = os.environ
    borrowed_values = {key: os.environ.get(key) for key in _KEYS}
    absent = object()
    borrowed_pipe = sys.modules.get("r2pipe", absent)
    fake_os = ModuleType("os")
    vars(fake_os)["environ"] = environment
    fake_pipe = ModuleType("r2pipe")
    understand = object.__new__(product.BinaryUnderstand)
    understand.binary = tmp_path / "owned-input.bin"
    understand.binary.write_bytes(b"owned inert spawn input\n")
    understand.slice_arch = None
    wrapper = tmp_path / "wrapper-data"
    scratch = tmp_path / "scratch-data"
    launcher = tmp_path / "launcher-data"

    def fake_open(path, *, flags, radare2home):
        assert path == str(understand.binary) and flags == ["-2"]
        assert radare2home == str(launcher)
        assert environment == {"R2PIPE_R2": str(wrapper), "OUTPUT_DIR": str(scratch),
                               "R2_TARGET_DIR": str(tmp_path), "_RAPTOR_TRUSTED": "1"}
        opened.append(handle)
        environment.restoring = True
        if spawn_error is not None:
            raise spawn_error
        return handle

    vars(fake_pipe)["open"] = fake_open
    imports = {"os": fake_os, "r2pipe": fake_pipe}

    def private_import(name, globals=None, locals=None, fromlist=(), level=0):
        assert level == 0 and name in imports
        return imports[name]

    view = module_function_view(
        product, bindings={"spawn_under_test": product.BinaryUnderstand._spawn_r2},
        import_hook=private_import,
    )
    assert view.spawn_under_test.__code__ is product.BinaryUnderstand._spawn_r2.__code__
    caught = None
    result = None
    try:
        result = view.spawn_under_test(understand, wrapper, str(scratch), str(launcher))
    except BaseException as error:
        if not any(error is known for known in (
            spawn_error, restore_error, quit_error, second_error,
        )):
            raise
        caught = error
    expected = {"spawn": spawn_error, "restore": restore_error, "quit": quit_error,
                "second": second_error, "success": None}[selected]
    assert caught is expected
    assert attempts == list(_KEYS)
    assert len(opened) == (0 if mode == "update" else 1)
    if selected == "success":
        assert result is handle and environment == original
        handle.quit.assert_not_called()
        result.quit()
        handle.quit.assert_called_once_with()
    elif spawn_error is None:
        assert result is None
        handle.quit.assert_called_once_with()
    else:
        handle.quit.assert_not_called()
    failed = {_KEYS[0]} if restore_error is not None else set()
    if mode == "multiple":
        failed.add(_KEYS[1])
    for key in _KEYS:
        if key not in failed:
            assert environment.get(key) == original.get(key)
    assert os.environ is real_environ
    assert {key: os.environ.get(key) for key in _KEYS} == borrowed_values
    assert sys.modules.get("r2pipe", absent) is borrowed_pipe
