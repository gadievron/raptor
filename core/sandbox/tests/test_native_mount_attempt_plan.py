"""Pure backend selection; no capability probe or native launch runs."""

import pytest

from core.sandbox.context import _can_attempt_native_mount


def _unexpected_helper_probe():
    pytest.fail("protected own-ID setup must not execute a privileged helper probe")


def test_protected_mount_attempt_keeps_positive_original_capability():
    assert _can_attempt_native_mount(False, True, True, _unexpected_helper_probe)


def test_protected_mount_attempt_refuses_without_original_capability():
    assert not _can_attempt_native_mount(False, True, False, _unexpected_helper_probe)


def test_selected_original_context_does_not_add_a_helper_probe():
    assert _can_attempt_native_mount(True, True, True, _unexpected_helper_probe)


@pytest.mark.parametrize("mount_capable", [False, True])
@pytest.mark.parametrize("probe_result", [False, True])
def test_ordinary_attempt_retains_original_probe(mount_capable, probe_result):
    calls = []

    def original_probe():
        calls.append(True)
        return probe_result

    assert _can_attempt_native_mount(False, False, mount_capable, original_probe) is probe_result
    assert calls == [True]


def test_ordinary_probe_error_is_not_converted_to_permission():
    failure = RuntimeError("original helper probe failed")

    def original_probe():
        raise failure

    with pytest.raises(RuntimeError) as caught:
        _can_attempt_native_mount(False, False, True, original_probe)
    assert caught.value is failure
