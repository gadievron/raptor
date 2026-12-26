"""Classic-BPF data and attachment seam only; no native filter/syscall proof."""

import ctypes
import gc

import pytest

from core.sandbox import seccomp as policy


def _number_action(instructions, number):
    # Independent evaluation of the three allowed instruction forms. This
    # checks emitted jump/data behavior, never installs or executes native BPF.
    accumulator = 0
    pc = 0
    for _step in range(4):
        item = instructions[pc]
        if item.code == 0x20:
            assert item.k == 0
            accumulator = number & 0xFFFFFFFF
            pc += 1
        elif item.code == 0x45:
            pc += 1 + (item.jt if accumulator & item.k else item.jf)
        elif item.code == 0x06:
            return item.k
        else:
            raise AssertionError("unexpected classic-BPF instruction")
    raise AssertionError("number filter did not terminate")


def test_native_uapi_layout_and_owned_backing_storage():
    prepared = policy._key_metadata_number_filter()
    instructions, program = prepared
    assert ctypes.sizeof(instructions[0]) == 8
    assert [getattr(type(instructions[0]), name).offset for name in ("code", "jt", "jf", "k")] == [0, 2, 3, 4]
    assert program.len == len(instructions) == 4
    assert type(program).filter.offset == 8
    gc.collect()
    assert ctypes.addressof(program.filter.contents) == ctypes.addressof(instructions)
    assert [(item.code, item.jt, item.jf, item.k) for item in instructions] == [
        (0x20, 0, 0, 0), (0x45, 0, 1, 0x40000000),
        (0x06, 0, 0, 0x80000000), (0x06, 0, 0, 0x7FFF0000)]


@pytest.mark.parametrize("number", [0, 1, 90, 91, 92, 93, 260, 268, 317, 452, 463, 466, 0x3FFFFFFF])
def test_native_numbers_continue_to_the_main_filter(number):
    instructions, _program = policy._key_metadata_number_filter()
    assert _number_action(instructions, number) == 0x7FFF0000


@pytest.mark.parametrize("number", [0x40000000, 0x4000005B, 0x400001C4, 0x7FFFFFFF, 0xFFFFFFFF, -1])
def test_tagged_numbers_are_killed_instead_of_native_rule_fallthrough(number):
    instructions, _program = policy._key_metadata_number_filter()
    assert _number_action(instructions, number) == 0x80000000


@pytest.mark.parametrize("outcome", [0, -1, KeyboardInterrupt("protected attachment fault")])
def test_original_attachment_seam_preserves_pointer_and_terminal_failure(outcome):
    prepared = policy._key_metadata_number_filter()
    calls = []

    def observe(*args):
        calls.append(args)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    if outcome == 0:
        policy._install_key_metadata_number_filter(prepared, observe)
    else:
        expected = KeyboardInterrupt if isinstance(outcome, BaseException) else policy.KeyMetadataProtectionRefused
        with pytest.raises(expected) as caught:
            policy._install_key_metadata_number_filter(prepared, observe)
        if isinstance(outcome, BaseException):
            assert caught.value is outcome
    assert calls == [(22, 2, ctypes.addressof(prepared[1]), 0, 0)]


def test_legacy_disabled_profile_does_not_prepare_an_extra_filter(monkeypatch):
    def forbidden():
        raise AssertionError("ordinary disabled profile constructed a native filter")

    monkeypatch.setattr(policy, "_key_metadata_number_filter", forbidden)
    assert policy._make_seccomp_preexec(None) is None
