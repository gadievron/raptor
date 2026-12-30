"""The filter that stops a launch's helper from creating processes."""

import errno

import pytest

from core.sandbox import _helper_proof

_KILL, _ALLOW, _EPERM = 0x80000000, 0x7FFF0000, 0x00050000 | errno.EPERM
_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# From the kernel's own tables: clone, fork, vfork, clone3.
_CREATING = {"x86_64": {56, 57, 58, 435}, "aarch64": {220, 435}}


def _decide(machine, number, arch=None):
    """Run the filter as the kernel does, for the few instructions it uses."""
    data = {0: number, 4: _ARCH[machine] if arch is None else arch}
    audit_arch, numbers = _helper_proof._ABIS[machine]
    program = _helper_proof._instructions(audit_arch, numbers.values())
    value = position = 0
    while True:
        code, yes, no, operand = program[position]
        position += 1
        if code == 0x20:
            value = data[operand]
        elif code == 0x15:
            position += yes if value == operand else no
        elif code == 0x45:
            position += yes if value & operand else no
        else:
            assert code == 0x06
            return operand


@pytest.mark.parametrize("machine", _ARCH)
def test_exactly_the_creating_calls_are_refused(machine):
    refused = {number for number in range(1024) if _decide(machine, number) != _ALLOW}
    assert refused == _CREATING[machine]
    assert {_decide(machine, number) for number in refused} == {_EPERM}


@pytest.mark.parametrize("machine", _ARCH)
def test_another_abi_is_fatal(machine):
    other = {"x86_64": 0x40000003, "aarch64": 0x40000028}[machine]  # i386, 32-bit ARM
    assert {_decide(machine, number, other) for number in range(512)} == {_KILL}
    assert _decide(machine, 0x40000000 | 56) == _KILL  # x32 shares the x86-64 value.


@pytest.mark.parametrize("change", ["machine", "platform", "pidfd", "libc"])
def test_an_unsupported_system_gives_no_proof(monkeypatch, change):
    libc = object()
    if change == "machine":
        monkeypatch.setattr(_helper_proof.platform, "machine", lambda: "riscv64")
    elif change == "platform":
        monkeypatch.setattr(_helper_proof.sys, "platform", "darwin")
    elif change == "pidfd":
        monkeypatch.delattr(_helper_proof.os, "pidfd_open", raising=False)
    else:
        libc = None
    with pytest.raises(_helper_proof.HelperProofUnavailable):
        _helper_proof.prepare(libc)
