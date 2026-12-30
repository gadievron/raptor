"""Pure original resolver/add callbacks; no library load, filter or kernel call."""
import errno

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
from core.sandbox import seccomp

_NAMES = (
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "lchown", "fchown", "fchownat",
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat",
    "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
    "file_setattr",
)
_RECENT = {"setxattrat": 463, "removexattrat": 466, "file_setattr": 469}
_ABIS = (0xC000003E, 0xC00000B7)


def _resolve_known(name):
    return _RECENT[name] if name in _RECENT else 100 + _NAMES.index(name)


@pytest.mark.parametrize("native_arch", _ABIS, ids=("x86_64", "aarch64"))
@pytest.mark.parametrize("missing", [("setxattrat",), ("removexattrat",),
                                     ("file_setattr",), tuple(_RECENT)],
                         ids=("set", "remove", "flags", "all"))
def test_exact_unknown_recent_names_still_install_all_hard_denies(native_arch, missing):
    resolved = []

    def resolve(name):
        resolved.append(name)
        return -1 if name in missing else _resolve_known(name)

    rules = seccomp._key_metadata_rule_plan(resolve, native_arch)
    assert tuple(resolved) == _NAMES == seccomp._KEY_METADATA_MUTATIONS
    assert len(rules) == 17
    assert rules == tuple((name, _resolve_known(name), seccomp._SCMP_ACT_ERRNO(errno.EPERM))
                          for name in _NAMES)
    added = []

    def add(action, number):
        added.append((action, number))
        return 0

    seccomp._add_key_metadata_rules(rules, add)
    assert added == [(action, number) for _, number, action in rules]


@pytest.mark.parametrize("native_arch", _ABIS, ids=("x86_64", "aarch64"))
def test_successful_original_resolution_is_preserved(native_arch):
    rules = seccomp._key_metadata_rule_plan(lambda name: 200 + _NAMES.index(name), native_arch)
    assert rules == tuple((name, 200 + i, seccomp._SCMP_ACT_ERRNO(errno.EPERM))
                          for i, name in enumerate(_NAMES))


@pytest.mark.parametrize("name,value", [("chmod", -1), ("setxattrat", -10000),
                                        ("removexattrat", -10000), ("setxattrat", None),
                                        ("removexattrat", True), ("setxattrat", "-1"),
                                        ("removexattrat", -1.0)])
def test_other_unknown_or_invalid_resolution_still_refuses(name, value):
    calls = []

    def resolve(current):
        calls.append(current)
        return value if current == name else _resolve_known(current)

    with pytest.raises(seccomp.KeyMetadataProtectionRefused):
        seccomp._key_metadata_rule_plan(resolve, _ABIS[0])
    assert calls == list(_NAMES[:_NAMES.index(name) + 1])


@pytest.mark.parametrize("native_arch", [0, 0x40000003, True, None, "x86_64"])
def test_unsupported_abi_refuses_before_resolver(native_arch):
    calls = []

    def resolve(name):
        calls.append(name)
        raise AssertionError("unsupported ABI must not resolve")

    with pytest.raises(seccomp.KeyMetadataProtectionRefused):
        seccomp._key_metadata_rule_plan(resolve, native_arch)
    assert calls == []


@pytest.mark.parametrize("failed_index", [0, 5, 15])
def test_actual_add_callback_negative_result_refuses_without_retry(failed_index):
    rules = seccomp._key_metadata_rule_plan(_resolve_known, _ABIS[0])
    calls = []

    def add(action, number):
        calls.append((action, number))
        return -errno.EINVAL if len(calls) - 1 == failed_index else 0

    with pytest.raises(seccomp.KeyMetadataProtectionRefused):
        seccomp._add_key_metadata_rules(rules, add)
    assert calls == [(action, number) for _, number, action in rules[:failed_index + 1]]


@pytest.mark.parametrize("error_type", [KeyboardInterrupt, GeneratorExit, LLMBudgetExceededError])
def test_actual_add_callback_protected_exception_keeps_identity(error_type):
    rules = seccomp._key_metadata_rule_plan(_resolve_known, _ABIS[0])
    error = error_type("original callback")
    calls = []

    def add(action, number):
        calls.append((action, number))
        raise error

    with pytest.raises(error_type) as caught:
        seccomp._add_key_metadata_rules(rules, add)
    assert caught.value is error
    assert calls == [(rules[0][2], rules[0][1])]
