"""Metadata rule mechanics and pre-probe refusals, never native installation.

Resolver numbers below are explicit mechanical test data, not a fake successful
kernel/architecture backend. No availability probe, CDLL or filter is invoked.
"""

import errno

import pytest

from core.sandbox import seccomp as policy
from core.security._journal_refusal import JournalProtectionRefused


@pytest.mark.parametrize("profile", [None, "", "none"])
@pytest.mark.parametrize("audit", [False, True])
def test_required_disabled_profile_refuses_before_native_probe(profile, audit, monkeypatch):
    def forbidden():
        raise AssertionError("disabled required profile reached native probe")

    monkeypatch.setattr(policy, "check_seccomp_available", forbidden)
    with pytest.raises(JournalProtectionRefused, match="enabled Linux filter"):
        policy._make_seccomp_preexec(
            profile, audit_mode=audit, deny_metadata_mutation=True)
    assert policy._make_seccomp_preexec(profile) is None


def test_required_nonlinux_refuses_without_changing_ordinary_behavior(monkeypatch):
    monkeypatch.setattr(policy.sys, "platform", "darwin")
    with pytest.raises(JournalProtectionRefused, match="enabled Linux filter"):
        policy._make_seccomp_preexec("default", deny_metadata_mutation=True)
    assert policy._make_seccomp_preexec("default") is None


def test_required_unavailable_filter_refuses_instead_of_degrading(monkeypatch):
    monkeypatch.setattr(policy.sys, "platform", "linux")
    monkeypatch.setattr(policy, "check_seccomp_available", lambda: False)
    with pytest.raises(JournalProtectionRefused, match="filter is unavailable"):
        policy._make_seccomp_preexec("default", deny_metadata_mutation=True)


def test_trace_alias_uses_resolved_identity_not_syscall_spelling():
    observed = [("chmod", 100), ("other-alias", 100), ("openat", 200), ("unknown", -1)]
    assert policy._without_metadata_traces(observed, frozenset((100,))) == [
        ("openat", 200), ("unknown", -1)]
    assert policy._without_metadata_traces(observed, frozenset()) == observed


@pytest.mark.parametrize("value", [None, 0, 1, (), "true"])
def test_requirement_cannot_be_coerced(value):
    with pytest.raises(JournalProtectionRefused, match="explicit"):
        policy._make_seccomp_preexec(None, deny_metadata_mutation=value)


@pytest.mark.parametrize("name", policy._KEY_METADATA_MUTATIONS)
@pytest.mark.parametrize("unresolved", [-1, -10000, None, True])
def test_every_required_spelling_must_resolve(name, unresolved):
    seen = []

    def resolve(current):
        seen.append(current)
        return unresolved if current == name else 10 + len(seen)

    recent = {"setxattrat": 463, "removexattrat": 466, "file_setattr": 469}
    if type(unresolved) is int and unresolved == -1 and name in recent:
        rules = policy._key_metadata_rule_plan(resolve, 0xC000003E)
        assert next(rule for rule in rules if rule[0] == name) == (
            name, recent[name], policy._SCMP_ACT_ERRNO(errno.EPERM))
        assert tuple(seen) == policy._KEY_METADATA_MUTATIONS
    else:
        with pytest.raises(JournalProtectionRefused, match="cannot be resolved: " + name):
            policy._key_metadata_rule_plan(resolve, 0xC000003E)
        assert seen[-1] == name


@pytest.mark.parametrize("arch", [0, 0x40000003, 0x4000003E, True, None])
def test_unsupported_abi_refuses_before_name_resolution(arch):
    def forbidden(name):
        raise AssertionError("unsupported ABI reached name resolution")

    with pytest.raises(JournalProtectionRefused, match="unsupported native ABI"):
        policy._key_metadata_rule_plan(forbidden, arch)


def test_plan_and_original_installer_keep_unconditional_eperm():
    names = policy._KEY_METADATA_MUTATIONS
    numbers = {name: 100 + i for i, name in enumerate(names)}
    rules = policy._key_metadata_rule_plan(numbers.__getitem__, 0xC000003E)
    assert rules == tuple((name, numbers[name], policy._SCMP_ACT_ERRNO(errno.EPERM))
                          for name in names)
    calls = []

    def add(action, number):
        calls.append((action, number))
        return 0

    policy._add_key_metadata_rules(rules, add)
    assert calls == [(action, number) for _name, number, action in rules]


@pytest.mark.parametrize("fault", [-errno.EINVAL, KeyboardInterrupt("protected")])
def test_installer_fault_stops_without_retry_or_later_rule(fault):
    calls = []
    rules = (("first", 100, policy._SCMP_ACT_ERRNO(errno.EPERM)),
             ("later", 101, policy._SCMP_ACT_ERRNO(errno.EPERM)))

    def add(action, number):
        calls.append((action, number))
        if isinstance(fault, BaseException):
            raise fault
        return fault

    expected = KeyboardInterrupt if isinstance(fault, BaseException) else JournalProtectionRefused
    with pytest.raises(expected) as caught:
        policy._add_key_metadata_rules(rules, add)
    if isinstance(fault, BaseException):
        assert caught.value is fault
    assert calls == [(rules[0][2], 100)]
