"""Mechanical refusal controls for parent data custody."""
import pytest


def test_cleanup_priority_never_truth_tests_original_exception():
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security import mac_key

    calls = []

    class HostileBool(RuntimeError):
        def __bool__(self):
            calls.append(True)
            raise AssertionError("exception truthiness executed")

    body = HostileBool("synthetic primary")
    assert mac_key._finish_parent_context(body, [RuntimeError("cleanup")],
                                          LLMBudgetExceededError) is False
    protected = LLMBudgetExceededError("synthetic protected cleanup")
    with pytest.raises(LLMBudgetExceededError) as caught:
        mac_key._finish_parent_context(body, [protected], LLMBudgetExceededError)
    assert caught.value is protected
    assert calls == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
@pytest.mark.parametrize("flag", ["_NORMAL_DENIAL_ACTIVE", "_NORMAL_DENIAL_IMPORT_PENDING",
                                  "_NORMAL_DENIAL_PREPARING", "_NORMAL_DENIAL_FAILURE"])
def test_phase_changed_after_real_mutex_acquire_refuses_and_releases(monkeypatch, flag):
    from core.security import mac_key
    from core.security._journal_child_descriptors import active_scope

    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert mac_key._NORMAL_PARENT_DATA.get() is None
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert active_scope() is None
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert not mac_key._NORMAL_DENIAL_IMPORT_PENDING
    assert not mac_key._NORMAL_DENIAL_PREPARING
    assert not mac_key._NORMAL_DENIAL_FAILURE
    actual = mac_key._NORMAL_DENIAL_LOCK
    acquired, released = [], []

    class RealThenPhaseLock:
        _recursion_count = actual._recursion_count

        def acquire(self):
            actual.acquire()
            acquired.append(True)
            # Failure-only transition; never supplies a successful epoch.
            monkeypatch.setattr(mac_key, flag, object() if flag.endswith("ACTIVE") else True)

        def release(self):
            released.append(True)
            return actual.release()

    monkeypatch.setattr(mac_key, "_NORMAL_DENIAL_LOCK", RealThenPhaseLock())
    with pytest.raises(mac_key.ParentDataExclusionRefused):
        with mac_key._original_normal_custody():
            pytest.fail("phase change published custody")
    assert acquired == released == [True]
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert actual.acquire(blocking=False)
    actual.release()
