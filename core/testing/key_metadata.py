"""Exact healthy metadata ownership for synthetic per-test key directories."""
from contextlib import contextmanager
from pathlib import Path
import os
import sys


@contextmanager
def _owned_test_key_metadata(*roots: Path):
    """Retire only healthy original records created inside declared test roots.

    This is test-fixture lifetime ownership, not a process-state reset. Dirty,
    sealed, foreign, incomplete or concurrently owned state always refuses.
    No key is created, read, enrolled or granted launch authority here.
    """
    if sys.flags.optimize:
        raise RuntimeError("original unoptimized test interpreter required")
    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key as mac
    from core.security import _journal_child_descriptors as descriptors
    from core.coverage import journal_mac
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state

    # The tripwire's own config file belongs to the test process, not to a case
    # root. A healthy record of exactly that file is retired like the others.
    tripwire = sys.modules.get("core.testing.llm_tripwire")
    harness_config = tripwire.worker_models_file() if tripwire is not None else None

    roots = tuple(Path(root).absolute() for root in roots)
    assert roots and all(root != Path("/") for root in roots)
    mac._normal_denial_process()
    owner_identity = mac._parent_owner_state()

    def require_clean():
        mac._normal_denial_process()
        assert mac._parent_owner_identity_matches(owner_identity)
        assert mac._NORMAL_DENIAL_ACTIVE is None
        assert mac._NORMAL_DENIAL_FAILURE is False
        assert mac._NORMAL_DENIAL_SEALED is False
        assert mac._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac._NORMAL_DENIAL_PREPARING is False
        assert mac._NORMAL_DENIAL_CALLBACK is None
        assert mac._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac._NORMAL_PARENT_DATA.get() is None
        assert not mac._RETAINED_KEYS
        assert descriptors.active_scope() is None and descriptors._UNCERTAIN is False
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        assert journal_mac._EXISTING_VERIFICATION.get() is None

    with mac._NORMAL_DENIAL_LOCK:
        require_clean()
        assert mac._NORMAL_METADATA_SCOPE is None
        registry = mac._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry and not descriptors._ACTIVE

    def retire_owned():
        with mac._NORMAL_DENIAL_LOCK:
            require_clean()
            assert mac._NORMAL_DENIAL_RECORDS is registry
            scope = mac._NORMAL_METADATA_SCOPE
            if scope is None:
                assert not registry and not descriptors._ACTIVE
                return
            assert type(scope) is descriptors._ProcessMetadataScope
            assert (scope.pid, scope.thread) == owner_identity[:2]
            assert scope.task is owner_identity[2]
            scope.require_cleanup_owner()
            scope.require_active()
            assert descriptors._ACTIVE == {scope}
            owned = tuple(registry.items())
            tokens = []
            for identity, owner in owned:
                assert type(owner) is mac._NormalKeyDenialRecord
                assert owner.identity == identity
                owner.require_current()
                path = Path("/").joinpath(*(link[1] for link in owner.links))
                assert (path == harness_config
                        or any(path.is_relative_to(root) for root in roots)), {
                    "metadata_path": str(path),
                    "declared_roots": tuple(str(root) for root in roots),
                }
                assert all(path != root for root in roots)
                assert mac._normal_key_metadata(os.stat(path, follow_symlinks=False)) == identity
                for record in owner.records:
                    token = record["child_token"]
                    assert token.scope is scope
                    tokens.append(token)
            assert len(tokens) == len(scope.records)
            assert {id(token) for token in tokens} == {id(token) for token in scope.records}
            faults = []
            for _, owner in owned:
                try:
                    faults.extend(mac._retire_key_fd_records(owner.records))
                except BaseException as error:
                    faults.append(error)
            try:
                faults.extend(scope.retire())
            except BaseException as error:
                faults.append(error)
            if faults:
                selected = next((error for error in faults
                                 if not isinstance(error, Exception)
                                 or isinstance(error, LLMBudgetExceededError)), faults[0])
                selected_error, trace = exception_state(selected)
                raise BaseException.with_traceback(selected_error, trace)
            assert scope.closed and scope not in descriptors._ACTIVE
            assert all(token.state == "closed" for token in tokens)
            for identity, owner in owned:
                assert registry[identity] is owner
                del registry[identity]
            mac._NORMAL_METADATA_SCOPE = None

    primary = cleanup = None
    try:
        yield
    except BaseException as error:
        primary = error
    try:
        retire_owned()
    except BaseException as error:
        cleanup = error

    def protected(error):
        return error is not None and (not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError))

    selected = (primary if protected(primary) else cleanup if protected(cleanup)
                else primary if primary is not None else cleanup)
    if selected is not None:
        selected_error, trace = exception_state(selected)
        raise BaseException.with_traceback(selected_error, trace)
