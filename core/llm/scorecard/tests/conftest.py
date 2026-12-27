"""Shared fixtures for the scorecard test suite.

The integrity layer (``core.llm.scorecard.integrity``) mints its
HMAC key under ``$XDG_DATA_HOME/raptor/scorecard-mac.key``. Point
XDG_DATA_HOME at a per-test tmp dir so the suite never touches (or
depends on) the developer's real key, and every test starts from a
fresh-key state.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_scorecard_key(tmp_path, monkeypatch, request):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    from pathlib import Path
    selected = {Path(__file__).parent / "test_advisory.py",
                Path(__file__).parent / "test_cli.py"}
    if Path(str(request.node.path)) not in selected:
        yield
        return
    if (Path(str(request.node.path)) == Path(__file__).parent / "test_advisory.py"
            and request.node.cls is None
            and request.node.originalname == "test_advisory_silent_without_sidecar"):
        yield
        return
    if (Path(str(request.node.path)) == Path(__file__).parent / "test_cli.py"
            and (
                (request.node.cls is None
                 and request.node.originalname in (
                     "test_parse_since_durations",
                     "test_prefix_filters_by_decision_class",
                     "test_list_invalid_event_type_rejected_at_argparse",
                     "test_parse_since_rejects_garbage",
                     "test_humanise_age_recent",
                     "test_humanise_age_days",
                 ))
                or (request.node.cls is not None
                    and request.node.cls.__name__ == "TestHumaniseAgeFutureTimestamps"
                    and request.node.originalname in (
                        "test_future_timestamp_flagged_not_negative",
                        "test_past_timestamp_unchanged",
                    ))
                or (request.node.cls is not None
                    and request.node.cls.__name__ == "TestCliDocstringSubcommandClosure"
                    and request.node.originalname
                    == "test_module_docstring_names_every_subcommand")
            )):
        yield
        return
    import os
    import sys

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes/context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as route
    from core.startup import _journal_initial_origin as origin
    from core.coverage import journal_mac
    from core.llm.scorecard import integrity
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state

    environment = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
    data_home = tmp_path / "xdg-data"
    expected_key_path = data_home / "raptor" / "scorecard-mac.key"
    assert data_home.is_absolute() and environment[1] == str(data_home)
    assert integrity._key_path() == expected_key_path

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == environment
        assert integrity._key_path() == expected_key_path
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert route._PREPARATION.get() is None and route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None and descriptors._UNCERTAIN is False
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        assert journal_mac._EXISTING_VERIFICATION.get() is None

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry and not descriptors._ACTIVE
    # Allocate no key or metadata eagerly; preserve original producer lock order.
    def retire_owned():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        with mac_key._NORMAL_DENIAL_LOCK:
            require_clean_phase()
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            scope = mac_key._NORMAL_METADATA_SCOPE
            if scope is None:
                assert not registry and not descriptors._ACTIVE
            else:
                assert type(scope) is descriptors._ProcessMetadataScope
                assert scope.pid == owner_identity[0] and scope.thread == owner_identity[1]
                assert scope.task is owner_identity[2]
                scope.require_cleanup_owner()
                scope.require_active()
                assert descriptors._ACTIVE == {scope}
                owned = tuple(registry.items())
                assert len(owned) <= 1
                if owned:
                    expected = mac_key._retained_fd_identity(
                        os.stat(expected_key_path, follow_symlinks=False))
                    assert owned[0][0] == expected
                tokens = []
                for identity, owner in owned:
                    assert type(owner) is mac_key._NormalKeyDenialRecord
                    assert owner.identity == identity
                    owner.require_current()
                    for record in owner.records:
                        token = record["child_token"]
                        assert token.scope is scope
                        tokens.append(token)
                assert len(tokens) == len(scope.records)
                assert {id(token) for token in tokens} == {id(token) for token in scope.records}
                faults = []
                for _, owner in owned:
                    try:
                        faults.extend(mac_key._retire_key_fd_records(owner.records))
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
                    selected_exception, trace = exception_state(selected)
                    raise BaseException.with_traceback(selected_exception, trace)
                assert scope.closed and scope not in descriptors._ACTIVE
                assert all(token.state == "closed" for token in tokens)
                for identity, owner in owned:
                    assert registry[identity] is owner
                    del registry[identity]
                mac_key._NORMAL_METADATA_SCOPE = None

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
        selected_exception, trace = exception_state(selected)
        raise BaseException.with_traceback(selected_exception, trace)
