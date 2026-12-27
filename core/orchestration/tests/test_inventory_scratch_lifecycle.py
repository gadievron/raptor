"""Exercise orchestration inventory ownership without incidental parser startup."""

from contextlib import contextmanager
import logging
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.analysis import reachability as analysis
from core.atomic_fs import rmtree_hardened
from core.inventory import builder, save_checklist
from core.orchestration import agentic_passes, context_map_ast_view, context_map_callgraph
from core.orchestration import flow_trace_ast_view, reachability_enrichment
from core.run import scratch


OWNERS = ["context-ast", "context-calls", "flow-ast", "priority", "callers", "prepass"]


@contextmanager
def _owned_frame_metadata(tmp_path):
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
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state
    from core.inventory import checklist_frame_mac

    environment = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
    data_home = tmp_path / "xdg-data"
    expected_key_path = data_home / "raptor" / "checklist-frame-mac.key"
    assert data_home.is_absolute() and environment[1] == str(data_home)
    assert checklist_frame_mac._key_path() == expected_key_path

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == environment
        assert checklist_frame_mac._key_path() == expected_key_path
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
                        assert record["attempted"] is False and record["unknown"] is False
                        assert record["provisional_error"] is None
                        assert token.scope is scope and token.fd == record["fd"]
                        assert token.state == "open" and token.adopted is True
                        assert token.close_attempted is False
                        tokens.append(token)
                assert len({id(token) for token in tokens}) == len(tokens)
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
                    selected_error, trace = exception_state(selected)
                    raise BaseException.with_traceback(selected_error, trace)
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
    mac_key._finish_parent_context(primary, [cleanup] if cleanup is not None else [],
                                   LLMBudgetExceededError)
    if primary is not None:
        primary_error, trace = exception_state(primary)
        raise BaseException.with_traceback(primary_error, trace)


@pytest.fixture
def owned(tmp_path, monkeypatch, _owned_orchestration_keepalive):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("def fixture():\n    return 1\n")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("RAPTOR_REGISTRY_HOME", str(tmp_path / "registry"))
    with _owned_frame_metadata(tmp_path):
        out = tmp_path / "run"
        save_checklist(out, {"files": []})
        roots = []
        original = tempfile.mkdtemp

        def allocate(*args, **kwargs):
            root = Path(original(*args, **{**kwargs, "dir": runtime}))
            roots.append(root)
            return str(root)

        monkeypatch.setattr(scratch, "tempfile", SimpleNamespace(**{**vars(tempfile), "mkdtemp": allocate}))
        monkeypatch.setattr(scratch, "logger", logging.Logger("orchestration-scratch-test"))
        with analysis._INDEX_CACHE_LOCK:
            monkeypatch.setattr(analysis, "_INDEX_CACHE", type(analysis._INDEX_CACHE)())
        with analysis._FN_CALLED_INDEX_CACHE_LOCK:
            monkeypatch.setattr(analysis, "_FN_CALLED_INDEX_CACHE", type(analysis._FN_CALLED_INDEX_CACHE)())
        with analysis._BO_ITEM_INDEX_CACHE_LOCK:
            monkeypatch.setattr(analysis, "_BO_ITEM_INDEX_CACHE", type(analysis._BO_ITEM_INDEX_CACHE)())
        try:
            yield SimpleNamespace(roots=roots, pins=_owned_orchestration_keepalive, target=target, out=out)
            assert all(not path.exists() for path in roots), roots
            assert not _owned_orchestration_keepalive
            assert (target / "app.py").read_text() == "def fixture():\n    return 1\n"
        finally:
            assert rmtree_hardened(runtime)


def invoke(owned, owner, *, supplied=False, empty=False, allow_unreachable=False):
    kwargs = {"inventory": {"files": []}} if supplied else {}
    if owner == "prepass":
        return agentic_passes.run_reachability_prepass(owned.target,
            owned.out / "missing" if empty else owned.out,
            allow_unreachable=allow_unreachable, **kwargs)
    if owner in ("priority", "callers"):
        checklist = {} if empty else {"files": []}
        if owner == "priority":
            return reachability_enrichment.mark_unreachable_low_priority(checklist, owned.target,
                allow_unreachable=allow_unreachable, **kwargs)
        return reachability_enrichment.compute_caller_context(checklist, owned.target, **kwargs)
    if owner == "flow-ast":
        trace = {} if empty else {"steps": [{"definition": "app.py:1"}]}
        return flow_trace_ast_view.enrich_with_ast_view(trace, owned.target, **kwargs)
    context = {} if empty else {"entry_points": [{"file": "app.py", "line": 1}]}
    if owner == "context-ast":
        return context_map_ast_view.enrich_with_ast_view(context, owned.target, **kwargs)
    return context_map_callgraph.enrich_with_forward_reachable(context, owned.target, **kwargs)


def dirty(owned, output):
    root = Path(output)
    assert root == owned.roots[-1] and str(root) in owned.pins
    assert root.name.startswith("raptor-orchestration-inventory-")
    child = root / "restricted" / "cache"
    child.mkdir(parents=True)
    (child / "payload").write_bytes(b"cache" * 1024)
    child.chmod(0)


@pytest.mark.parametrize("owner", OWNERS)
@pytest.mark.parametrize("error", [None, RuntimeError, KeyboardInterrupt, SystemExit], ids=["success", "error", "interrupt", "exit"])
def test_inventory_build_lifecycle(owned, monkeypatch, owner, error):
    calls = []

    def build(target, output, **kwargs):
        calls.append(target)
        assert isinstance(output, str)
        dirty(owned, output)
        if error:
            raise error("primary build failure")
        return {"files": []}

    monkeypatch.setattr(builder, "build_inventory", build)
    if error in (KeyboardInterrupt, SystemExit):
        with pytest.raises(error, match="primary build failure"):
            invoke(owned, owner)
    else:
        returned = invoke(owned, owner)
        if owner == "prepass":
            assert returned.ran == (error is None)
    assert len(calls) == len(owned.roots) == 1


@pytest.mark.parametrize("owner", OWNERS)
@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt, SystemExit])
def test_failed_cleanup_preserves_build_error(owned, monkeypatch, owner, error):
    def build(target, output, **kwargs):
        dirty(owned, output)
        raise KeyboardInterrupt("primary build failure")

    def remove(*args, **kwargs):
        raise error("secondary removal failure")

    monkeypatch.setattr(builder, "build_inventory", build)
    with pytest.MonkeyPatch.context() as fault:
        fault.setattr(scratch, "rmtree_hardened", remove)
        with pytest.raises(KeyboardInterrupt, match="primary build failure"):
            invoke(owned, owner)
    assert not owned.pins
    for root in owned.roots:
        assert root.is_dir()
        assert rmtree_hardened(root)


@pytest.mark.parametrize("owner", OWNERS)
@pytest.mark.parametrize("error", [RuntimeError, KeyboardInterrupt, SystemExit])
def test_keepalive_setup_failure_reclaims_root(owned, monkeypatch, owner, error):
    register = scratch.keepalive_register

    def fail(path):
        register(path)
        raise error("registration failure")

    monkeypatch.setattr(scratch, "keepalive_register", fail)
    monkeypatch.setattr(builder, "build_inventory", lambda *a, **k: pytest.fail("builder started after failed setup"))
    if error in (KeyboardInterrupt, SystemExit):
        with pytest.raises(error, match="registration failure"):
            invoke(owned, owner)
    else:
        invoke(owned, owner)
    assert len(owned.roots) == 1


@pytest.mark.parametrize("owner", OWNERS)
@pytest.mark.parametrize("reason", ["supplied", "empty"])
def test_no_scratch_when_inventory_is_unneeded(owned, monkeypatch, owner, reason):
    monkeypatch.setattr(builder, "build_inventory", lambda *a, **k: pytest.fail("unneeded inventory build"))
    invoke(owned, owner, supplied=reason == "supplied", empty=reason == "empty")
    assert not owned.roots


@pytest.mark.parametrize("owner", ["priority", "prepass"])
@pytest.mark.parametrize("allow_unreachable", [False, True])
def test_isolation_scope_reaches_inventory_builder(owned, monkeypatch, owner, allow_unreachable):
    observed = []

    def build(target, output, **kwargs):
        dirty(owned, output)
        observed.append(kwargs["allow_unreachable"])
        return {"files": []}

    monkeypatch.setattr(builder, "build_inventory", build)
    invoke(owned, owner, allow_unreachable=allow_unreachable)
    assert observed == [allow_unreachable]
