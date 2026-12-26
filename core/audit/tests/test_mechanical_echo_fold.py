"""Mechanically-minted journal rows never earn fold coverage credit.

Post-loop pattern checks and the decomp sweep journal one
``[mechanical]`` echo row per pattern-scan finding, and the
consistency census journals one ``[consistency:...]`` row per LLM-free
synthesized outcome — producer ``audit``, settled verdict, zero LLM
review. They are written for GAP functions (the decomp sweep runs over
exactly the functions no review visited), so any fold route that
credits them retires never-reviewed functions from the queue: the
plain per-run fold on a reuse-disabled resume, and the verified fold's
plain-credit routes (reuse disabled, hashless verified). With verdict
reuse ENABLED the eligibility screen already
refused the mechanical strategy tags — pinned here as the control
direction. Zero LLM calls.
"""

from __future__ import annotations

import pytest

from core.audit.gaps import _verify_entries_fold, compute_gaps
from core.audit.strategy import strategies_from_item
from core.audit.tests.reuse_foundation_fixtures import current_review_fields
from core.coverage.journal import (
    ReviewJournalEntry,
    append_entry,
    now_iso,
)
from core.staleness import hash_span

_SOURCE = """\
int check_pw(const char *pw) {
    if (!pw)
        return -1;
    return strcmp(pw, stored) == 0;
}
"""

_ITEM = {
    "name": "check_pw",
    "kind": "function",
    "line_start": 1,
    "line_end": 5,
}


@pytest.fixture(autouse=True)
def _isolated_key(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))


@pytest.fixture
def _owned_echo_journal_metadata(
    _isolated_key, _isolated_mac_keys, _isolated_scorecard_sidecar,
    _reset_llm_egress_state, monkeypatch, tmp_path, tmp_path_factory, request,
):
    """Lifetime-isolation support only; not proof of usable ancestor policy."""
    import os
    import sys

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes or context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as native_route
    from core.startup import _journal_initial_origin as origin

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)

    # Both original XDG fixtures completed; capture only their owned paths.
    from pathlib import Path
    raw_xdg = os.environ.get("XDG_DATA_HOME")
    assert type(raw_xdg) is str and raw_xdg.startswith("/")
    data_home = Path(raw_xdg)
    if data_home != tmp_path / "xdg":
        base = tmp_path_factory.getbasetemp()
        assert data_home.parent in (base, base / "isolated-state")
        assert data_home.name.startswith("xdg-data")
        import stat
        info = os.stat(data_home, follow_symlinks=False)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) & 0o077 == 0
    expected_key_path = data_home / "raptor" / "journal-mac.key"

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert os.environ.get("XDG_DATA_HOME") == raw_xdg
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert native_route._PREPARATION.get() is None
        assert native_route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None
        assert descriptors._UNCERTAIN is False

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry
        assert not descriptors._ACTIVE
        scope = mac_key._original_process_metadata_scope()
        try:
            yield
        finally:
            # Dirty, launched or foreign state is never repaired by this fixture.
            require_clean_phase()
            assert mac_key._NORMAL_METADATA_SCOPE is scope
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            assert descriptors._ACTIVE == {scope}
            owned = tuple(registry.items())
            assert len(owned) <= 1
            if owned:
                expected = mac_key._retained_fd_identity(
                    os.stat(expected_key_path, follow_symlinks=False))
                assert owned[0][0] == expected
            tokens = []
            for identity, owner in owned:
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
                faults.extend(mac_key._retire_key_fd_records(owner.records))
            faults.extend(scope.retire())
            assert not faults, "owned metadata retirement failed; worker must exit"
            assert scope.closed and scope not in descriptors._ACTIVE
            assert all(token.state == "closed" for token in tokens)
            for identity, owner in owned:
                assert registry[identity] is owner
                del registry[identity]
            mac_key._NORMAL_METADATA_SCOPE = None


def _write_target(tmp_path):
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    (target / "auth.c").write_text(_SOURCE, encoding="utf-8")
    return target


def _checklist(target):
    return {
        "target_path": str(target),
        "files": [{
            "path": "auth.c",
            "language": "c",
            "items": [dict(_ITEM)],
        }],
    }


def _entry(target, **over):
    fields = {
        "ts": now_iso(),
        "run_id": "run1",
        "file": "auth.c",
        "function": "check_pw",
        "verdict": "clean",
        "source_hash": hash_span(target / "auth.c", 1, 5),
        "line_start": 1,
        "line_end": 5,
        "strategies": sorted(strategies_from_item(dict(_ITEM), "auth.c")),
        "model": "model-a",
        "body": "review body",
    }
    return ReviewJournalEntry(**current_review_fields(target, fields, over))


# Both mechanically-minted row kinds: pattern-scan echoes and the
# consistency census's LLM-free synthesized outcomes. Every screen
# under test must treat them identically — the census rows carry
# NEITHER of the pattern-echo markers, so a marker-list regression
# resurfaces here.
_MECH_SHAPES = {
    "pattern-echo": {
        "strategies": ["post-loop-mechanical"],
        "body": "[mechanical] pattern match in check_pw",
    },
    "consistency-census": {
        "strategies": ["consistency-census"],
        "body": "[consistency:handler-outcome] census-confirmed variant",
    },
}


def _echo(target, shape="pattern-echo", **over):
    fields = {
        "verdict": "suspicious",
        "model": None,
        **_MECH_SHAPES[shape],
    }
    fields.update(over)
    return _entry(target, **fields)


def _run_dir(tmp_path, *entries):
    run_dir = tmp_path / "run1"
    run_dir.mkdir(exist_ok=True)
    for entry in entries:
        append_entry(run_dir, entry)
    return run_dir


def _gap_keys(gaps):
    return {f"{g['file']}:{g['name']}" for g in gaps}


class TestPlainPerRunFold:
    """The reuse-DISABLED resume path (gaps: plain covered.update)."""

    @pytest.mark.usefixtures("_owned_echo_journal_metadata")
    @pytest.mark.parametrize("shape", sorted(_MECH_SHAPES))
    def test_echo_row_does_not_suppress_gap(self, tmp_path, shape):
        target = _write_target(tmp_path)
        run_dir = _run_dir(tmp_path, _echo(target, shape))
        gaps = compute_gaps(_checklist(target), [], out_dir=run_dir)
        assert "auth.c:check_pw" in _gap_keys(gaps)

    @pytest.mark.usefixtures("_owned_echo_journal_metadata")
    def test_genuine_review_row_still_suppresses(self, tmp_path):
        target = _write_target(tmp_path)
        run_dir = _run_dir(tmp_path, _entry(target))
        gaps = compute_gaps(_checklist(target), [], out_dir=run_dir)
        assert "auth.c:check_pw" not in _gap_keys(gaps)

    @pytest.mark.usefixtures("_owned_echo_journal_metadata")
    @pytest.mark.parametrize("shape", sorted(_MECH_SHAPES))
    def test_echo_beside_genuine_review_keeps_suppression(
            self, tmp_path, shape):
        # An echo row for an already-reviewed function must not
        # RESURFACE it either — the genuine row's credit stands.
        target = _write_target(tmp_path)
        run_dir = _run_dir(tmp_path, _entry(target), _echo(target, shape))
        gaps = compute_gaps(_checklist(target), [], out_dir=run_dir)
        assert "auth.c:check_pw" not in _gap_keys(gaps)


class TestOwnRunReuseFold:
    """The same-run resume verified fold."""

    @pytest.mark.usefixtures("_owned_echo_journal_metadata")
    @pytest.mark.parametrize("shape", sorted(_MECH_SHAPES))
    def test_echo_row_neither_credits_nor_imports(self, tmp_path, shape):
        target = _write_target(tmp_path)
        run_dir = _run_dir(tmp_path, _echo(target, shape))
        sink: dict = {}
        gaps = compute_gaps(
            _checklist(target), [], out_dir=run_dir,
            reuse_sink=sink, own_run_reuse=True,
            current_model="model-a",
        )
        assert sink == {}
        assert "auth.c:check_pw" in _gap_keys(gaps)


class TestVerifiedFoldRoutes:
    """_verify_entries_fold's plain-credit routes, both fold modes."""

    def _fold(self, target, entries, reuse_sink):
        covered: set = set()
        _verify_entries_fold(
            covered, entries, target_path=target,
            current_spans={"auth.c:check_pw": (1, 5)},
            reuse_sink=reuse_sink,
            current_strategies_fn=lambda *_: set(),
            current_model=None, source_label="test",
        )
        return covered

    @pytest.mark.parametrize("shape", sorted(_MECH_SHAPES))
    def test_echo_row_not_credited_with_reuse_disabled(
            self, tmp_path, shape):
        target = _write_target(tmp_path)
        covered = self._fold(
            target, [_echo(target, shape)], reuse_sink=None)
        assert covered == set()

    @pytest.mark.parametrize("shape", sorted(_MECH_SHAPES))
    def test_hashless_echo_row_not_credited(self, tmp_path, shape):
        # The hashless-verified route credits stamped rows without
        # hash evidence — echo rows must be screened before it.
        target = _write_target(tmp_path)
        covered = self._fold(
            target, [_echo(target, shape, source_hash="")],
            reuse_sink=None)
        assert covered == set()

    @pytest.mark.parametrize("shape", sorted(_MECH_SHAPES))
    def test_echo_row_never_enters_reuse_sink(self, tmp_path, shape):
        # Control direction: with reuse ENABLED the outcome is the
        # same — no credit, no $0 import (previously enforced by the
        # strategy screen refusing the mechanical tags, now screened
        # before any route).
        target = _write_target(tmp_path)
        sink: dict = {}
        covered = self._fold(
            target, [_echo(target, shape)], reuse_sink=sink)
        assert covered == set()
        assert sink == {}

    @pytest.mark.usefixtures("_owned_echo_journal_metadata")
    def test_genuine_row_routes_unchanged(self, tmp_path):
        # A STAMPED genuine row keeps fold credit — the echo screen
        # must not widen into a review-row screen. (Verdict-reuse for
        # stamped genuine rows is pinned in test_same_run_resume;
        # unstamped rows universally resurface — no provenance, no
        # credit, the exact-hash escape is gone.)
        from core.coverage.journal import load_entries
        target = _write_target(tmp_path)
        run_dir = _run_dir(tmp_path, _entry(target))
        stamped = load_entries(run_dir)[0]
        covered = self._fold(target, [stamped], reuse_sink=None)
        assert covered == {"auth.c:check_pw"}
        # The same row in-memory (unstamped) resurfaces.
        covered = self._fold(target, [_entry(target)], reuse_sink=None)
        assert covered == set()
