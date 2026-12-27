"""Tests for the standing clone-family index and the L9 layer.

Pins the build (winnowed fingerprints + keyed LSH + containment
verification), the hostile-input rails (bucket flood, verified-pair
budget, seeded — never first-N — survivor sampling), caps_hit
propagation onto absence claims, the fingerprint+version cache
contract, and the resolver layer's non-exclusive, tier-labelled join.
"""

from __future__ import annotations

import pytest

try:
    import tree_sitter  # noqa: F401
    _HAS_TS = True
except ImportError:
    _HAS_TS = False
pytestmark = pytest.mark.skipif(
    not _HAS_TS, reason="tree-sitter not installed",
)

from core.analysis.clone_index import (  # noqa: E402
    CLONE_INDEX_FILENAME,
    CLONE_INDEX_VERSION,
    GROUP_TYPE_CLONE_FAMILY,
    MAX_VERIFY_PAIRS,
    _build_clone_index,
    load_or_build_clone_index,
    source_fingerprint,
)
from core.testing.treesitter import requires_ts  # noqa: E402


def _clone_fn(name: str, *, guard: bool = True) -> str:
    """A ~60-token function body; clones differ only in name (and
    optionally a dropped guard)."""
    guard_line = "    if (!input) { return -1; }\n" if guard else ""
    return (
        f"int {name}(char *input, int limit) {{\n"
        f"{guard_line}"
        f"    int total = 0;\n"
        f"    for (int i = 0; i < limit; i++) {{\n"
        f"        total = total + input[i] * 3 + i;\n"
        f"        if (total > 1000) {{ total = total - 500; }}\n"
        f"    }}\n"
        f"    process(input, total, limit);\n"
        f"    finish(total);\n"
        f"    return total;\n"
        f"}}\n"
    )


def _unrelated_fn(name: str) -> str:
    return (
        f"int {name}(double x, double y) {{\n"
        f"    double area = x * y / 2.0;\n"
        f"    double edge = x + y + x + y;\n"
        f"    log_shape(area, edge, x, y);\n"
        f"    if (area > edge) {{ return 1; }}\n"
        f"    while (area > 0.5) {{ area = area / 2.0; }}\n"
        f"    emit(area, edge);\n"
        f"    return 0;\n"
        f"}}\n"
    )


class TestBuild:
    @requires_ts("c")
    def test_clones_family_unrelated_stays_out(self):
        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
            + _clone_fn("copy_c") + _unrelated_fn("triangle")
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert len(index.families) == 1
        members = {
            m["function"] for m in index.families[0]["members"]
        }
        assert members == {"copy_a", "copy_b", "copy_c"}
        assert index.caps_hit is False

    @requires_ts("c")
    def test_dropped_guard_clone_still_joins(self):
        # Containment against the smaller set: the guard-less clone
        # is a subset of its peers — the missing guard must not
        # depress the score (the clone_drift rationale, inherited).
        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
            + _clone_fn("copy_naked", guard=False)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        members = {
            m["function"] for m in index.families[0]["members"]
        }
        assert "copy_naked" in members

    @requires_ts("c")
    def test_no_clones_returns_none(self):
        sources = {"a.c": (
            _clone_fn("copy_a") + _unrelated_fn("triangle")
        )}
        assert _build_clone_index(sources, seed=b"t") is None

    @requires_ts("c")
    def test_deterministic_given_seed(self):
        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
            + _clone_fn("copy_c")
        )}
        i1 = _build_clone_index(sources, seed=b"fixed")
        i2 = _build_clone_index(sources, seed=b"fixed")
        assert i1 is not None and i2 is not None
        assert i1.to_dict()["families"] == i2.to_dict()["families"]


class TestCostRails:
    @requires_ts("c")
    def test_bucket_flood_engages_survivor_sampling(self):
        # A saturated tree of near-identical functions is the LSH
        # worst case: every function lands in the same buckets.
        # 90 > MAX_BUCKET_MEMBERS, so sampling must engage (the
        # observable counter — reverting the per-bucket cap zeroes
        # it) and mark the index degraded in-band.
        n = 90
        sources = {"flood.c": "".join(
            _clone_fn(f"copy_{i:03d}") for i in range(n)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert index.stats["bucket_cap_events"] > 0
        assert index.caps_hit is True

    @requires_ts("c")
    def test_pair_budget_binds_on_a_large_flood(self):
        # 350 identical clones = 61075 raw pairs, WELL above the
        # budget even after per-bucket sampling thins the per-band
        # candidate sets: the verified-pair count must stop at the
        # rail (reverting the budget check fails here — the rail is
        # load-bearing at this size, not vacuously satisfied).
        n = 350
        assert n * (n - 1) // 2 > 2 * MAX_VERIFY_PAIRS
        sources = {"flood.c": "".join(
            _clone_fn(f"copy_{i:03d}") for i in range(n)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert index.stats["verified_pairs"] <= MAX_VERIFY_PAIRS
        assert index.caps_hit is True


class TestRailPins:
    """Load-bearing pins for the remaining build rails (the flood
    pins above cover the bucket cap and the pair budget): each rail
    is forced to bind with a monkeypatched bound, so deleting the
    rail's check fails the pin instead of leaving it vacuously
    green."""

    @requires_ts("c")
    def test_index_function_cap_binds(self, monkeypatch):
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_INDEX_FUNCTIONS", 3)
        sources = {"a.c": "".join(
            _clone_fn(f"copy_{i}") for i in range(4)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert index.stats["functions"] <= 3
        assert index.caps_hit is True

    @requires_ts("c")
    def test_family_count_cap_binds(self, monkeypatch):
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_CLONE_FAMILIES", 1)
        sources = {"a.c": (
            _clone_fn("alpha_a") + _clone_fn("alpha_b")
            + _unrelated_fn("beta_a") + _unrelated_fn("beta_b")
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert len(index.families) == 1
        assert index.stats["eligible_families"] == 2
        assert index.caps_hit is True

    @requires_ts("c")
    def test_family_member_cap_binds(self, monkeypatch):
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_CLONE_FAMILY_MEMBERS", 2)
        sources = {"a.c": "".join(
            _clone_fn(f"copy_{i}") for i in range(4)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert len(index.families[0]["members"]) == 2
        assert index.caps_hit is True


class TestDerivedCaps:
    """Caps derived from target scale: floors for small trees (the
    old fixed bounds), linear growth with scale, absolute ceilings
    as memory/CPU backstops — and the derived values recorded in the
    build stats so a degraded index is legible."""

    def test_function_cap_floor_derived_and_ceiling(self):
        from core.analysis import clone_index as ci

        assert ci._derive_index_function_cap(0) \
            == ci.MAX_INDEX_FUNCTIONS
        # Linear region: 512 chars per function.
        assert ci._derive_index_function_cap(512 * 50_000) == 50_000
        # Kernel-scale char counts clamp at the ceiling.
        assert ci._derive_index_function_cap(10**12) \
            == ci.MAX_INDEX_FUNCTIONS_CEILING

    def test_verify_pair_cap_floor_derived_and_ceiling(self):
        from core.analysis import clone_index as ci

        assert ci._derive_verify_pair_cap(10_000) \
            == ci.MAX_VERIFY_PAIRS
        assert ci._derive_verify_pair_cap(100_000) == 50_000
        assert ci._derive_verify_pair_cap(10**9) \
            == ci.MAX_VERIFY_PAIRS_CEILING

    def test_family_cap_floor_derived_and_ceiling(self):
        from core.analysis import clone_index as ci

        assert ci._derive_family_cap(10_000) == ci.MAX_CLONE_FAMILIES
        # The kernel-audit scale that motivated the derivation.
        assert ci._derive_family_cap(144_371) == 1_443
        assert ci._derive_family_cap(10**9) \
            == ci.MAX_CLONE_FAMILIES_CEILING

    def test_derive_constants_read_at_call_time(self, monkeypatch):
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_INDEX_FUNCTIONS", 2)
        monkeypatch.setattr(ci, "MAX_INDEX_FUNCTIONS_CEILING", 3)
        assert ci._derive_index_function_cap(0) == 2
        assert ci._derive_index_function_cap(10**9) == 3

    @requires_ts("c")
    def test_scale_raises_function_cap_above_floor(self, monkeypatch):
        # Below the derived cap: at scale the derivation admits
        # functions the bare floor (cf. test_index_function_cap_binds)
        # would have dropped.
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_INDEX_FUNCTIONS", 3)
        monkeypatch.setattr(ci, "_INDEX_CHARS_PER_FUNCTION", 1)
        sources = {"a.c": "".join(
            _clone_fn(f"copy_{i}") for i in range(4)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert index.stats["functions"] == 4
        assert index.stats["function_cap"] > 3
        assert index.caps_hit is False

    @requires_ts("c")
    def test_function_ceiling_still_binds_with_marker(
        self, monkeypatch,
    ):
        # At the ceiling: truncation happens and stays marked.
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_INDEX_FUNCTIONS", 3)
        monkeypatch.setattr(ci, "_INDEX_CHARS_PER_FUNCTION", 1)
        monkeypatch.setattr(ci, "MAX_INDEX_FUNCTIONS_CEILING", 3)
        sources = {"a.c": "".join(
            _clone_fn(f"copy_{i}") for i in range(4)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert index.stats["functions"] <= 3
        assert index.stats["function_cap"] == 3
        assert index.caps_hit is True

    @requires_ts("c")
    def test_scale_raises_family_cap_above_floor(self, monkeypatch):
        # Same tree as test_family_count_cap_binds: with the
        # derivation engaged, the second family survives the floor.
        from core.analysis import clone_index as ci

        monkeypatch.setattr(ci, "MAX_CLONE_FAMILIES", 1)
        monkeypatch.setattr(ci, "_FUNCTIONS_PER_CLONE_FAMILY", 1)
        sources = {"a.c": (
            _clone_fn("alpha_a") + _clone_fn("alpha_b")
            + _unrelated_fn("beta_a") + _unrelated_fn("beta_b")
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        assert len(index.families) == 2
        assert index.stats["family_cap"] == 4
        assert index.caps_hit is False

    @requires_ts("c")
    def test_stats_record_derived_caps(self):
        sources = {"a.c": _clone_fn("a") + _clone_fn("b")}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None
        from core.analysis import clone_index as ci

        assert index.stats["function_cap"] == ci.MAX_INDEX_FUNCTIONS
        assert index.stats["verify_pair_cap"] == ci.MAX_VERIFY_PAIRS
        assert index.stats["family_cap"] == ci.MAX_CLONE_FAMILIES


class TestTargetedEviction:
    """Candidate admission is bucket-granular seeded-random: with
    first-come admission in file order, decoy clone clusters in
    early-sorting files exhausted the pair budget before a
    late-sorting victim's bucket was reached — 0/N survival. The
    randomized order gives the victim an unchoosable admission slot."""

    @requires_ts("c")
    def test_victim_pair_survives_decoy_budget_exhaustion(
        self, monkeypatch,
    ):
        from core.analysis import clone_index as ci

        # 10 decoy clusters x 12 clones = 660 unique pairs, budget
        # 500: first-come admission in sorted-file order never
        # reaches the zz victim (the revert-probe direction, 0/20).
        # Randomized bucket order admits it with p ~ 0.5 per seed;
        # >= 1 hit over 20 seeds (miss probability ~3e-7).
        monkeypatch.setattr(ci, "MAX_VERIFY_PAIRS", 500)
        sources = {}
        for c in range(10):
            sources[f"aa_decoys_{c}.c"] = "".join(
                _clone_fn(f"decoy{c}_n{i}") for i in range(12)
            )
        sources["zz_victim.c"] = (
            _unrelated_fn("check_pkt")
            + _unrelated_fn("check_pkt_v2")
        )
        hits = 0
        for i in range(20):
            index = _build_clone_index(
                sources, seed=f"evict-{i}".encode(),
            )
            assert index is not None
            assert index.stats["verified_pairs"] <= 500
            for fam in index.families:
                names = {m["function"] for m in fam["members"]}
                if {"check_pkt", "check_pkt_v2"} <= names:
                    hits += 1
                    break
        assert hits >= 1, hits


class TestCache:
    @requires_ts("c")
    def test_cache_roundtrip_and_fingerprint_invalidation(
        self, tmp_path,
    ):
        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
        )}
        first = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert first is not None
        assert (tmp_path / CLONE_INDEX_FILENAME).is_file()
        again = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert again is not None
        assert again.to_dict()["families"] == \
            first.to_dict()["families"]
        # Edited source: the fingerprint differs, the cache must not
        # serve the stale families.
        edited = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
            + _clone_fn("copy_c")
        )}
        rebuilt = load_or_build_clone_index(edited, out_dir=tmp_path)
        assert rebuilt is not None
        assert len(rebuilt.families[0]["members"]) == 3

    @requires_ts("c")
    def test_version_mismatch_never_serves_stale_index(
        self, tmp_path,
    ):
        import json

        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
        )}
        first = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert first is not None
        path = tmp_path / CLONE_INDEX_FILENAME
        raw = json.loads(path.read_text())
        raw["version"] = CLONE_INDEX_VERSION + 1
        # Plant a poisoned family so serving the stale cache is
        # detectable, not just plausible.
        raw["families"] = [{"key": "stale", "members": [
            {"file": "x.c", "function": "stale_fn", "line": 1},
        ]}]
        path.write_text(json.dumps(raw))
        reloaded = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert reloaded is not None
        assert all(
            f["key"] != "stale" for f in reloaded.families
        )

    def test_fingerprint_orders_and_contents(self):
        a = source_fingerprint({"a.c": "x", "b.c": "y"})
        b = source_fingerprint({"b.c": "y", "a.c": "x"})
        c = source_fingerprint({"a.c": "x", "b.c": "z"})
        assert a == b
        assert a != c

    @requires_ts("c")
    def test_cache_read_bound_two_directions(
        self, tmp_path, monkeypatch,
    ):
        """_MAX_CACHE_BYTES from both sides: a cache file within the
        bound is read and served; one over the bound is refused
        before any read and the index is rebuilt from source."""
        import json

        from core.analysis import clone_index as ci

        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
        )}
        first = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert first is not None
        path = tmp_path / CLONE_INDEX_FILENAME
        # Plant a sentinel key (fingerprint/version untouched) so a
        # served reload is detectable, not just plausible.
        raw = json.loads(path.read_text())
        raw["families"][0]["key"] = "planted:sentinel"
        path.write_text(json.dumps(raw))
        size = path.stat().st_size

        # In bound (== the bound): reload serves the cache.
        monkeypatch.setattr(ci, "_MAX_CACHE_BYTES", size)
        served = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert served is not None
        assert any(
            f["key"] == "planted:sentinel" for f in served.families
        )

        # Over bound (one byte under the file size): the read is
        # refused and the sentinel never surfaces — the index is
        # rebuilt from source instead.
        monkeypatch.setattr(ci, "_MAX_CACHE_BYTES", size - 1)
        rebuilt = load_or_build_clone_index(sources, out_dir=tmp_path)
        assert rebuilt is not None
        assert all(
            f["key"] != "planted:sentinel" for f in rebuilt.families
        )


class TestResolverLayer:
    @requires_ts("c")
    def test_l9_groups_join_and_never_claim(self):
        from core.analysis.peer_groups import resolve_peer_groups
        from core.audit.consistency_dimensions import function_spans

        sources = {"a.c": (
            _clone_fn("copy_a") + _clone_fn("copy_b")
            + _clone_fn("copy_c")
        )}
        index = _build_clone_index(sources, seed=b"t")
        functions = [
            {"name": name, "file": path, "line": line}
            for path, name, line, _body in function_spans(sources)
        ]

        class _Table:
            function = "dispatch"
            file = "a.c"
            handlers = {"a": "copy_a", "b": "copy_b", "c": "copy_c"}

        groups = resolve_peer_groups(
            functions,
            dispatch_tables=[_Table()],
            clone_index=index,
        )
        types = [
            g.sibling_type if isinstance(g.sibling_type, str)
            else g.sibling_type.value
            for g in groups
        ]
        # Independent: the exclusive dispatch layer still claims its
        # group; the clone family rides beside it.
        assert "dispatch_site" in types
        assert GROUP_TYPE_CLONE_FAMILY in types
        l9 = next(
            g for g in groups
            if g.sibling_type == GROUP_TYPE_CLONE_FAMILY
        )
        assert "lower confidence" in l9.shared_context

    def test_clone_family_never_votes_in_interface_dimension(self):
        from core.audit.consistency_dimensions import (
            _INTERFACE_GROUP_TYPES,
        )
        assert GROUP_TYPE_CLONE_FAMILY not in _INTERFACE_GROUP_TYPES

    @requires_ts("c")
    def test_caps_note_propagates_to_resolver_notes(self):
        from core.analysis.peer_groups import resolve_peer_groups
        from core.audit.consistency_dimensions import function_spans

        n = 90
        sources = {"flood.c": "".join(
            _clone_fn(f"copy_{i:03d}") for i in range(n)
        )}
        index = _build_clone_index(sources, seed=b"t")
        assert index is not None and index.caps_hit
        functions = [
            {"name": name, "file": path, "line": line}
            for path, name, line, _body in function_spans(sources)
        ]
        notes: list[str] = []
        resolve_peer_groups(
            functions, clone_index=index, notes=notes,
        )
        assert any("absence of a clone match" in n for n in notes)
