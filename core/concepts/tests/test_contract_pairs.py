"""Tests for contract pair detection."""

from __future__ import annotations

import time

from core.concepts import contract_pairs
from core.concepts.contract_pairs import (
    ContractKind,
    _split_name,
    discover_project_verbs,
)


def _func(name: str, file: str = "mod.c", line: int = 1) -> dict:
    return {"name": name, "file": file, "line": line}


# ── Verb extraction ──────────────────────────────────────────────────


class TestSplitName:
    """Verify underscore/camelCase/PascalCase splitting."""

    def test_underscore(self):
        assert _split_name("af_alg_count_tsgl") == ["af", "alg", "count", "tsgl"]

    def test_camel(self):
        assert _split_name("createWidget") == ["create", "widget"]

    def test_pascal(self):
        assert _split_name("DestroyWidget") == ["destroy", "widget"]

    def test_mixed_camel_upper(self):
        assert _split_name("getHTTPResponse") == ["get", "http", "response"]

    def test_leading_underscores(self):
        assert _split_name("__init__") == ["init"]

    def test_single_word(self):
        assert _split_name("free") == ["free"]

    def test_empty(self):
        assert _split_name("") == []


class TestDiscoverProjectVerbs:
    """Verb pair mining from function naming conventions."""

    def test_anchored_discovery(self):
        """kfree co-occurs with known alloc across 2+ nouns."""
        funcs = [
            _func("alloc_skb"), _func("kfree_skb"),
            _func("alloc_msg"), _func("kfree_msg"),
            _func("alloc_sock"), _func("kfree_sock"),
        ]
        discovered = discover_project_verbs(funcs)
        found_kfree = any(
            "kfree" in cons for _, cons, _ in discovered
        )
        assert found_kfree

    def test_unanchored_discovery(self):
        """begin/end co-occur across 2+ nouns → DISCOVERED kind."""
        funcs = [
            _func("begin_transaction"), _func("end_transaction"),
            _func("begin_session"), _func("end_session"),
        ]
        discovered = discover_project_verbs(funcs)
        found = any(
            k == ContractKind.DISCOVERED for _, _, k in discovered
        )
        assert found

    def test_prefix_filter_rejects_module_names(self):
        """Words appearing as first word in >10 functions are prefixes."""
        funcs = [_func(f"mod_{op}") for op in [
            "init", "exit", "bind", "release", "sendmsg",
            "recvmsg", "accept", "connect", "listen", "close",
            "poll", "ioctl",
        ]]
        discovered = discover_project_verbs(funcs)
        mod_verbs = [
            d for d in discovered
            if "mod" in d[0] or "mod" in d[1]
        ]
        assert mod_verbs == []

    def test_insufficient_evidence(self):
        """Single noun sharing is not enough (min_nouns=2)."""
        funcs = [
            _func("begin_work"), _func("end_work"),
        ]
        discovered = discover_project_verbs(funcs)
        assert discovered == []

    def test_empty_input(self):
        assert discover_project_verbs([]) == []

    def test_anchored_inherits_kind(self):
        """Discovered verb inherits contract kind from its anchor."""
        funcs = [
            _func("alloc_buf"), _func("release_buf"),
            _func("alloc_conn"), _func("release_conn"),
        ]
        discovered = discover_project_verbs(funcs)
        release_entries = [
            (p, c, k) for p, c, k in discovered
            if "release" in c or "release" in p
        ]
        if release_entries:
            _, _, kind = release_entries[0]
            assert kind != ContractKind.DISCOVERED

    def test_anchored_pair_has_both_sides_populated(self):
        # A pair spec with an empty side is dead downstream: consumers
        # cross producer_verbs x consumer_verbs, so the anchor verb
        # must be synthesised into the discovered verb's counterpart
        # side.
        funcs = [
            _func("alloc_skb"), _func("kfree_skb"),
            _func("alloc_sock"), _func("kfree_sock"),
        ]
        discovered = discover_project_verbs(funcs)
        entries = [
            (p, c, k) for p, c, k in discovered if "kfree" in c
        ]
        assert entries
        for producers, consumers, kind in entries:
            assert producers and consumers
            assert "alloc" in producers
            assert kind == ContractKind.ALLOC_FREE

    def test_anchored_discovery_as_producer_side(self):
        funcs = [
            _func("mk_widget"), _func("free_widget"),
            _func("mk_gadget"), _func("free_gadget"),
        ]
        discovered = discover_project_verbs(funcs)
        entries = [
            (p, c, k) for p, c, k in discovered if "mk" in p
        ]
        assert entries
        for producers, consumers, _ in entries:
            assert "free" in consumers

    def test_anchored_accumulates_every_anchor(self):
        # kfree co-occurs with alloc on two nouns and with create on
        # two others: both anchors must bind, not just the first.
        funcs = [
            _func("alloc_skb"), _func("kfree_skb"),
            _func("alloc_sock"), _func("kfree_sock"),
            _func("create_conn"), _func("kfree_conn"),
            _func("create_pool"), _func("kfree_pool"),
        ] + [
            # Filler with distinct first words: keeps kfree's share of
            # the inventory under the module-prefix fraction.
            _func(f"use{i}_thing{i}") for i in range(24)
        ]
        discovered = discover_project_verbs(funcs)
        anchors: set[str] = set()
        for producers, consumers, _ in discovered:
            if "kfree" in consumers:
                anchors |= set(producers)
        assert {"alloc", "create"} <= anchors

    def test_prefix_threshold_scales_with_inventory_size(self):
        # The module-prefix threshold is a fraction of the inventory.
        # In a 120-function inventory a verb leading 15 functions is
        # 12.5% — a real verb family, not a module prefix — while a
        # word leading 40 (33%) is a prefix. A fixed absolute ceiling
        # (an earlier 10) rejected the verb family too.
        funcs = (
            [_func(f"alloc_widget{i}") for i in range(15)]
            + [_func(f"kfree_widget{i}") for i in range(15)]
            + [_func(f"mod_operation{i}") for i in range(40)]
            + [_func(f"use{i}_thing{i}") for i in range(50)]
        )
        discovered = discover_project_verbs(funcs)
        assert any(
            "alloc" in p and "kfree" in c for p, c, _ in discovered
        )
        assert not any(
            "mod" in p or "mod" in c for p, c, _ in discovered
        )

    def test_verb_blowup_is_capped(self):
        """Thousands of distinct verbs on ONE noun stay bounded.

        Without the per-noun cap this enumerated C(5000, 2) = 12.5M
        candidate pairs; the capped path sorts once and enumerates at
        most C(_MAX_VERBS_PER_NOUN, 2) pairs for the noun.
        """
        funcs = [_func(f"v{i}_data") for i in range(5000)]
        started = time.monotonic()
        discovered = discover_project_verbs(funcs)
        elapsed = time.monotonic() - started
        # No verb pair spans two nouns, so nothing is discovered —
        # and the enumeration must finish without the quadratic pump
        # (generous margin for slow CI machines).
        assert discovered == []
        assert elapsed < 5.0

    def test_cap_keeps_most_frequent_verbs(self, monkeypatch):
        """Overflow sheds one-off junk verbs, not evidenced pairs."""
        monkeypatch.setattr(contract_pairs, "_MAX_VERBS_PER_NOUN", 4)
        funcs = [
            _func("begin_transaction"), _func("end_transaction"),
            _func("begin_session"), _func("end_session"),
        ] + [_func(f"zz{i}_transaction") for i in range(20)]
        discovered = discover_project_verbs(funcs)
        assert any(
            kind == ContractKind.DISCOVERED for _, _, kind in discovered
        )


# ── Call-graph enrichment ───────────────────────────────────────────
