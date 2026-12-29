"""ptr_lifecycle channel tests (five-channel programme §3).

Fixture pairs, CVE-anchored (CVE-2023-0215 BIO_new_NDEF shape for the
leg-B stale alias; the quic peeloff shape for leg-A parity), asserting
full receipts on the deviant form and the exact enumerated reason
string on the twin — the consistency test discipline. Hermetic: no
subprocesses, no LLM.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from core.audit import ptr_lifecycle as pl
from core.audit.field_census import TIER_REGEX, build_field_census
from core.audit.ptr_lifecycle import (
    DETECTION_VARIANT_SUFFIX,
    PTR_LIFECYCLE_CWES,
    RULE_STALE_ALIAS,
    detect_field_parity_deviations,
    is_detection_rule_id,
    is_ptr_lifecycle_hypothesis,
    ptr_lifecycle_applicable,
    run_ptr_lifecycle_check,
    run_ptr_lifecycle_prepass,
)


def _ts_available() -> bool:
    from core.audit.callsite_consistency import _parse_source_cached
    tree, _ = _parse_source_cached("probe.c", "int f(void) { return 0; }")
    return tree is not None


requires_ts = pytest.mark.skipif(
    not _ts_available(), reason="tree-sitter C grammar unavailable",
)


def _cpp_available() -> bool:
    from core.audit.callsite_consistency import _parse_source_cached
    tree, _ = _parse_source_cached("probe.cpp", "void f() {}")
    return tree is not None


requires_cpp = pytest.mark.skipif(
    not _cpp_available(), reason="tree-sitter C++ grammar unavailable",
)


class _Vocab:
    """Learned-vocabulary stand-in (DomainVocabulary duck type)."""

    def __init__(self, deallocators=(), refcount_puts=()):
        self.deallocators = frozenset(deallocators)
        self.refcount_puts = frozenset(refcount_puts)


# CVE-2023-0215 anchor: BIO_new_NDEF leaves a cached alias dangling
# after the failure-path free; the accessor still returns it.
BIO_SHAPE = """
int ndef_setup(struct ctx *c, struct bio *b) {
    c->cached = b->pool;
    if (init_failed(b)) {
        BIO_free(b);
        return 0;
    }
    return 1;
}
struct pool *ctx_pool(struct ctx *h) {
    return h->cached;
}
"""

BIO_CROSS_FUNCTION_ONLY = BIO_SHAPE
BIO_SHAPE = BIO_SHAPE.replace(
    "        BIO_free(b);\n",
    "        BIO_free(b);\n        consume(c->cached);\n",
)

BIO_TWIN = BIO_SHAPE.replace(
    "        BIO_free(b);\n",
    "        BIO_free(b);\n        c->cached = NULL;\n",
)

PEELOFF = """
void peel_off(struct ch *obj, struct ch *tmp) {
    obj->engine = tmp->engine;
    obj->mux = tmp->mux;
    obj->tls = tmp->tls;
}
void ch_init(struct ch *obj, struct prt *p) {
    obj->port = p;
}
struct prt *ch_get_port(struct ch *c) {
    return c->port;
}
"""

PEELOFF_TWIN = PEELOFF.replace(
    "    obj->tls = tmp->tls;\n",
    "    obj->tls = tmp->tls;\n    obj->port = tmp->port;\n",
)

# Field-precision binding: the event argument is a member expression,
# so only aliases of THAT field are staled by it.
FIELD_EVENT_SHAPE = """
int detach(struct ctx *d, struct conn *c) {
    d->cached = c->other;
    free(c->scratch);
    return 0;
}
struct buf *get_cached(struct ctx *d) {
    return d->cached;
}
"""

FIELD_EVENT_SHAPE = FIELD_EVENT_SHAPE.replace(
    "    return 0;", "    consume(d->cached);\n    return 0;",
)
FIELD_EVENT_TWIN = FIELD_EVENT_SHAPE.replace("c->other", "c->scratch")

RCU_SHAPE = """
void reclaim(struct s *o) {
    struct n *p = rcu_dereference(o->node);
    kfree_rcu(o, rcu);
    consume(p);
}
"""

HYP = "stale pointer: the cached alias outlives the freed owner"


class TestClassifier:
    @pytest.mark.parametrize("text", [
        "stale pointer left in the cached field",
        "dangling reference: obj->port outlives the engine swap",
        "freed object is still read through the accessor later",
        "sibling fields re-targeted but port not reassigned "
        "(other field)",
        "the peel-off leaves the old referent reachable",
    ])
    def test_accepts(self, text):
        assert is_ptr_lifecycle_hypothesis(text)

    @pytest.mark.parametrize("text", [
        "",
        "use-after-free of `conn` in handler",          # CWE-416 chain
        "unchecked memcpy overflow",                     # bounds family
        "9/10 callers check do_auth()'s return",         # consistency
        "callback invoked while holding the lock",       # lock_region
    ])
    def test_rejects(self, text):
        assert not is_ptr_lifecycle_hypothesis(text)

    def test_cwe_membership(self):
        assert PTR_LIFECYCLE_CWES == {"CWE-825", "CWE-672", "CWE-416"}
        for cwe in ("CWE-825", "cwe-672", "416"):
            assert ptr_lifecycle_applicable(cwe)
        assert not ptr_lifecycle_applicable("CWE-415")

    def test_detection_rule_id(self):
        assert is_detection_rule_id(
            RULE_STALE_ALIAS + DETECTION_VARIANT_SUFFIX,
        )
        assert not is_detection_rule_id(RULE_STALE_ALIAS)
        assert not is_detection_rule_id("consistency:field-parity-majority")


@requires_ts
class TestLegBStaleAlias:
    def test_in_invocation_field_alias_confirms_with_four_receipts(self):
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": BIO_SHAPE},
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert res.outcome == "confirmed"
        assert res.rule_id == RULE_STALE_ALIAS  # learned vocab: registry
        assert res.cwe == "CWE-416"             # dark-verify carrier
        d = res.to_dict()
        # The four structural receipts.
        assert d["alias"]["assign_site"]["line"] == 3
        assert d["alias"]["name"] == "cached"
        assert d["event"]["verb"] == "BIO_free"
        assert d["event"]["vocab_source"] == "learned"
        assert d["invalidation_search"]["found"] is None
        # The receipt must describe the search that actually ran —
        # a claimed callee-depth scan that never executes would
        # overstate confidence in "alias live".
        assert "depth" not in d["invalidation_search"]
        assert d["invalidation_search"]["scope"] == \
            "event-function-field-writes-before-read"
        assert d["post_event_reads"][0]["function"] == "ndef_setup"
        assert d["owner"] == {"name": "b", "field": "pool"}

    @pytest.mark.parametrize("source", [
        BIO_CROSS_FUNCTION_ONLY,
        "void f(struct ctx *c, struct bio *b) {\n"
        "    free(b);\n"
        "    c->cached = b->pool;\n"
        "    consume(c->cached);\n}\n",
        "void f(struct ctx *c, struct ctx *other, struct bio *b) {\n"
        "    c->cached = b->pool;\n"
        "    free(b);\n"
        "    consume(other->cached);\n}\n",
    ], ids=["unbound-accessor", "future-assignment", "different-holder"])
    def test_field_occurrences_without_live_same_object_path_are_inconclusive(self, source):
        function = "ndef_setup" if source == BIO_CROSS_FUNCTION_ONLY else "f"
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", function, HYP,
            source_texts={"src/bio.c": source},
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert result.outcome == "inconclusive"
        assert result.owner is None
        assert result.post_event_reads == []
        census = build_field_census({"src/bio.c": source})
        observed = run_ptr_lifecycle_prepass(
            {"src/bio.c": source}, census=census,
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert not [m for m in observed["mechanical"]
                    if m["detector"] == "stale_alias_candidate"]
        assert observed["handoffs"] == []

    @pytest.mark.parametrize("value", [
        "extract_error(o->node)", "o->node != 0", "(unsigned long)o->node",
    ], ids=["call-transform", "comparison", "cast-transform"])
    def test_value_transform_does_not_create_pointer_identity(self, value):
        source = (
            "long f(struct s *o) {\n"
            f"    long error = {value};\n"
            "    free(o);\n"
            "    return error;\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == "inconclusive"
        assert "direct field-identity copy" in result.reason
        observed = run_ptr_lifecycle_prepass({"a.c": source})
        assert not [m for m in observed["mechanical"]
                    if m["detector"] == "stale_alias_candidate"]
        assert observed["handoffs"] == []

    @pytest.mark.parametrize("middle", [
        "p = live;",
        "struct n *p = live;",
        "mutate(&p);",
        "p++;",
    ], ids=["reassigned", "shadowed", "address-escape", "updated"])
    def test_local_alias_rebinding_is_inconclusive(self, middle):
        source = (
            "void f(struct s *o, struct n *live) {\n"
            "    struct n *p = o->node;\n"
            "    {\n"
            f"        {middle}\n"
            "        free(o);\n"
            "        consume(p);\n"
            "    }\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == "inconclusive"
        observed = run_ptr_lifecycle_prepass({"a.c": source})
        assert observed["handoffs"] == []
        assert not [m for m in observed["mechanical"]
                    if m["detector"] == "stale_alias_candidate"]

    def test_assignment_index_keeps_function_span_and_ambiguity(self):
        source = (
            "void f(struct s *o) {\n"
            "    struct n *p = o->node;\n"
            "    free(o);\n    consume(p);\n}\n"
            "void unrelated(struct s *o) {\n"
            "    struct n *p = extract(o->node);\n}\n"
        )
        syntax = pl._build_source_syntax_index(source, "a.c")
        assert syntax is not None
        assert syntax.local_assignments[(1, 5, "p")][:3] == (1, 2, True)
        assert syntax.local_assignments[(6, 8, "p")][:3] == (1, 7, False)
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == "confirmed"

    def test_direct_local_field_identity_remains_a_positive(self):
        source = (
            "void f(struct s *o) {\n"
            "    struct n *p = (o->node);\n"
            "    free(o);\n"
            "    consume(p);\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == "confirmed"
        assert result.alias is not None
        assert result.alias["name"] == "p"
        assert result.post_event_reads[0]["line"] == 4

    @requires_cpp
    @pytest.mark.parametrize("same_invocation", [False, True])
    def test_overload_donor_read_cannot_replace_event_span(self, same_invocation):
        use = "    consume(c->cached);\n" if same_invocation else ""
        source = (
            "void f(struct ctx *c, struct bio *b) {\n"
            "    c->cached = b->pool;\n"
            "    free(b);\n"
            + use + "}\n"
            "void f(struct ctx *c, int unused) {\n"
            "    consume(c->cached);\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.cpp", "f", HYP,
            source_texts={"a.cpp": source},
        )
        if same_invocation:
            assert result.outcome == "confirmed"
            assert result.post_event_reads[0]["line"] == 4
        else:
            assert result.outcome == "inconclusive"
            observed = run_ptr_lifecycle_prepass({"a.cpp": source})
            assert observed["handoffs"] == []
            assert not [m for m in observed["mechanical"]
                        if m["detector"] == "stale_alias_candidate"]

    @pytest.mark.parametrize("middle", [
        "c = other;",
        "struct ctx *c = other;",
        "mutate(&c);",
        "b = replacement;",
    ], ids=["holder-reassigned", "holder-shadowed", "holder-escape", "source-reassigned"])
    def test_field_alias_name_rebinding_remains_unknown(self, middle):
        source = (
            "void f(struct ctx *c, struct ctx *other, struct bio *b, struct bio *replacement) {\n"
            "    c->cached = b->pool;\n"
            "    {\n"
            f"        {middle}\n"
            "        free(b);\n"
            "        consume(c->cached);\n"
            "    }\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == "inconclusive"
        observed = run_ptr_lifecycle_prepass({"a.c": source})
        assert observed["handoffs"] == []
        assert not [m for m in observed["mechanical"]
                    if m["detector"] == "stale_alias_candidate"]

    @pytest.mark.parametrize("source, expected_handoffs", [
        (BIO_CROSS_FUNCTION_ONLY, 0), (BIO_SHAPE, 1),
    ], ids=["unbound-accessor", "same-invocation-positive"])
    def test_warm_census_does_not_replay_alias_adjudication(
        self, tmp_path, monkeypatch, source, expected_handoffs,
    ):
        from core.audit import field_census as fc
        out = tmp_path / "out"
        out.mkdir()
        texts = {"src/bio.c": source}
        cold = fc.build_field_census_cached(texts, out_dir=out)
        assert (out / "prep-cache" / "field-census-cache.json").is_file()
        calls = []
        real = fc.build_field_census

        def observe(*args, **kwargs):
            calls.append(True)
            return real(*args, **kwargs)

        monkeypatch.setattr(fc, "build_field_census", observe)
        warm = fc.build_field_census_cached(texts, out_dir=out)
        assert calls == []
        assert warm.to_full_dict() == cold.to_full_dict()
        rows = [run_ptr_lifecycle_prepass(
            texts, census=census, domain_vocab=_Vocab(deallocators={"BIO_free"}),
        ) for census in (cold, warm)]
        assert rows[0]["mechanical"] == rows[1]["mechanical"]
        assert rows[0]["handoffs"] == rows[1]["handoffs"]
        assert len(rows[1]["handoffs"]) == expected_handoffs
        if not expected_handoffs:
            assert rows[1]["telemetry"]["dimensions"]["stale-alias"]["inconclusive"] >= 1

    @pytest.mark.parametrize("value", ["live", "NULL"])
    @pytest.mark.parametrize("read_first", [False, True])
    def test_field_value_write_boundary_preserves_only_prior_reads(self, value, read_first):
        read = "    consume(c->cached);\n"
        write = f"    c->cached = {value};\n"
        source = (
            "void f(struct ctx *c, struct bio *b, struct node *live) {\n"
            "    c->cached = b->pool;\n"
            "    free(b);\n"
            + (read + write if read_first else write + read) + "}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        if read_first:
            assert result.outcome == "confirmed"
            assert result.post_event_reads[0]["line"] == 4
        else:
            assert result.outcome == "inconclusive"
            observed = run_ptr_lifecycle_prepass({"a.c": source})
            assert observed["handoffs"] == []
            assert not [m for m in observed["mechanical"]
                        if m["detector"] == "stale_alias_candidate"]

    def test_unrelated_null_write_cannot_refute_observed_alias_read(self):
        source = (
            "void f(struct ctx *c, struct bio *b) {\n"
            "    c->cached = b->pool;\n"
            "    free(b);\n"
            "    consume(c->cached);\n}\n"
            "void unrelated(struct ctx *c) {\n"
            "    c->cached = NULL;\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == "confirmed"
        assert result.post_event_reads[0]["line"] == 4

    def test_null_write_before_field_read_is_inconclusive(self):
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": BIO_TWIN},
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert res.outcome == "inconclusive"
        assert "overwritten field values" in res.reason
        assert res.post_event_reads == []

    def test_field_event_does_not_stale_other_field_aliases(self):
        # free(c->scratch) releases ONE field's referent; the alias
        # taken from c->other still points at a live object — a
        # confirmed verdict here is a false UAF on a live pointer.
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/conn.c", "detach", HYP,
            source_texts={"src/conn.c": FIELD_EVENT_SHAPE},
        )
        assert res.outcome != "confirmed"

    def test_field_event_on_the_aliased_field_still_confirms(self):
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/conn.c", "detach", HYP,
            source_texts={"src/conn.c": FIELD_EVENT_TWIN},
        )
        assert res.outcome == "confirmed"
        assert "c->scratch" in res.reason
        assert res.to_dict()["owner"] == {"name": "c", "field": "scratch"}

    def test_naming_only_event_verb_is_detection_variant(self):
        # Vocab-policy: with no learned inputs, the target-specific
        # BIO_free binds only through the *_free naming stem — the
        # confirmation degrades to the -naming detection rule-id
        # (proves no hidden hardcoded project vocabulary).
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": BIO_SHAPE},
            domain_vocab=None,
        )
        assert res.outcome == "confirmed"
        assert res.rule_id == RULE_STALE_ALIAS + DETECTION_VARIANT_SUFFIX
        assert res.to_dict()["event"]["vocab_source"] == "naming"

    def test_seed_deallocator_is_registry_grade(self):
        src = BIO_SHAPE.replace("BIO_free", "free")
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": src},
        )
        assert res.outcome == "confirmed"
        assert res.rule_id == RULE_STALE_ALIAS
        assert res.to_dict()["event"]["vocab_source"] == "seed"

    def test_kfree_rcu_on_rcu_alias_refutes(self):
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/r.c", "reclaim",
            "dangling pointer p read after the free",
            source_texts={"src/r.c": RCU_SHAPE},
        )
        assert res.outcome == "refuted"
        assert "rcu-safe deferred free" in res.reason

    def test_no_bound_field_read_remains_inconclusive(self):
        src = (
            "void f(struct ctx *c, struct bio *b) {\n"
            "    c->cached = b->pool;\n"
            "    free(b);\n"
            "}\n"
        )
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": src},
        )
        assert res.outcome == "inconclusive"
        assert res.reason.startswith(pl.REASON_HYPOTHESIS_UNBINDABLE)
        assert "no same-holder post-event read" in res.reason
        observed = run_ptr_lifecycle_prepass({"a.c": src})
        assert observed["handoffs"] == []
        assert observed["mechanical"] == []
        counts = observed["telemetry"]["dimensions"]["stale-alias"]
        assert counts["inconclusive"] >= 1
        assert counts.get("refuted", 0) == 0

    def test_local_alias_escape_is_ownership_inconclusive(self):
        src = (
            "void f(struct s *o) {\n"
            "    struct n *p = o->node;\n"
            "    hand_off(p);\n"
            "    free(o);\n"
            "    consume(p);\n"
            "}\n"
        )
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f",
            "stale pointer p outlives o",
            source_texts={"a.c": src},
        )
        assert res.outcome == "inconclusive"
        assert res.reason.startswith(pl.REASON_ALIAS_ESCAPES)

    def test_event_vocab_unbound(self):
        src = (
            "void f(struct s *o) {\n"
            "    struct n *p = o->node;\n"
            "    consume(p);\n"
            "}\n"
        )
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": src},
        )
        assert res.outcome == "inconclusive"
        assert res.reason.startswith(pl.REASON_EVENT_VOCAB_UNBOUND)

    def test_language_unsupported(self):
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.py", "f", HYP,
            source_texts={"a.py": "x = 1\n"},
        )
        assert res.outcome == "inconclusive"
        assert res.reason.startswith(pl.REASON_LANGUAGE_UNSUPPORTED)

    def test_degraded_census_never_confirms(self):
        census = build_field_census({"src/bio.c": BIO_SHAPE})
        census.tier = TIER_REGEX
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": BIO_SHAPE},
            census=census,
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert res.outcome == "inconclusive"
        assert res.reason.startswith(pl.REASON_CENSUS_INCOMPLETE)

    def test_reachability_escalator_rides_confirmation(self):
        from core.audit.fail_open_roles import RoleContext
        ctx = RoleContext(context_map={"entry_points": [
            {"function": "ndef_setup", "file": "src/bio.c"},
        ]})
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": BIO_SHAPE},
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
            context=ctx,
        )
        assert res.outcome == "confirmed"
        assert res.reachability["status"] == "entry_reachable"


@requires_ts
class TestCapturedFieldIdentity:
    @pytest.mark.parametrize("local", [False, True], ids=["field", "local"])
    @pytest.mark.parametrize("replaces_source", [False, True], ids=["other-field", "source-field"])
    def test_containing_assignment_cannot_replace_the_captured_value(
        self, local, replaces_source,
    ):
        declaration = "    struct node *saved;\n" if local else ""
        destination = "pool" if replaces_source else "other"
        capture = "saved" if local else "c->cached"
        source = (
            "void f(struct ctx *c, struct bio *b, struct node *replacement) {\n"
            + declaration
            + f"    b->{destination} =\n"
            + f"        ({capture} = b->pool, replacement);\n"
            + "    free(b->pool);\n"
            + f"    consume({capture});\n}}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == ("inconclusive" if replaces_source else "confirmed")
        if replaces_source:
            observed = run_ptr_lifecycle_prepass({"a.c": source})
            assert observed["handoffs"] == []
            assert not [m for m in observed["mechanical"]
                        if m["detector"] == "stale_alias_candidate"]

    @pytest.mark.parametrize("local", [False, True], ids=["field", "local"])
    @pytest.mark.parametrize("timing", [
        "unchanged", "before-capture", "after-capture", "conditional",
        "null", "same-event-line", "after-event",
    ])
    def test_release_uses_the_captured_source_value(self, local, timing):
        before = "    b->pool = replacement;\n" if timing == "before-capture" else ""
        middle = {
            "after-capture": "    b->pool = replacement;\n",
            "conditional": "    if (flag) b->pool = replacement;\n",
            "null": "    b->pool = NULL;\n",
        }.get(timing, "")
        release = ("    b->pool = replacement; free(b->pool);\n"
                   if timing == "same-event-line" else "    free(b->pool);\n")
        after = "    b->pool = replacement;\n" if timing == "after-event" else ""
        capture = ("    struct node *saved = b->pool;\n" if local
                   else "    c->cached = b->pool;\n")
        read = "    consume(saved);\n" if local else "    consume(c->cached);\n"
        source = (
            "void f(struct ctx *c, struct bio *b, struct node *replacement, int flag) {\n"
            + before + capture + middle + release + after + read + "}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        stable = timing in {"unchanged", "before-capture", "after-event"}
        assert result.outcome == ("confirmed" if stable else "inconclusive")
        if not stable:
            observed = run_ptr_lifecycle_prepass({"a.c": source})
            assert observed["handoffs"] == []
            assert not [m for m in observed["mechanical"]
                        if m["detector"] == "stale_alias_candidate"]

    @pytest.mark.parametrize("value, identity", [
        ("b->pool", True),
        ("((b->pool))", True),
        ("&b->pool", False),
        ("(void *)b->pool", False),
    ], ids=["direct", "parenthesized", "address-of", "cast"])
    def test_field_capture_requires_a_direct_value_copy(self, value, identity):
        source = (
            "void f(struct ctx *c, struct bio *b) {\n"
            f"    c->cached = {value};\n"
            "    free(b->pool);\n"
            "    consume(c->cached);\n}\n"
        )
        result = run_ptr_lifecycle_check(
            Path("/nonexistent"), "a.c", "f", HYP,
            source_texts={"a.c": source},
        )
        assert result.outcome == ("confirmed" if identity else "inconclusive")
        if not identity:
            observed = run_ptr_lifecycle_prepass({"a.c": source})
            assert observed["handoffs"] == []
            assert not [m for m in observed["mechanical"]
                        if m["detector"] == "stale_alias_candidate"]


@requires_ts
class TestLegAFieldParity:
    def test_peeloff_shape_emits_consistency_namespace_receipt(self):
        census = build_field_census({"src/ch.c": PEELOFF})
        devs = detect_field_parity_deviations(census)
        assert len(devs) == 1
        dev = devs[0]
        assert dev.field == "port"
        assert dev.cluster_fields == ("engine", "mux", "tls")
        pe = dev.peer_evidence
        # The namespace split: parity is a majority statistic, so the
        # receipt lands under the consistency namespace by
        # construction — never a ptr_lifecycle rule-id.
        assert pe.rule_id == "consistency:field-parity-majority"
        assert not pe.registry_grade
        assert pe.contract_source == "majority"
        assert pe.n == 4 and pe.conforming == 3
        assert pe.deviant is not None

    def test_reassigned_twin_yields_no_deviation(self):
        census = build_field_census({"src/ch.c": PEELOFF_TWIN})
        assert detect_field_parity_deviations(census) == []

    def test_cluster_below_threshold_yields_nothing(self):
        two_field = PEELOFF.replace("    obj->tls = tmp->tls;\n", "")
        census = build_field_census({"src/ch.c": two_field})
        assert detect_field_parity_deviations(census) == []

    def test_parity_rule_id_is_detection_only_everywhere(self):
        from core.audit.evidence_grade import is_tool_evidence
        from core.audit.orchestrator import _is_detection_only
        rule = "consistency:field-parity-majority"
        # Alone it is a statistical prior, not tool evidence; inside
        # a composite it may ride along (existing consistency
        # machinery, zero edits to landed files).
        assert not is_tool_evidence(rule)
        assert is_tool_evidence(f"{rule}+ptr_lifecycle:stale-alias")
        assert _is_detection_only(rule)


class TestAggregationFirewall:
    def test_leg_a_plus_leg_b_are_two_namespaces(self):
        from core.audit.orchestrator import (
            _aggregate_channel_confirmations,
        )
        channels, mean = _aggregate_channel_confirmations([
            "consistency:field-parity-majority",
            "ptr_lifecycle:stale-alias" + DETECTION_VARIANT_SUFFIX,
        ])
        assert channels == []
        assert mean == 0.0

    def test_two_leg_a_receipts_do_not_self_corroborate(self):
        from core.audit.orchestrator import (
            _aggregate_channel_confirmations,
        )
        channels, _ = _aggregate_channel_confirmations([
            "consistency:field-parity-majority",
            "consistency:return-check-majority",
        ])
        assert channels == []

    def test_parity_solo_promotion_trips_the_alarm(self):
        from core.audit.promotion_alarm import _build_alarm_record
        record = _build_alarm_record(
            stage="test",
            file="src/ch.c",
            function="peel_off",
            verdict="finding",
            evidence_tool="consistency:field-parity-majority",
        )
        assert record is not None
        assert record["event"] == "promotion_without_tool_evidence"

    def test_registry_stale_alias_promotion_is_legitimate(self):
        from core.audit.promotion_alarm import _build_alarm_record
        assert _build_alarm_record(
            stage="test",
            file="src/bio.c",
            function="ndef_setup",
            verdict="finding",
            evidence_tool=RULE_STALE_ALIAS,
        ) is None


@requires_ts
class TestPrepass:
    def test_prepass_emits_leads_mechanical_and_handoffs(self):
        texts = {"src/bio.c": BIO_SHAPE, "src/ch.c": PEELOFF}
        out = run_ptr_lifecycle_prepass(
            texts, domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        detectors = {m["detector"] for m in out["mechanical"]}
        assert detectors == {
            "field_parity_deviation", "stale_alias_candidate",
        }
        parity = next(
            m for m in out["mechanical"]
            if m["detector"] == "field_parity_deviation"
        )
        assert parity["rule_id"] == "consistency:field-parity-majority"
        stale = next(
            m for m in out["mechanical"]
            if m["detector"] == "stale_alias_candidate"
        )
        assert stale["rule_id"] == RULE_STALE_ALIAS
        assert stale["cwe"] == "CWE-416"
        assert out["handoffs"] == [{
            "file": "src/bio.c",
            "function": "ndef_setup",
            "line": 5,
            "mechanism": out["handoffs"][0]["mechanism"],
        }]
        assert "stale alias" in out["handoffs"][0]["mechanism"]
        tel = out["telemetry"]
        assert tel["dimensions"]["field-parity"]["confirmed"] == 1
        assert tel["dimensions"]["stale-alias"]["confirmed"] == 1
        assert tel["census_tier"] == "tree_sitter"

    def test_degraded_census_emits_nothing_but_telemetry(self):
        census = build_field_census({"src/bio.c": BIO_SHAPE})
        census.tier = TIER_REGEX
        out = run_ptr_lifecycle_prepass(
            {"src/bio.c": BIO_SHAPE}, census=census,
        )
        assert out["mechanical"] == []
        assert out["handoffs"] == []
        assert out["telemetry"]["inconclusive_reasons"] == {
            pl.REASON_CENSUS_INCOMPLETE: 1,
        }


class TestSeedPolicy:
    def test_seed_set_stays_seed_sized(self):
        assert len(pl._SEED_DEALLOCATORS) <= 9


class TestOutOfSpanOffsetsClamped:
    """Production failure shape: an alias edge recorded OUTSIDE the
    adjudicated function's span produced a negative segment offset;
    past -len(segment) Python raised IndexError, which aborted the
    whole census/prepass block in the orchestrator (and took the
    lock_region prepass down with it)."""

    def _span(self, name="f", start=800, end=830):
        from types import SimpleNamespace
        return SimpleNamespace(name=name, start=start, end=end)

    def _edge(self, line):
        from core.audit.ptr_lifecycle import _AliasEdge
        return _AliasEdge(
            kind="local", name="alias", owner="obj",
            owner_field="ptr", file="a.c", line=line,
        )

    def test_edge_before_span_does_not_raise(self):
        from core.audit.ptr_lifecycle import _local_alias_escapes

        segment = ["int f(void)", "{", "    use(alias);", "}"]
        # edge.line=10 with span.start=800 → offset -789, far past
        # -len(segment): pre-fix IndexError. Post-fix the walk clamps
        # to the segment and may legitimately report an in-span
        # escape — the contract under test is "never raises, never
        # reads outside the span".
        result = _local_alias_escapes(
            self._edge(10), segment, self._span(), 820, set(),
        )
        # Deterministic: the clamped walk starts at offset 0 and finds
        # `use(alias)` at segment offset 2 → span line 802. The old
        # `result is None or ...` form passed vacuously on None.
        assert result is not None
        assert "line 802" in result

    def test_event_before_span_reads_nothing(self):
        from core.audit.ptr_lifecycle import _local_post_event_reads

        segment = ["int f(void)", "{", "    use(alias);", "}"]
        reads = _local_post_event_reads(
            self._edge(10), segment, self._span(), 10,
        )
        # Clamped to offset 0: scans the whole segment forward, never
        # wraps around from the tail.
        assert all(r["line"] >= 800 for r in reads)

    def test_in_span_escape_still_detected(self):
        from core.audit.ptr_lifecycle import _local_alias_escapes

        segment = [
            "int f(void)",
            "{",
            "    alias = obj->ptr;",
            "    hand_off(alias);",
            "    free(obj->ptr);",
            "}",
        ]
        result = _local_alias_escapes(
            self._edge(802), segment, self._span(start=800, end=805),
            804, set(),
        )
        assert result is not None
        assert "hand_off" in result


class TestCensusBlockIsolationWiring:
    """The orchestrator's census/prepass block must isolate channels
    (ptr_lifecycle crash ≠ lock_region outage) and degrade LOUDLY.
    Source-level wiring check, the TestReviewOneFunctionTimeoutPath
    pattern."""

    def test_channels_isolated_and_loud(self):
        from pathlib import Path

        import core.audit.orchestrator as orch_mod

        import re

        src = Path(orch_mod.__file__).read_text()
        idx = src.find("def _census_prepass")
        assert idx != -1, "per-channel isolation wrapper missing"
        window = src[idx:idx + 2500]
        assert "logger.warning" in window[:800]
        # Whitespace-insensitive: reformatting the call must not fail
        # the wiring check.
        assert re.search(r'_census_prepass\(\s*"ptr_lifecycle"', src)
        assert re.search(r'_census_prepass\(\s*"lock_region"', src)
        # The block-level swallow is loud too.
        assert (
            "lifecycle channel prepass block failed" in src
        )


# Source-field NULL write: the freed owner's SAME-NAMED field is
# nulled post-free (the idiomatic `obj->port = NULL;` hygiene line) —
# the alias on the OTHER holder still dangles.
BIO_SOURCE_NULL = """
int ndef_setup(struct ctx *c, struct bio *b) {
    c->cached = b->cached;
    if (init_failed(b)) {
        BIO_free(b);
        b->cached = NULL;
        consume(c->cached);
        return 0;
    }
    return 1;
}
struct pool *ctx_pool(struct ctx *h) {
    return h->cached;
}
"""


@requires_ts
class TestInvalidationHolderConstraint:
    """The same-function null-write receipt must hit the ALIAS-HOLDING
    base: an unconstrained `\\w+->field = NULL` match let the post-free
    hygiene write on the freed SOURCE refute a real stale alias on a
    different holder (the census arm has always required
    ``w.owner == edge.holder``).

    Gated like the other census-exercising classes: without the
    tree-sitter C grammar the census is regex-tier and
    ``run_ptr_lifecycle_check`` refuses to adjudicate (inconclusive,
    census-degraded) — both directions of this contract need the
    full-tier census to bind."""

    def test_source_field_null_write_does_not_refute(self):
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": BIO_SOURCE_NULL},
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert res.outcome == "confirmed"
        assert res.to_dict()["invalidation_search"]["found"] is None

    def test_holder_null_write_before_use_is_not_old_alias_evidence(self):
        # A write before the read prevents this observation from proving
        # the old alias survived; lexical NULL alone is not a clean verdict.
        twin = BIO_SOURCE_NULL.replace(
            "        b->cached = NULL;\n",
            "        c->cached = NULL;\n",
        )
        res = run_ptr_lifecycle_check(
            Path("/nonexistent"), "src/bio.c", "ndef_setup", HYP,
            source_texts={"src/bio.c": twin},
            domain_vocab=_Vocab(deallocators={"BIO_free"}),
        )
        assert res.outcome == "inconclusive"
        assert res.post_event_reads == []


class TestSourceReadContainment:
    """run_ptr_lifecycle_check's own source read (source_texts=None)
    is contained + capped — same gap-record join class as
    lock_region."""

    def test_escaping_file_path_holds_unbindable(self, tmp_path):
        import sys

        target = tmp_path / "target"
        target.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        secret = outside / "evil.c"
        secret.write_text("void freed_alias(void) { }\n")
        opened: list = []

        def hook(event, args):
            if event == "open" and args and str(secret) in str(args[0]):
                opened.append(args)

        sys.addaudithook(hook)
        for fp in (str(secret), "../outside/evil.c"):
            res = pl.run_ptr_lifecycle_check(
                target, fp, "freed_alias",
                "stale alias dereferenced after free",
            )
            assert res.outcome == "inconclusive"
            assert res.reason.startswith(pl.REASON_HYPOTHESIS_UNBINDABLE)
        assert opened == [], (
            "out-of-root file was opened by the ptr_lifecycle source read"
        )
