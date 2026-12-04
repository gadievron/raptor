"""Generic producer controls: source parsing only, no compiler or model calls."""
from pathlib import Path
from types import SimpleNamespace

from core.audit.field_census import TIER_REGEX, build_field_census
from core.audit.ptr_lifecycle import run_ptr_lifecycle_check


HYPOTHESIS = "stale pointer: cached local alias is read after its owner is freed"


def check(source, function="use", deallocators=(), file_path="case.c"):
    census = build_field_census({file_path: source})
    assert census.tier != TIER_REGEX, "real maintained C parser required; no skip/fake census"
    return run_ptr_lifecycle_check(
        Path("/nonexistent"), file_path, function, HYPOTHESIS,
        source_texts={file_path: source}, census=census,
        domain_vocab=SimpleNamespace(deallocators=frozenset(deallocators), refcount_puts=frozenset()),
    )


def test_unknown_multiargument_name_does_not_release_context():
    source = """
void use(struct ctx *ctx, struct table *table) {
    struct node *saved = ctx->node;
    table_release(ctx, 1, table);
    consume(saved);
}
"""
    result = check(source)
    assert result.outcome != "confirmed"


def test_third_argument_direct_free_wrapper_binds_actual_object():
    source = """
void table_release(struct ctx *ctx, int level, struct table *table) {
    kfree(table);
}
void use(struct ctx *ctx, struct table *table) {
    struct node *saved = table->node;
    table_release(ctx, 1, table);
    consume(saved);
}
"""
    result = check(source)
    assert result.outcome == "confirmed"
    assert result.event["target"] == "table"
    assert result.event["release_argument_index"] == 2
    assert result.event["release_binding"]["seed"] == "kfree"


def test_direct_free_wrapper_does_not_release_unrelated_context():
    source = """
void table_release(struct ctx *ctx, int level, struct table *table) {
    kfree(table);
}
void use(struct ctx *ctx, struct table *table) {
    struct node *saved = ctx->node;
    table_release(ctx, 1, table);
    consume(saved);
}
"""
    assert check(source).outcome != "confirmed"


def test_actual_coordinate_foreign_local_cannot_bind_unmap():
    # Match the observed coordinate relationship without embedding a gold label.
    lines = [""] * 1310
    lines[623] = "void use(struct ctx *data, struct ctx *other) {"
    lines[663] = "    kfree(data);"
    lines[668] = "    consume(cfg);"
    lines[683] = "}"
    lines[1299] = "void dump(struct ctx *data) {"
    lines[1302] = "    struct node *cfg = data->iop;"
    lines[1303] = "    consume(cfg);"
    lines[1304] = "}"
    result = check("\n".join(lines))
    assert result.outcome != "confirmed"


def test_member_field_is_not_a_bare_local_alias_read():
    source = """
void use(struct ctx *ctx, struct ctx *other) {
    struct node *cfg = ctx->node;
    kfree(ctx);
    consume(other->cfg);
}
"""
    assert check(source).outcome != "confirmed"


def test_string_and_comment_mentions_are_not_local_reads():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    kfree(ctx);
    log_text("saved"); /* saved must not mint a read */
}
"""
    assert check(source).outcome != "confirmed"


def test_actual_local_member_base_read_after_known_free_still_confirms():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    kfree(ctx);
    consume(saved->value);
}
"""
    assert check(source).outcome == "confirmed"


def test_multiargument_seed_kfree_rcu_retains_known_first_argument():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    kfree_rcu(ctx, rcu);
    consume(saved);
}
"""
    result = check(source)
    assert result.outcome == "confirmed"
    assert result.event["target"] == "ctx"
    assert result.event["vocab_source"] == "seed"


def test_same_named_multiple_wrappers_do_not_guess_parameter_contract():
    source = """
void table_release(struct ctx *ctx, struct table *table) { kfree(ctx); }
void table_release(struct ctx *ctx, struct table *table) { kfree(table); }
void use(struct ctx *ctx, struct table *table) {
    struct node *saved = ctx->node;
    table_release(ctx, table);
    consume(saved);
}
"""
    assert check(source).outcome != "confirmed"


def test_known_context_first_parameter_release_wrapper_still_confirms():
    source = """
void context_release(struct ctx *ctx, int level) { kfree(ctx); }
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    context_release(ctx, 1);
    consume(saved);
}
"""
    result = check(source)
    assert result.outcome == "confirmed"
    assert result.event["release_argument_index"] == 0


def test_learned_multiarity_does_not_invent_first_argument_contract():
    source = """
void use(struct cache *cache, struct object *object) {
    struct node *saved = cache->node;
    kmem_cache_free(cache, object);
    consume(saved);
}
"""
    assert check(source, deallocators={"kmem_cache_free"}).outcome != "confirmed"


def test_unknown_learned_multiarity_remains_inconclusive_not_refuted():
    source = """
void use(struct region *address, unsigned long length) {
    struct node *saved = address->node;
    munmap(address, length);
    consume(saved);
}
"""
    result = check(source, deallocators={"munmap"})
    assert result.outcome == "inconclusive"


def test_alias_initializer_rhs_remains_a_real_read():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    kfree(ctx);
    struct node *other = saved;
}
"""
    assert check(source).outcome == "confirmed"


def test_compound_assignment_lhs_remains_a_real_read():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    kfree(ctx);
    saved += 1;
}
"""
    from core.audit import ptr_lifecycle as lifecycle

    census = build_field_census({"case.c": source})
    assert census.tier != TIER_REGEX
    span = census.functions["case.c"][0]
    lines = source.splitlines()[span.start - 1:span.end]
    syntax = lifecycle._build_source_syntax_index(source, "case.c")
    edge = lifecycle._AliasEdge("local", "saved", "ctx", "node")
    reads = lifecycle._local_post_event_reads(edge, lines, span, 4, syntax=syntax)
    assert reads is not None
    assert [(row["line"], row["code"]) for row in reads] == [(5, "saved += 1;")]

    # A syntactic read is not proof that a mutated alias retains its captured
    # identity. Keep the whole-function stable-binding guard conservative.
    result = check(source)
    assert result.outcome == "inconclusive"
    assert "direct field-identity copy" in result.reason
    assert result.post_event_reads == []
    observed = lifecycle.run_ptr_lifecycle_prepass({"case.c": source}, census=census)
    assert observed["handoffs"] == []
    assert not [m for m in observed["mechanical"]
                if m["detector"] == "stale_alias_candidate"]


def test_prepass_builds_one_ephemeral_index_per_file_per_operation(monkeypatch):
    from core.audit import ptr_lifecycle as pl

    source = "\n".join(
        f"void use_{i}(struct ctx *ctx_{i}) {{\n"
        f"    struct node *saved_{i} = ctx_{i}->node;\n"
        f"    kfree(ctx_{i});\n"
        f"    consume(saved_{i});\n"
        "}\n"
        for i in range(32)
    )
    census = build_field_census({"many.c": source})
    assert census.tier != TIER_REGEX
    original = pl._build_source_syntax_index
    calls = []

    def counted(text, file_path, **kwargs):
        calls.append((file_path, kwargs.get("line_offset", 0)))
        return original(text, file_path, **kwargs)

    monkeypatch.setattr(pl, "_build_source_syntax_index", counted)
    for _ in range(2):
        result = pl.run_ptr_lifecycle_prepass(
            {"many.c": source}, census=census, budget_s=30.0,
        )
        assert result["telemetry"]["budget_exceeded"] is False
        assert result["telemetry"]["dimensions"]["stale-alias"]["confirmed"] == 32
    assert calls == [("many.c", 0), ("many.c", 0)]


def test_cpp_std_free_keeps_existing_global_free_contract():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    std::free(ctx);
    consume(saved);
}
"""
    result = check(source, file_path="case.cpp")
    assert result.outcome == "confirmed"
    assert result.event["vocab_source"] == "seed"


def test_cpp_explicit_global_free_keeps_existing_contract():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    ::free(ctx);
    consume(saved);
}
"""
    assert check(source, file_path="case.cpp").outcome == "confirmed"


def test_cpp_custom_namespace_free_does_not_inherit_std_contract():
    source = """
void use(struct ctx *ctx) {
    struct node *saved = ctx->node;
    custom::free(ctx);
    consume(saved);
}
"""
    assert check(source, file_path="case.cpp").outcome != "confirmed"


def test_cpp_member_free_does_not_inherit_global_contract():
    source = """
void use(struct ctx *ctx, struct method *obj) {
    struct node *saved = ctx->node;
    obj->free(ctx);
    consume(saved);
}
"""
    assert check(source, file_path="case.cpp").outcome != "confirmed"
