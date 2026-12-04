"""Preserve receipt selection while bounding discarded work."""
from types import SimpleNamespace
import tracemalloc

import pytest

from core.audit import ptr_lifecycle as lifecycle
from core.audit import release_order
from core.audit.field_census import FieldRead, FieldRecord, FieldWrite, FunctionSpan


def test_census_receipts_keep_first_three_eligible_reads():
    reads = [FieldRead("a.c", line, fn, "child", code=str(line))
             for line, fn in [(2, "event"), (4, "event"), (1, "other"),
                              (5, "event"), (6, "event"), (7, "event"),
                              (8, "event")]]
    census = SimpleNamespace(fields={"port": FieldRecord(
        "port", reads=reads,
        writes=[FieldWrite("a.c", 2, "event", "child", "from_field:obj.port")],
    )})
    edge = lifecycle._AliasEdge("field", "port", "obj", "port", file="a.c", line=2, holder="child")
    span = FunctionSpan("event", 1, 7)
    receipts = lifecycle._post_event_reads(census, edge, span, 4)
    assert [(r["function"], r["line"], r["code"]) for r in receipts] == [
        ("event", 5, "5"), ("event", 6, "6"), ("event", 7, "7")]


def test_local_receipts_keep_coordinates_and_assignment_filter():
    edge = lifecycle._AliasEdge("local", "alias", "obj", "port")
    span = FunctionSpan("event", 10, 17)
    lines = ["void event(void) {", "alias = value;", "use(alias);",
             "alias == other;", "alias_more;", "return alias;", "use(alias);", "}"]
    receipts = lifecycle._local_post_event_reads(edge, lines, span, 10)
    assert [(r["line"], r["code"]) for r in receipts] == [
        (12, "use(alias);"), (13, "alias == other;"), (15, "return alias;")]
    assert all(r["function"] == "event" and r["context"] == "expr"
               for r in receipts)
    assert lifecycle._local_post_event_reads(edge, lines, span, 20) == []


@pytest.mark.parametrize("local", [False, True])
def test_receipt_collection_has_bounded_temporary_allocation(local):
    if tracemalloc.is_tracing():
        pytest.skip("requires ownership of allocation tracing")
    edge = lifecycle._AliasEdge(
        "local" if local else "field", "alias", "obj", "port", file="a.c", line=1, holder="child")
    lines = ["void event(void) {"] + ["use(alias);"] * 20000 + ["}"]
    read = FieldRead("a.c", 2, "event", "child")
    census = SimpleNamespace(fields={"alias": FieldRecord(
        "alias", reads=[read] * 20000,
        writes=[FieldWrite("a.c", 1, "event", "child", "from_field:obj.port")],
    )})
    span = FunctionSpan("event", 1, len(lines))
    # Public paths build this one whole-file index before collecting receipts;
    # measure discarded receipt work, not the parser/index's retained source.
    syntax = lifecycle._build_source_syntax_index("\n".join(lines), "owned.c") if local else None
    if local:
        assert syntax is not None and (span.start, span.end) in syntax.identifiers
    try:
        tracemalloc.start()
        receipts = (lifecycle._local_post_event_reads(edge, lines, span, 1, syntax=syntax) if local
                    else lifecycle._post_event_reads(census, edge, span, 1))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(receipts) == 3
    assert peak < 128 * 1024


def test_event_code_remains_per_match_for_string_subclasses():
    class Line(str):
        calls = 0

        def strip(self):
            self.calls += 1
            return f"receipt {self.calls}"

    line = Line("free(obj->first); free(obj -> second);")
    events = lifecycle._find_events([line], 9, None)
    assert [(e["target_expr"], e["target_field"], e["code"]) for e in events] == [
        ("obj->first", "first", "receipt 1"),
        ("obj->second", "second", "receipt 2")]


def test_release_classification_and_status_order():
    assert release_order._classify_destination(
        "tmp", ["noise", "tmp = cond ? out : malloc(8);"], ("out",)) == "unresolved"
    assert release_order._classify_destination(
        "tmp", ["noise", "tmp = malloc(8);"], ("out",)) == "internal"
    assert release_order._status_bindings(
        ["noise", "ok = finish(ctx);", "ok = finish(ctx);", "other = finish(ctx);"],
        7, "finish") == (["finish", "ok", "other"], 8)


def test_local_receipts_keep_earliest_three_when_index_iteration_is_reversed():
    lines = ["void event(void) {", "alias = value;", "use(alias);",
             "alias == other;", "alias_more;", "return alias;", "use(alias);", "}"]
    span = FunctionSpan("event", 1, len(lines))
    edge = lifecycle._AliasEdge("local", "alias", "obj", "port")
    syntax = lifecycle._build_source_syntax_index("\n".join(lines), "owned.c")
    assert syntax is not None
    syntax.identifiers[(span.start, span.end)].reverse()
    receipts = lifecycle._local_post_event_reads(edge, lines, span, 1, syntax=syntax)
    assert receipts is not None
    assert [(row["line"], row["code"]) for row in receipts] == [
        (3, "use(alias);"), (4, "alias == other;"), (6, "return alias;")]


@pytest.mark.parametrize("captures", [1, 4096])
def test_field_write_index_visits_writes_once_for_many_aliases(captures):
    class CountedWrites(list):
        visits = 0

        def __iter__(self):
            for value in super().__iter__():
                self.visits += 1
                yield value

    writes = CountedWrites([
        FieldWrite("a.c", line, "event", "child", "from_field:obj.port")
        for line in range(2, captures + 2)
    ])
    event_line = captures + 2
    span = FunctionSpan("event", 1, captures + 5)
    census = SimpleNamespace(fields={"port": FieldRecord(
        "port", writes=writes,
        reads=[FieldRead("a.c", event_line + 1, "event", "child")],
    )})
    index = lifecycle._build_field_write_index(census)
    assert writes.visits == captures
    eligible = []
    for capture_line in range(2, captures + 2):
        edge = lifecycle._AliasEdge(
            "field", "port", "obj", "port", file="a.c",
            line=capture_line, holder="child", function="event")
        rows = lifecycle._post_event_reads(
            census, edge, span, event_line, write_index=index)
        if rows:
            eligible.append(capture_line)
    assert eligible == [captures + 1]
    assert writes.visits == captures, "candidate lookups must not rescan writes"


def test_field_write_index_preserves_duplicate_and_span_ambiguity():
    writes = [
        FieldWrite("a.c", line, "event", "child", "from_field:obj.port")
        for line in (2, 2, 20)
    ]
    census = SimpleNamespace(fields={"port": FieldRecord(
        "port", writes=writes,
        reads=[FieldRead("a.c", 5, "event", "child")],
    )})
    index = lifecycle._build_field_write_index(census)
    edge = lifecycle._AliasEdge(
        "field", "port", "obj", "port", file="a.c", line=2, holder="child")
    assert lifecycle._post_event_reads(
        census, edge, FunctionSpan("event", 1, 8), 4, write_index=index) == []
    # The later overload's write must not shadow a unique capture here.
    writes.pop(1)
    index = lifecycle._build_field_write_index(census)
    assert len(lifecycle._post_event_reads(
        census, edge, FunctionSpan("event", 1, 8), 4, write_index=index)) == 1
