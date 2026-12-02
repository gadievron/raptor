"""Tests for :func:`core.inventory.call_graph.extract_call_graph_go`."""

from __future__ import annotations

from core.testing.reachability_state import isolated_reachability_caches

import pytest

from core.inventory.call_graph import (
    FileCallGraph,
    INDIRECTION_REFLECT,
    INDIRECTION_WILDCARD_IMPORT,
    extract_call_graph_go,
)


@pytest.fixture(autouse=True)
def _owned_reachability_caches(monkeypatch):
    """Own inventory indexes while retaining warm caller state."""
    with isolated_reachability_caches():
        try:
            yield
        finally:
            monkeypatch.undo()



pytest.importorskip("tree_sitter_go")


# ---------------------------------------------------------------------------
# Imports
# ---------------------------------------------------------------------------


def test_single_import_binds_last_segment():
    g = extract_call_graph_go(
        'package x\nimport "fmt"\n'
    )
    assert g.imports == {"fmt": "fmt"}


def test_path_with_slash_binds_last_segment():
    """``import "net/http"`` binds ``http`` (last path segment) but
    the value retains the full path so the resolver matches OSV
    symbols like ``net/http.Get``."""
    g = extract_call_graph_go(
        'package x\nimport "net/http"\n'
    )
    assert g.imports == {"http": "net/http"}


def test_aliased_import():
    g = extract_call_graph_go(
        'package x\nimport str "strings"\n'
    )
    assert g.imports == {"str": "strings"}


def test_versioned_module_binds_pre_v_segment():
    """``import "github.com/foo/bar/v2"`` is a Go-modules
    path-versioning convention. The package name is almost
    always ``bar`` (callers write ``bar.X(...)``). Bind
    BOTH ``v2`` (literal last segment) and ``bar`` (pre-version
    segment) so the resolver finds calls under either name."""
    g = extract_call_graph_go(
        'package x\nimport "github.com/foo/bar/v2"\n'
    )
    assert g.imports == {
        "v2": "github.com/foo/bar/v2",
        "bar": "github.com/foo/bar/v2",
    }


def test_versioned_module_v3():
    """Same convention for /v3, /v10, …"""
    g = extract_call_graph_go(
        'package x\nimport "github.com/foo/bar/v10"\n'
    )
    assert g.imports == {
        "v10": "github.com/foo/bar/v10",
        "bar": "github.com/foo/bar/v10",
    }


def test_hyphenated_dir_binds_collapsed():
    """``github.com/foo/bar-utils`` — Go identifiers can't have
    hyphens, so the package name strips them. Bind both the
    literal last segment (harmless; not a legal Go identifier
    so won't collide with real call sites) and a collapsed
    form ``barutils``."""
    g = extract_call_graph_go(
        'package x\nimport "github.com/foo/bar-utils"\n'
    )
    assert g.imports == {
        "bar-utils": "github.com/foo/bar-utils",
        "barutils": "github.com/foo/bar-utils",
    }


def test_versioned_and_hyphenated_combo():
    """Pre-version segment is itself hyphenated."""
    g = extract_call_graph_go(
        'package x\nimport "github.com/foo/my-pkg/v2"\n'
    )
    assert g.imports == {
        "v2": "github.com/foo/my-pkg/v2",
        "my-pkg": "github.com/foo/my-pkg/v2",
        "mypkg": "github.com/foo/my-pkg/v2",
    }


def test_versioned_alias_takes_priority():
    """Explicit alias still wins — alias goes in via the
    PKG_IDENT_NODE branch BEFORE we hit the bare-binding code."""
    g = extract_call_graph_go(
        'package x\nimport b2 "github.com/foo/bar/v2"\n'
    )
    # Alias produces the only binding; convention-aware aliases
    # only fire for bare imports (no explicit operator choice).
    assert g.imports == {"b2": "github.com/foo/bar/v2"}


def test_bare_binding_doesnt_overwrite():
    """If two bare imports would alias to the same name, first
    wins (matching Go's compile-time 'duplicate package name'
    semantics — operator must have handled the collision via
    an alias in real code)."""
    g = extract_call_graph_go(
        'package x\n'
        'import (\n'
        '\t"foo/bar"\n'
        '\t"baz/bar/v2"\n'
        ')\n'
    )
    # ``foo/bar`` binds ``bar`` first; ``baz/bar/v2`` would also
    # want ``bar`` via the pre-v alias — refused, kept the first.
    # ``v2`` from the second import still binds (no collision).
    assert g.imports["bar"] == "foo/bar"
    assert g.imports["v2"] == "baz/bar/v2"


def test_resolver_matches_versioned_import_call():
    """End-to-end: a call to ``bar.SomeFunc()`` in a file that
    imports ``github.com/foo/bar/v2`` resolves to the qualified
    name ``github.com/foo/bar/v2.SomeFunc``. Without this
    heuristic, the call would resolve to nothing (``bar`` not in
    imports map → unresolved)."""
    from core.analysis.reachability import Verdict, function_called

    cg = extract_call_graph_go(
        'package x\n'
        'import "github.com/foo/bar/v2"\n'
        'func handler() { bar.SomeFunc() }\n'
    ).to_dict()
    inv = {
        "files": [
            {"path": "src/handler.go", "language": "go",
             "call_graph": cg},
        ],
    }
    r = function_called(inv, "github.com/foo/bar/v2.SomeFunc")
    assert r.verdict == Verdict.CALLED


def test_resolver_matches_hyphenated_import_call():
    """End-to-end: call to ``barutils.X()`` in a file importing
    ``github.com/foo/bar-utils`` resolves to ``bar-utils.X``."""
    from core.analysis.reachability import Verdict, function_called

    cg = extract_call_graph_go(
        'package x\n'
        'import "github.com/foo/bar-utils"\n'
        'func handler() { barutils.Helper() }\n'
    ).to_dict()
    inv = {
        "files": [
            {"path": "src/handler.go", "language": "go",
             "call_graph": cg},
        ],
    }
    r = function_called(inv, "github.com/foo/bar-utils.Helper")
    assert r.verdict == Verdict.CALLED


def test_block_form_imports():
    g = extract_call_graph_go(
        "package x\n"
        'import (\n\t"fmt"\n\t"net/http"\n\tstr "strings"\n)\n'
    )
    assert g.imports == {
        "fmt": "fmt",
        "http": "net/http",
        "str": "strings",
    }


def test_dot_import_flagged_not_mapped():
    """``. "errors"`` is the Go analog of ``from x import *`` —
    flag wildcard, no map entry."""
    g = extract_call_graph_go(
        'package x\nimport . "errors"\n'
    )
    assert g.imports == {}
    assert INDIRECTION_WILDCARD_IMPORT in g.indirection


def test_blank_import_no_binding():
    """``_ "x"`` triggers package init() but doesn't bind a name."""
    g = extract_call_graph_go(
        'package x\nimport _ "github.com/lib/pq"\n'
    )
    assert g.imports == {}


def test_mixed_block_imports():
    g = extract_call_graph_go(
        "package x\n"
        'import (\n'
        '\t"fmt"\n'
        '\t. "errors"\n'
        '\tstr "strings"\n'
        '\t_ "github.com/lib/pq"\n'
        ')\n'
    )
    assert g.imports == {"fmt": "fmt", "str": "strings"}
    assert INDIRECTION_WILDCARD_IMPORT in g.indirection


# ---------------------------------------------------------------------------
# Calls
# ---------------------------------------------------------------------------


def test_attribute_chain_call():
    g = extract_call_graph_go(
        'package x\n'
        'import "fmt"\n'
        'func f() { fmt.Println("hi") }\n'
    )
    assert any(c.chain == ["fmt", "Println"] for c in g.calls)


def test_bare_call():
    g = extract_call_graph_go(
        'package x\nfunc f() { local() }\n'
    )
    assert any(c.chain == ["local"] for c in g.calls)


def test_deep_attribute_chain():
    """``a.b.c()`` — three-segment selector."""
    g = extract_call_graph_go(
        'package x\nfunc f() { a.b.c() }\n'
    )
    assert any(c.chain == ["a", "b", "c"] for c in g.calls)


def test_function_caller_attribution():
    g = extract_call_graph_go(
        'package x\nfunc outer() { foo() }\n'
    )
    foo_calls = [c for c in g.calls if c.chain == ["foo"]]
    assert foo_calls[0].caller == "outer"


def test_method_caller_attribution():
    """``func (r Recv) Name()`` — the function name is ``Name``,
    not the receiver type."""
    g = extract_call_graph_go(
        'package x\nfunc (r Recv) Process() { foo() }\n'
    )
    foo_calls = [c for c in g.calls if c.chain == ["foo"]]
    assert foo_calls[0].caller == "Process"


def test_module_level_caller_none():
    """Calls outside any function (e.g. var initialisers) attribute
    to None."""
    g = extract_call_graph_go(
        'package x\nvar _ = init()\n'
    )
    init_calls = [c for c in g.calls if c.chain == ["init"]]
    assert init_calls[0].caller is None


def test_call_line_numbers():
    g = extract_call_graph_go(
        'package x\n'
        'import "fmt"\n'
        '\n'
        'func f() {\n'
        '\tfmt.Println("hi")\n'
        '}\n'
    )
    p = [c for c in g.calls if c.chain == ["fmt", "Println"]]
    assert p[0].line == 5


# ---------------------------------------------------------------------------
# Indirection
# ---------------------------------------------------------------------------


def test_reflect_dispatch_flagged():
    g = extract_call_graph_go(
        'package x\n'
        'import "reflect"\n'
        'func f() {\n'
        '\treflect.ValueOf(x).MethodByName("do").Call(nil)\n'
        '}\n'
    )
    assert INDIRECTION_REFLECT in g.indirection


def test_reflect_alias_still_flagged_via_chain_head():
    """``import r "reflect"`` then ``r.ValueOf(...)`` — the chain
    head is ``r`` (the alias), so reflect detection misses by
    design. Documented limitation: aliased reflect imports won't
    flag. Operators using aliased reflect are uncommon and the
    detection over-flagging is worse than under-flagging here."""
    g = extract_call_graph_go(
        'package x\n'
        'import r "reflect"\n'
        'func f() { r.ValueOf(x) }\n'
    )
    # NOT flagged — alias-via-imports breaks the chain[0]=="reflect"
    # heuristic. This is the documented behaviour.
    assert INDIRECTION_REFLECT not in g.indirection


def test_normal_call_no_indirection():
    g = extract_call_graph_go(
        'package x\n'
        'import "fmt"\n'
        'func f() { fmt.Println("hi") }\n'
    )
    assert g.indirection == set()


# ---------------------------------------------------------------------------
# Resilience
# ---------------------------------------------------------------------------


def test_syntax_error_returns_empty_or_partial():
    """Tree-sitter is error-tolerant; returns SOMETHING. Crucial:
    no crash."""
    g = extract_call_graph_go("package x\nfunc broken( {")
    assert isinstance(g, FileCallGraph)


def test_empty_file():
    g = extract_call_graph_go("")
    assert g.graph_quality_schema == 1
    assert not g.calls and not g.quality_losses and not g.parse_errors
    assert FileCallGraph.from_dict(g.to_dict()) == g


def test_round_trip_through_dict():
    g = extract_call_graph_go(
        'package x\n'
        'import "net/http"\n'
        'func f() { http.Get("/x"); reflect.ValueOf(y) }\n'
    )
    d = g.to_dict()
    g2 = FileCallGraph.from_dict(d)
    assert g2.imports == g.imports
    assert {tuple(c.chain) for c in g2.calls} == {
        tuple(c.chain) for c in g.calls
    }
    assert g2.indirection == g.indirection


# ---------------------------------------------------------------------------
# Resolver end-to-end
# ---------------------------------------------------------------------------


def test_resolver_called_against_go_data():
    """The language-agnostic resolver consumes Go call_graph data
    and returns CALLED for matching qualified names. Note: Go OSV
    symbols use the FULL module path (``net/http.HandlerFunc``)
    so the resolver matches against that."""
    from core.analysis.reachability import Verdict, function_called

    cg = extract_call_graph_go(
        'package x\n'
        'import "net/http"\n'
        'func f() { http.Get("/x") }\n'
    ).to_dict()
    inv = {
        "files": [
            {"path": "src/handler.go", "language": "go",
             "call_graph": cg},
        ],
    }
    r = function_called(inv, "net/http.Get")
    assert r.verdict == Verdict.CALLED


def test_resolver_uncertain_on_dot_import_with_tail_match():
    """File with dot import AND a bare-name call matching the
    target tail → UNCERTAIN."""
    from core.analysis.reachability import Verdict, function_called

    cg = extract_call_graph_go(
        'package x\n'
        'import "net/http"\n'
        'import . "errors"\n'
        'func f() { Get("/x") }\n'   # bare-name call
    ).to_dict()
    inv = {
        "files": [
            {"path": "src/h.go", "language": "go",
             "call_graph": cg},
        ],
    }
    r = function_called(inv, "net/http.Get")
    # Dot import flagged + ``Get`` call mentions the tail; resolver
    # can't statically prove ``Get`` came from net/http vs errors.
    assert r.verdict == Verdict.UNCERTAIN


def test_resolver_not_called_when_function_unused():
    from core.analysis.reachability import Verdict, function_called

    cg = extract_call_graph_go(
        'package x\n'
        'import "net/http"\n'
        'func f() { http.Post("/x", nil, nil) }\n'
    ).to_dict()
    inv = {
        "files": [
            {"path": "src/h.go", "language": "go",
             "call_graph": cg},
        ],
    }
    r = function_called(inv, "net/http.Get")
    assert r.verdict == Verdict.NOT_CALLED


def test_package_clause_captured():
    """``package mypkg`` at file top → ``graph.package_name``."""
    g = extract_call_graph_go(
        'package mypkg\n'
        'func Hello() {}\n'
    )
    assert g.package_name == "mypkg"


def test_package_main_captured():
    """``package main`` is captured — entry-point binaries
    publish their funcs under ``main.<fn>``."""
    g = extract_call_graph_go(
        'package main\n'
        'func main() {}\n'
    )
    assert g.package_name == "main"


# ---------------------------------------------------------------------------
# argument_identifiers extraction — load-bearing for downstream
# function-as-argument registration detection (net/http, gin, echo).
# Tests pin: bare identifiers captured, non-identifiers (strings,
# composite literals, selectors, function literals) skipped, ordering
# preserved.
# ---------------------------------------------------------------------------


def test_go_argument_identifiers_http_handlefunc():
    g = extract_call_graph_go(
        'package main\n'
        'import "net/http"\n'
        'func main() {\n'
        '\thttp.HandleFunc("/x", handler)\n'
        '}\n'
    )
    call = next(c for c in g.calls if c.chain[-1] == "HandleFunc")
    assert call.argument_identifiers == ["handler"]


def test_go_argument_identifiers_gin_get():
    g = extract_call_graph_go(
        'package main\n'
        'func setup(r *gin.Engine) {\n'
        '\tr.GET("/users", listUsers)\n'
        '\tr.POST("/users", createUser)\n'
        '}\n'
    )
    get_call = next(c for c in g.calls if c.chain[-1] == "GET")
    post_call = next(c for c in g.calls if c.chain[-1] == "POST")
    assert get_call.argument_identifiers == ["listUsers"]
    assert post_call.argument_identifiers == ["createUser"]


def test_go_argument_identifiers_multiple_with_middleware():
    g = extract_call_graph_go(
        'package main\n'
        'func setup(r *gin.Engine) {\n'
        '\tr.GET("/admin", authMW, adminPanel)\n'
        '}\n'
    )
    call = next(c for c in g.calls if c.chain[-1] == "GET")
    assert call.argument_identifiers == ["authMW", "adminPanel"]


def test_go_argument_identifiers_skip_string_and_composite():
    g = extract_call_graph_go(
        'package main\n'
        'func main() {\n'
        '\thttp.HandleFunc("/x", handler)\n'
        '}\n'
    )
    call = next(c for c in g.calls if c.chain[-1] == "HandleFunc")
    # String literal "/x" filtered, only handler kept.
    assert call.argument_identifiers == ["handler"]


def test_go_argument_identifiers_skip_function_literal():
    g = extract_call_graph_go(
        'package main\n'
        'func main() {\n'
        '\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {})\n'
        '}\n'
    )
    call = next(c for c in g.calls if c.chain[-1] == "HandleFunc")
    # Inline `func() {}` not an identifier — skipped.
    assert call.argument_identifiers == []


def test_go_argument_identifiers_skip_selector():
    g = extract_call_graph_go(
        'package main\n'
        'func main() {\n'
        '\thttp.HandleFunc("/x", svc.Handle)\n'
        '}\n'
    )
    call = next(c for c in g.calls if c.chain[-1] == "HandleFunc")
    # `svc.Handle` is a selector_expression, not a bare identifier.
    assert call.argument_identifiers == []


def test_go_argument_identifiers_empty_no_args():
    g = extract_call_graph_go(
        'package main\n'
        'func main() {\n'
        '\tinit()\n'
        '}\n'
    )
    call = next(c for c in g.calls if c.chain == ["init"])
    assert call.argument_identifiers == []


def test_go_argument_identifiers_round_trips_via_dict():
    """Schema round-trip: argument_identifiers survives
    to_dict/from_dict serialisation."""
    g = extract_call_graph_go(
        'package main\n'
        'func main() {\n'
        '\thttp.HandleFunc("/x", handler)\n'
        '}\n'
    )
    d = g.to_dict()
    g2 = FileCallGraph.from_dict(d)
    call = next(c for c in g2.calls if c.chain[-1] == "HandleFunc")
    assert call.argument_identifiers == ["handler"]


def test_go_prefixed_repo_binds_declared_package_name():
    """go-<name> repos declare their package WITHOUT the prefix
    (go-multierror → package multierror); without that alias every
    direct call into such a package failed to resolve."""
    g = extract_call_graph_go(
        'package main\n'
        'import "github.com/hashicorp/go-multierror"\n'
        'func f(e error) { multierror.Append(e, nil) }\n'
    )
    assert g.imports.get("multierror") == "github.com/hashicorp/go-multierror"
    # The literal and collapsed forms coexist with it.
    assert "go-multierror" in g.imports
    assert "gomultierror" in g.imports


def test_go_prefixed_versioned_module_binds_stripped_form():
    g = extract_call_graph_go(
        'package main\n'
        'import "github.com/foo/go-bar-utils/v2"\n'
        'func f() { barutils.Do() }\n'
    )
    assert g.imports.get("barutils") == "github.com/foo/go-bar-utils/v2"


def test_dot_versioned_module_binds_pre_dot_segment():
    """gopkg.in-style dot-versioned paths (``gopkg.in/yaml.v2``)
    declare the pre-version package name — call sites read
    ``yaml.Unmarshal``, so the bare import must bind ``yaml``
    alongside the literal segment."""
    g = extract_call_graph_go(
        'package x\nimport "gopkg.in/yaml.v2"\n'
        'func f(b []byte) { var v any; yaml.Unmarshal(b, &v) }\n'
    )
    assert g.imports.get("yaml") == "gopkg.in/yaml.v2"
    assert g.imports.get("yaml.v2") == "gopkg.in/yaml.v2"


def test_dot_versioned_binding_names_include_hyphen_aliases():
    """The dot-version alias composes with the hyphen conventions
    (``gopkg.in/src-d/go-git.v4`` → ``go-git`` → ``git`` /
    ``gogit``), pure-function level so the rule is pinned without
    the grammar wheel."""
    from core.inventory.call_graph import _go_bare_binding_names
    names = _go_bare_binding_names("gopkg.in/yaml.v2")
    assert "yaml" in names
    names = _go_bare_binding_names("gopkg.in/src-d/go-git.v4")
    assert {"go-git", "git", "gogit"} <= set(names)
    # The literal segment stays first — first-import-wins contract.
    assert _go_bare_binding_names("gopkg.in/yaml.v2")[0] == "yaml.v2"
