"""Original Java APIs preserve class-specific homonymous method identities."""
import pytest
from core.inventory.call_graph import extract_call_graph_java
from core.inventory.extractors import JavaExtractor
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches


def _file(path, source):
    graph = extract_call_graph_java(source).to_dict()
    items = [item.to_dict() for item in JavaExtractor().extract(path, source)]
    assert graph["classes"], "original retained Java grammar must be available"
    assert items
    return {"path": path, "language": "java", "call_graph": graph, "items": items}


def _sources(order, target):
    source = "package p;\n" + "".join(
        f"class {name} {{\n    public static void run() {{}}\n}}\n" for name in order
    )
    defs = _file("p/Types.java", source)
    client = _file("p/Client.java", f"package p;\nimport p.{target};\nclass Client {{\n    public static void call() {{\n        {target}.run();\n    }}\n}}\n")
    return {"files": [defs, client]}, defs


@pytest.mark.parametrize("order", [("A", "B"), ("B", "A")])
@pytest.mark.parametrize("target", ["A", "B"])
def test_each_class_method_retains_its_real_line_identity(order, target):
    inv, defs = _sources(order, target)
    methods = [it for it in defs["items"] if it["name"] == "run"]
    assert {it["metadata"]["class_name"] for it in methods} == {"A", "B"}
    target_line = 3 if order[0] == target else 6
    internal = reach.InternalFunction("p/Types.java", "run", target_line)
    other = reach.InternalFunction("p/Types.java", "run", 6 if target_line == 3 else 3)
    caller = reach.InternalFunction("p/Client.java", "call", 4)
    external = reach.ExternalFunction(f"p.{target}.run")
    with isolated_reachability_caches():
        assert reach.function_called(inv, f"p.{target}.run").verdict == reach.Verdict.CALLED
        assert reach.callers_of(inv, internal).definitive == (caller,)
        assert reach.callers_of(inv, external).definitive == (caller,)
        assert reach.callees_of(inv, caller).definitive == (internal,)
        assert reach.call_lines_of(inv, caller, internal) == (5,)
        assert reach.call_lines_of(inv, caller, external) == (5,)
        assert reach.callers_of(inv, other).definitive == ()
        assert reach.call_lines_of(inv, caller, other) == ()


def test_same_class_overloads_do_not_choose_arbitrary_source_line():
    defs = _file("p/B.java", "package p;\nclass B {\n    public static void run() {}\n    public static void run(int x) {}\n}\n")
    client = _file("p/Client.java", "package p;\nimport p.B;\nclass Client {\n    public static void call() {\n        B.run();\n    }\n}\n")
    inv = {"files": [defs, client]}
    caller = reach.InternalFunction("p/Client.java", "call", 4)
    with isolated_reachability_caches():
        assert reach.callees_of(inv, caller).definitive == (reach.ExternalFunction("p.B.run"),)
        for line in (3, 4):
            target = reach.InternalFunction("p/B.java", "run", line)
            assert reach.callers_of(inv, target).definitive == ()
            assert reach.call_lines_of(inv, caller, target) == ()


def test_java_collision_does_not_load_legacy_representative_cache(monkeypatch):
    inv, _ = _sources(("A", "B"), "B")
    def forbidden(_inventory):
        raise AssertionError("old source-only fingerprint cannot prove new Java aliases")
    with isolated_reachability_caches():
        monkeypatch.setattr(reach._reach_cache, "compute_fingerprint", forbidden)
        target = reach.InternalFunction("p/Types.java", "run", 6)
        assert reach.callers_of(inv, target).definitive == (reach.InternalFunction("p/Client.java", "call", 4),)


def test_same_basename_in_distinct_packages_keeps_namespace():
    first = _file("p/B.java", "package p;\npublic class B {\n    public static void run() {}\n}\n")
    second = _file("q/B.java", "package q;\npublic class B {\n    public static void run() {}\n}\n")
    client = _file("p/Client.java", "package p;\nimport q.B;\nclass Client {\n    public static void call() {\n        B.run();\n    }\n}\n")
    inv = {"files": [first, second, client]}
    with isolated_reachability_caches():
        caller = reach.InternalFunction("p/Client.java", "call", 4)
        assert reach.callees_of(inv, caller).definitive == (reach.InternalFunction("q/B.java", "run", 3),)
        assert reach.callers_of(inv, reach.InternalFunction("p/B.java", "run", 3)).definitive == ()


@pytest.mark.parametrize("damage", ["missing", "invalid", "overlong"])
def test_incomplete_class_identity_does_not_pick_remaining_representative(damage):
    inv, defs = _sources(("A", "B"), "B")
    classes = defs["call_graph"]["classes"]
    if damage == "missing":
        classes[1]["methods"] = []
    elif damage == "invalid":
        classes[1]["name"] = 42
    else:
        classes[1]["name"] = "B" * 4097
    with isolated_reachability_caches():
        caller = reach.InternalFunction("p/Client.java", "call", 4)
        assert reach.callees_of(inv, caller).definitive == (reach.ExternalFunction("p.B.run"),)
        assert reach.callers_of(inv, reach.InternalFunction("p/Types.java", "run", 6)).definitive == ()


def test_java_cache_scan_cap_never_claims_old_cache_compatible():
    inv, defs = _sources(("A", "B"), "B")
    defs["items"] = defs["items"] * 2049
    assert reach._java_method_name_collisions(inv) is True


@pytest.mark.parametrize("declarations", [
    "class B { public static void run() {} public static void run(int x) {} }",
    "class A { public static void run() {} } class B { public static void run() {} }",
])
def test_same_physical_line_declarations_never_promote_one_collapsed_key(declarations):
    defs = _file("p/Types.java", "package p;\n" + declarations + "\n")
    rows = [row for cls in defs["call_graph"]["classes"] for row in cls["methods"] if row[0] == "run"]
    assert len(rows) == 2 and all(row[1] == 2 for row in rows)
    run_items = [item for item in defs["items"] if item["name"] == "run"]
    assert len(run_items) == 2
    assert {(item["name"], item["line_start"]) for item in run_items} == {("run", 2)}
    # The extractor retains both declarations. Model the legacy single-row
    # items view explicitly while preserving both raw grammar declarations.
    defs["items"] = [run_items[0]]
    assert len([item for item in defs["items"] if item["name"] == "run"]) == 1
    client = _file("p/Client.java", "package p;\nimport p.B;\nclass Client {\n    public static void call() {\n        B.run();\n    }\n}\n")
    inv = {"files": [defs, client]}
    assert reach._java_method_name_collisions(inv) is True
    with isolated_reachability_caches():
        caller = reach.InternalFunction("p/Client.java", "call", 4)
        assert reach.callees_of(inv, caller).definitive == (reach.ExternalFunction("p.B.run"),)
        collapsed = reach.InternalFunction("p/Types.java", "run", 2)
        assert reach.callers_of(inv, collapsed).definitive == ()
        assert reach.call_lines_of(inv, caller, collapsed) == ()


@pytest.mark.parametrize("damage", ["boolline", "cap"])
def test_incomplete_raw_declaration_count_refuses_exact_alias(damage):
    inv, defs = _sources(("A", "B"), "B")
    rows = defs["call_graph"]["classes"][1]["methods"]
    if damage == "boolline":
        rows[0] = ["run", True]
    else:
        defs["call_graph"]["classes"][1]["methods"] = rows * 4097
    assert reach._java_method_name_collisions(inv) is True
    with isolated_reachability_caches():
        caller = reach.InternalFunction("p/Client.java", "call", 4)
        assert reach.callees_of(inv, caller).definitive == (reach.ExternalFunction("p.B.run"),)
        assert reach.callers_of(inv, reach.InternalFunction("p/Types.java", "run", 6)).definitive == ()



def test_missing_raw_method_fact_cannot_admit_legacy_persisted_index(monkeypatch):
    inv, defs = _sources(("A", "B"), "B")
    defs["call_graph"]["classes"][1]["methods"] = []
    assert len([item for item in defs["items"] if item["name"] == "run"]) == 2
    loaded = []
    def fingerprint_forbidden(_inventory):
        raise AssertionError("incomplete raw class facts cannot admit a legacy fingerprint")
    def load_only_disabled(fingerprint):
        loaded.append(fingerprint)
        assert fingerprint is None, "legacy persisted index must be disabled"
        return None
    with isolated_reachability_caches():
        monkeypatch.setattr(reach._reach_cache, "compute_fingerprint", fingerprint_forbidden)
        monkeypatch.setattr(reach._reach_cache, "load_index", load_only_disabled)
        caller = reach.InternalFunction("p/Client.java", "call", 4)
        assert reach.callees_of(inv, caller).definitive == (reach.ExternalFunction("p.B.run"),)
        assert loaded == [None]
