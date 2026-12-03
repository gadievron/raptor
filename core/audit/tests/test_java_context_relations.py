"""Real Java graph classification and prompt uncertainty regressions."""
from core.inventory import build_inventory
from core.analysis.reachability import InternalFunction, callers_of, callees_of
from core.audit.context import _find_callers, _find_callees, format_context_for_prompt


def _inventory(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    sources = {
        "First.java": """class First extends Base {
  void doGet() { doPost(); }
  void doPost() { super.doPost(); sink("first"); }
  void sink(String input) { }
}
""",
        "Second.java": """class Second {
  void doGet() { doPost(); }
  void doPost() { sink("second"); }
  void sink(String input) { }
}
""",
        "Helper.java": """class Helper {
  String getTheValue(String input) { return "fixed"; }
}
""",
        "Use.java": """class Use {
  void run(Helper helper) { String value = helper.getTheValue("input"); }
}
""",
    }
    for name, source in sources.items():
        (root / name).write_text(source)
    inventory = build_inventory(str(root), str(tmp_path / "inventory"),
                                parallel=False, scope=list(sources))
    for file in inventory["files"]:
        assert file["extraction"]["backend"] not in ("", "unknown")
    return root, inventory


def test_real_java_homonym_callers_retain_graph_relation_kind(tmp_path):
    root, inventory = _inventory(tmp_path)
    target = InternalFunction(file_path="Second.java", name="doPost", line=3)
    graph = callers_of(inventory, target, exclude_test_files=True)
    quality = {}
    rows = _find_callers(inventory, "Second.java", "doPost", 3, quality=quality)
    expected = {}
    for relation, group in (("definitive", graph.definitive),
                            ("uncertain", graph.uncertain),
                            ("method_match_overinclusive", graph.method_match_overinclusive)):
        for caller in group:
            expected.setdefault((caller.file_path, caller.name, caller.line), relation)
    assert {(r["file"], r["name"], r["line_start"]) for r in rows} == set(expected)
    for row in rows:
        assert row["relation_kind"] == expected[(row["file"], row["name"], row["line_start"])]
    first_rows = [r for r in rows if (r["file"], r["name"], r["line_start"]) == ("First.java", "doPost", 3)]
    first, = first_rows  # A nonvacuous unknown-super dispatch must be represented.
    assert first["relation_kind"] in ("uncertain", "method_match_overinclusive")
    prompt = format_context_for_prompt({"file": "Second.java", "function": "doPost",
        "line_start": 3, "line_end": 3, "language": "java",
        "source": (root / "Second.java").read_text(), "callers": rows, "callees": []},
        patterns_in_system=True)
    first_line, = [line for line in prompt.split("\n") if "`First.java:doPost`" in line]
    assert "possible caller only; dispatch unresolved" in first_line
    assert "statically resolved call" not in first_line
    # No extra graph certainty may be manufactured merely from a shared tail.
    assert all(r["relation_kind"] != "definitive" for r in rows
               if r["file"] == "First.java")


def test_real_java_uncertain_receiver_callee_is_explicit_context_loss(tmp_path):
    _, inventory = _inventory(tmp_path)
    graph = callees_of(inventory,
                       InternalFunction(file_path="Use.java", name="run", line=2),
                       exclude_test_files=True)
    quality = {}
    rows = _find_callees(inventory, "Use.java", "run", 2, quality=quality)
    # This fixture must genuinely exercise receiver uncertainty. If a future
    # parser resolves it, replace it with an actually unresolved receiver;
    # do not weaken the assertion or fabricate an uncertain graph response.
    assert graph.has_method_dispatch or graph.uncertain
    assert quality["has_method_dispatch"] is graph.has_method_dispatch
    assert quality["uncertain_callee_mentions"] == list(graph.uncertain[:64])
    assert quality["unresolved_files"] == tuple(graph.unresolved_files)
    # An uncertain receiver mention is not a fabricated definitive helper edge.
    for row in rows:
        assert (row["file"], row["name"], row["line_start"]) in {
            (c.file_path, c.name, c.line) for c in graph.definitive
            if isinstance(c, InternalFunction)
        } or row["file"] == "(external)"
