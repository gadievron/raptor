"""Named lambda bodies have physical AST callers; source is never executed."""
import ast
from core.analysis.python_module_callgraph import build_python_module_callgraph

_PREFIX = "def left(): pass\ndef right(): pass\n"


def _observe(source, names):
    graph = build_python_module_callgraph(source)
    assert graph is not None
    nodes = {name: graph.find(name) for name in names}
    assert all(node is not None for node in nodes.values())
    edges = {name: {node.name for node in graph.successors(caller)} for name, caller in nodes.items()}
    bodies = {name: graph.function_ast(name) for name in names}
    return graph, nodes, edges, bodies


def test_same_row_named_lambda_call_has_its_real_body_caller():
    source = _PREFIX + "first = lambda: left(); second = lambda: right()\n"
    graph, nodes, edges, bodies = _observe(source, ("first", "second"))
    assert nodes["first"].lineno == nodes["second"].lineno == 3
    assert isinstance(bodies["first"], ast.Lambda) and isinstance(bodies["second"], ast.Lambda)
    assert bodies["first"] is not bodies["second"]
    assert bodies["first"].body.func.id == "left" and bodies["second"].body.func.id == "right"
    assert edges["second"] == {"right"}
    assert edges["first"] == {"left"}


def test_separate_row_named_lambda_owners_stay_exact():
    source = _PREFIX + "first = lambda: left()\nsecond = lambda: right()\n"
    graph, nodes, edges, bodies = _observe(source, ("first", "second"))
    assert edges == {"first": {"left"}, "second": {"right"}}


def test_eager_lambda_default_is_not_a_body_call():
    source = _PREFIX + "first = lambda value=right(): left()\n"
    graph, nodes, edges, bodies = _observe(source, ("first",))
    assert isinstance(bodies["first"].args.defaults[0], ast.Call)
    assert edges["first"] == {"left"}


def test_same_row_module_call_is_not_borrowed_by_lambda():
    source = _PREFIX + "first = lambda: left(); right()\n"
    graph, nodes, edges, bodies = _observe(source, ("first",))
    assert edges["first"] == {"left"}
    assert graph.find("right") in graph.successors(graph.entry)


def test_nested_named_lambda_has_its_own_body_not_outer_or_sibling():
    source = _PREFIX + "def outer():\n    first = lambda: left(); second = lambda: right()\n    return second\n"
    graph, nodes, edges, bodies = _observe(source, ("outer", "outer.first", "outer.second"))
    assert edges == {"outer": set(), "outer.first": {"left"}, "outer.second": {"right"}}


def test_unrepresented_nested_lambda_body_remains_unknown():
    source = _PREFIX + "first = lambda: (lambda: right())\n"
    graph, nodes, edges, bodies = _observe(source, ("first",))
    assert isinstance(bodies["first"].body, ast.Lambda)
    assert edges["first"] == set()


def test_nested_lambda_default_keeps_enclosing_body_owner():
    source = _PREFIX + "first = lambda: (lambda value=right(): left())\n"
    graph, nodes, edges, bodies = _observe(source, ("first",))
    assert edges["first"] == {"right"}


def test_lambda_parameter_cannot_borrow_module_callee():
    source = _PREFIX + "first = lambda left: left()\n"
    graph, nodes, edges, bodies = _observe(source, ("first",))
    assert nodes["first"].params == ("left",)
    assert edges["first"] == set()


def test_unnamed_same_row_lambda_does_not_borrow_named_owner():
    source = _PREFIX + "(lambda: right()); first = lambda: left()\n"
    graph, nodes, edges, bodies = _observe(source, ("first",))
    assert {node.name for node in graph.nodes()} == {"<module>", "left", "right", "first"}
    assert edges["first"] == {"left"}


def test_same_name_same_row_collision_does_not_guess_body_owner():
    source = _PREFIX + "same = lambda: left(); same = lambda: right()\n"
    graph, nodes, edges, bodies = _observe(source, ("same",))
    assert len(graph.find_all("same")) == 2
    assert bodies["same"].body.func.id == "right"
    assert edges["same"] == set()


def test_multiple_calls_stay_with_each_physical_lambda_body():
    source = _PREFIX + "first = lambda: (left(), right()); second = lambda: left()\n"
    graph, nodes, edges, bodies = _observe(source, ("first", "second"))
    assert edges == {"first": {"left", "right"}, "second": {"left"}}


def test_ordinary_function_and_method_owners_stay_unchanged():
    source = _PREFIX + "def caller():\n    return left()\nclass H:\n    def run(self):\n        return right()\n"
    graph, nodes, edges, bodies = _observe(source, ("caller", "H.run"))
    assert edges == {"caller": {"left"}, "H.run": {"right"}}
