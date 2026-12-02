"""Selection fences scheduling, not graph context; no native finding claim."""
import ast
import inspect
import pytest
from core.audit import orchestrator
from core.audit.orchestrator import ReviewOutcome, _inject_chain_targets
from core.audit.task_graph import TaskGraph


@pytest.mark.parametrize("functions,expected", [
    (["A.deleteUser"], []), (["unit.php:A.deleteUser"], []),
    (["A.getUserId"], ["unit.php:getUserId:3"]),
    (["unit.php:A.getUserId"], ["unit.php:getUserId:3"]),
    (["B.getUserId"], []), (["other.php:A.getUserId"], []),
    (["unit.php:A.getUserId:3"], ["unit.php:getUserId:3"]),
    (["A.getUserId:3"], ["unit.php:getUserId:3"]),
    (["unit.php:A.getUserId:99"], []),
    (None, ["unit.php:getUserId:3"]), ([], ["unit.php:getUserId:3"]),
])
def test_actual_php_target_caller_selection_fence(functions, expected):
    # Exact physical identities from public PHP program, no label/prompt.
    checklist = {"files": [{"path": "unit.php", "items": [
        {"name": "getUserId", "kind": "function", "line_start": 3,
         "line_end": 8, "metadata": {"class_name": "A"}},
        {"name": "deleteUser", "kind": "function", "line_start": 14,
         "line_end": 17, "metadata": {"class_name": "A"}},
    ]}]}
    edges = [{"caller_file": "unit.php", "caller": "getUserId",
              "callee_file": "unit.php", "callee": "deleteUser"}]
    original_edges = [dict(edge) for edge in edges]
    graph = TaskGraph.from_workqueue([], [])
    outcome = ReviewOutcome("unit.php", "deleteUser", "finding", "Owned trigger", line=14)
    count = _inject_chain_targets(outcome, graph, edges, checklist,
        occurrences={("unit.php", "getUserId"): 3, ("unit.php", "deleteUser"): 14},
        functions=functions, finding_priority=10.0)
    assert [task.key for task in graph.pop_ready(10)] == expected
    assert count == len(expected)
    assert edges == original_edges
    assert all("force_review" not in item for item in checklist["files"][0]["items"])


def test_actual_chain_callsite_passes_explicit_functions():
    body = ast.parse(inspect.getsource(orchestrator._review_one_function_impl))
    calls = [node for node in ast.walk(body) if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name) and node.func.id == "_inject_chain_targets"]
    assert len(calls) == 1
    selection = next(keyword.value for keyword in calls[0].keywords if keyword.arg == "functions")
    assert isinstance(selection, ast.Attribute) and selection.attr == "functions"
    assert isinstance(selection.value, ast.Name) and selection.value.id == "config"
