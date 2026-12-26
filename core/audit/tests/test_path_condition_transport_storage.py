"""Admitted condition text reaches the existing JSON boundary unchanged.

Only the original payload-preparation expression and the codec run;
no sweep or solver call is made.
"""

import ast
from pathlib import Path

import pytest

from core.audit import path_feasibility as audit
from core.audit._json_protocol import MAX_REQUEST_BYTES, decode, encode


class ChangedString(str):
    def __str__(self) -> str:
        return "replacement"


class FalseTruth(str):
    def __bool__(self) -> bool:
        return False


class FalseLength(str):
    def __len__(self) -> int:
        return 0


@pytest.mark.parametrize("text_type", [ChangedString, FalseTruth, FalseLength, str])
@pytest.mark.parametrize("negated", [False, True])
@pytest.mark.parametrize("origin", ["direct", "trace"])
def test_transport_preserves_stored_text_and_public_identity(
    text_type: type[str], negated: bool, origin: str,
) -> None:
    value = text_type("Value > 0")
    if origin == "direct":
        condition = audit.PathCondition(value, negated=negated)
    else:
        condition = audit._extract_conditions_from_flow_trace({
            "path_conditions": [{"text": value, "negated": negated}],
        })[0]
    public = condition.to_smt_condition()
    assert (public if isinstance(public, str) else public["text"]) is value
    path = Path(audit.__file__)
    tree = ast.parse(path.read_text())
    target = next(node for node in tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == "check_path_feasibility")
    assignment = next(node for node in ast.walk(target)
                      if isinstance(node, ast.Assign)
                      and any(isinstance(name, ast.Name) and name.id == "smt_conditions"
                              for name in node.targets))
    namespace = {**vars(audit), "conditions": [condition]}
    payload = eval(compile(ast.Expression(assignment.value), str(path), "eval"), namespace)
    stored = payload[0]["text"] if negated else payload[0]
    expected = [{"text": "Value > 0", "negated": True}] if negated else ["Value > 0"]
    assert decode(encode({"conditions": payload}, MAX_REQUEST_BYTES), MAX_REQUEST_BYTES) == {
        "conditions": expected,
    }
    assert type(stored) is str
    assert condition.text is value
