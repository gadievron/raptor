"""Constant maps resolve identifier operands without rewriting grammar tokens.

Inputs are ordinary JSON objects at the public host API boundary. No automatic
source producer is assumed to emit invalid keys. Integer constraints describe
the bridge model, not C conversions, source reachability or source safety.
"""
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.audit import condition_smt
from core.audit.condition_extraction import GuardCondition
from core.audit.guard_integer_constraints import integer_conjunction

pytestmark = pytest.mark.usefixtures("optional_diagnostic_pins")


@pytest.fixture
def optional_diagnostic_pins():
    names = ("SMT_CONSTANT_KEYS_ROOT", "SMT_CONSTANT_KEYS_GRAMMAR_SHA", "SMT_CONSTANT_KEYS_CONDITION_SHA", "SMT_CONSTANT_KEYS_TEST_SHA")
    present = [name in os.environ for name in names]
    if not any(present):
        return
    assert all(present), "partial diagnostic pins must refuse"
    root = Path(os.environ[names[0]]).resolve(strict=True)
    grammar = Path(integer_conjunction.__code__.co_filename).resolve(strict=True)
    assert grammar == (root / "core/audit/guard_integer_constraints.py").resolve(strict=True)
    condition = Path(condition_smt.__file__).resolve(strict=True)
    assert condition == (root / "core/audit/condition_smt.py").resolve(strict=True)
    for path, name in ((grammar, names[1]), (condition, names[2]), (Path(__file__), names[3])):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == os.environ[name]


def public_map(value):
    # Exercise plain JSON data, not a custom mapping or overloaded token object.
    return json.loads(json.dumps(value))


@pytest.mark.parametrize("text,constants,expected", [
    pytest.param("n < 10", {"10": "0"}, [("n", "<", 10)], id="decimal-token"),
    pytest.param("n > -10", {"-10": "0"}, [("n", ">", -10)], id="negative-token"),
    pytest.param("n <= 0xA", {"0xA": "0"}, [("n", "<=", 10)], id="hex-token"),
    pytest.param("10 > n", {"10": "0"}, [("n", "<", 10)], id="reversed-literal"),
    pytest.param("n >= 0", {"0": "-1"}, [("n", ">=", 0)], id="zero-token"),
])
def test_constant_keys_cannot_replace_source_integer_tokens(text, constants, expected):
    assert integer_conjunction(text, public_map(constants)) == expected


@pytest.mark.parametrize("text,key", [
    pytest.param("n < )", ")", id="closing-parenthesis"),
    pytest.param("n < (", "(", id="opening-parenthesis"),
    pytest.param("n < <", "<", id="comparison-as-operand"),
    pytest.param("n < &&", "&&", id="symbol-conjunction-as-operand"),
    pytest.param("n < and", "and", id="reserved-and"),
    pytest.param("n < or", "or", id="reserved-or"),
    pytest.param("n < not", "not", id="reserved-not"),
])
def test_invalid_operand_tokens_cannot_be_repaired_by_constant_keys(text, key):
    assert integer_conjunction(text, public_map({key: "0"})) is None


@pytest.mark.parametrize("text,constants,expected", [
    pytest.param("n < LIMIT", {"LIMIT": "10"}, [("n", "<", 10)], id="named-bound"),
    pytest.param("limits.MAX > n", {"limits.MAX": "10"}, [("n", "<", 10)], id="qualified-reversed-bound"),
    pytest.param("n < LIMIT_LONG", {"LIMIT": "0", "LIMIT_LONG": "10"}, [("n", "<", 10)], id="whole-key-prefix-identity"),
])
def test_identifier_constant_substitution_retains_its_contract(text, constants, expected):
    assert integer_conjunction(text, public_map(constants)) == expected


@pytest.mark.parametrize("value", [
    pytest.param("10U", id="literal-suffix"),
    pytest.param("10 && n < 0", id="replacement-code"),
    pytest.param(10, id="json-number-not-integer-text"),
])
def test_named_constant_values_remain_complete_integer_text(value):
    assert integer_conjunction("n < LIMIT", public_map({"LIMIT": value})) is None


def test_substitution_does_not_accept_an_incomplete_expression():
    assert integer_conjunction("n < LIMIT trailing", public_map({"LIMIT": "10"})) is None


@pytest.mark.usefixtures("owned_smt_subprocess")
def test_literal_key_cannot_manufacture_a_numeric_consumer_contradiction():
    constants = public_map({"10": "0"})
    guards = [
        GuardCondition(text="n >= 0", category="bounds", polarity="required", line=1, concrete_values=constants),
        GuardCondition(text="n < 10", category="bounds", polarity="required", line=2, concrete_values=constants),
    ]
    constraints = [condition_smt._constraints_for_guard(guard) for guard in guards]
    # Query the original consumer even on the before implementation: an earlier
    # atom assertion must not prevent observing the public feasibility result.
    result = condition_smt.check_path_feasibility(guards)
    assert 0 >= 0 and 0 < 10  # n=0 satisfies the unchanged source constraints.
    assert result.feasible is True, result.reasoning
    assert result.oracle_scope == "integer-constraints" and result.guard_count == 2
    assert all(group is not None for group in constraints)
    assert [[(atom.variable, atom.operator, atom.bound_value) for atom in group] for group in constraints] == [
        [("n", ">=", 0)], [("n", "<", 10)],
    ]
