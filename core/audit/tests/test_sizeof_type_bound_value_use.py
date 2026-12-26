"""C sizeof type bounds supply a value only when the resulting type needs it.

Inert abstract type names only. No pointer object, dereference, allocation,
layout size, alias binding or source execution is modeled. Absence of a wide
operand diagnostic does not establish that the sizeof result fits unsigned char.
Uses original C parser/API and owned JSON/SMT fixture, not a sandbox proof.
"""
import hashlib
import os
from pathlib import Path

import pytest

from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser
from core.audit.initializer import initializer_may_use_value
from core.audit.narrowing_guards import _nodes

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess", "optional_diagnostic_pins")


@pytest.fixture
def optional_diagnostic_pins():
    names = ("SMT_SIZEOF_BOUND_ROOT", "SMT_SIZEOF_BOUND_CONDITION_SHA", "SMT_SIZEOF_BOUND_GUARDS_SHA", "SMT_SIZEOF_BOUND_INITIALIZER_SHA", "SMT_SIZEOF_BOUND_TEST_SHA")
    present = [name in os.environ for name in names]
    if not any(present):
        return
    assert all(present), "partial diagnostic pins must refuse"
    root = Path(os.environ[names[0]]).resolve(strict=True)
    source = root / "core/audit/condition_smt.py"
    assert Path(condition_smt.__file__).resolve(strict=True) == source.resolve(strict=True)
    initializer_file = Path(initializer_may_use_value.__code__.co_filename).resolve(strict=True)
    assert initializer_file == (root / "core/audit/initializer.py").resolve(strict=True)
    for path, name in ((source, names[1]), (root / "core/audit/narrowing_guards.py", names[2]), (initializer_file, names[3]), (Path(__file__), names[4])):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == os.environ[name]


def code(expression, tail=""):
    return f"void Read(unsigned long long wide) {{\n  unsigned char out = {expression};\n{tail}}}\n"


def query(expression, tail=""):
    source = code(expression, tail)
    parser = _get_parser("c")
    assert parser is not None, "required original C grammar unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language="c")



def out_initializer_value(expression):
    data = code(expression).encode()
    parser = _get_parser("c")
    assert parser is not None, "required original C grammar unavailable"
    root = parser.parse(data).root_node
    assert not root.has_error, data
    selected = []
    for node in _nodes(root):
        if node.type != "init_declarator":
            continue
        name = node.child_by_field_name("declarator")
        if name is not None and name.type == "identifier" and data[name.start_byte:name.end_byte] == b"out":
            selected.append(node)
    assert len(selected) == 1, "one original parsed out initializer required"
    value = selected[0].child_by_field_name("value")
    assert value is not None
    return value, data


@pytest.mark.parametrize("expression,possible_wide_result", [
    pytest.param("sizeof(int (*)[wide])", False, id="pointer-to-variable-array"),
    pytest.param("sizeof(int [wide])", True, id="variable-array-of-int"),
    pytest.param("sizeof(int *[wide])", True, id="variable-array-of-pointer-elements"),
    pytest.param("sizeof(int (*[2])[wide])", False, id="fixed-array-of-pointers-to-variable-array"),
    pytest.param("sizeof(int (*[wide])[2])", True, id="variable-array-of-pointers-to-fixed-array"),
    pytest.param("sizeof(wide)", False, id="scalar-sizeof-control"),
    pytest.param("wide", True, id="bare-wide-control"),
])
def test_original_api_borrows_only_result_dependent_type_bounds(expression, possible_wide_result):
    result = query(expression)
    # Pointer-to-array size and a fixed count of such pointer elements do not
    # depend on the pointed-to array bound. Conversely a VLA object count can
    # affect sizeof. Neither fact provides a pointer byte count or proves
    # destination fit; this assertion characterizes wide-value extraction only.
    assert result.narrowing_found is possible_wide_result, result.reasoning
    value, data = out_initializer_value(expression)
    assert initializer_may_use_value(value, data, "wide", language="c") is possible_wide_result
    if not possible_wide_result:
        assert result.witness is None and result.solver_status is None


@pytest.mark.parametrize("expression", [
    pytest.param("sizeof(int (*)[wide])", id="pointer-bound"),
    pytest.param("sizeof(int (*[2])[wide])", id="fixed-array-pointer-bound"),
    pytest.param("sizeof(wide)", id="scalar-sizeof"),
])
def test_independent_raw_conversion_after_type_metadata_remains_a_candidate(expression):
    result = query(expression, tail="  unsigned char later = wide;\n")
    assert result.narrowing_found, result.reasoning
    assert result.assign_line == 3


@pytest.mark.parametrize("expression,expected", [
    pytest.param("sizeof(int (*)[wide])", "inconclusive", id="pointer-bound"),
    pytest.param("sizeof(int [wide])", "confirmed", id="variable-int-array"),
    pytest.param("sizeof(int *[wide])", "confirmed", id="variable-pointer-element-array"),
    pytest.param("sizeof(int (*[2])[wide])", "inconclusive", id="fixed-array-pointer-bound"),
    pytest.param("wide", "confirmed", id="bare-wide"),
])
def test_actual_sweep_retains_only_diagnostic_value_use_scope(expression, expected):
    query(expression)
    result = sweep._run_smt_verb_inner(file_path="bounds.c", function_name="Read", verb="check-integer-narrowing", source=code(expression), hypothesis="sizeof type-bound value use")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
