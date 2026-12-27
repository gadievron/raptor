"""Numeric local-array admission controls in the public bounds API.

Excess initializer rows are C constraint violations, not valid executions.
Omitted designated bounds are deliberately outside the admitted model.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import array_bounds

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def diagnostic_pins():
    pins = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_SOURCE_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in pins):
        return
    assert all(pins), "diagnostic pins must all be absent or all supplied"
    for path, expected in zip((Path(array_bounds.__file__), Path(__file__)), pins):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def query(declaration, index):
    diagnostic_pins()
    source = ("int Read(int Index) { " + declaration
              + f" if(Index == {index}) return Data[Index]; return 0; }}")
    return array_bounds.check_array_bounds(
        source, "out-of-bounds read at `Data[Index]`",
        language="c", integer_abi="ilp32")


@pytest.mark.parametrize("declaration", [
    pytest.param("int Data[1]={0,0};", id="extent1-two-zeros"),
    pytest.param("int Data[2]={0,0,0};", id="extent2-three-zeros"),
    pytest.param("int Data[4]={0,0,0,0,0};", id="extent4-five-zeros"),
    pytest.param("int Data[1]={0,/*gap*/0};", id="comment-not-an-entry"),
])
def test_excess_scalar_zeros_are_unavailable(declaration):
    # Known initializer cardinality violation: no C execution is claimed.
    result = query(declaration, 0)
    assert result["array_bounds_status"] == "unavailable"
    assert result["violation"] is None


@pytest.mark.parametrize("declaration", [
    pytest.param("int Data[]={[0]=0};", id="omitted-designator-zero"),
    pytest.param("int Data[]={[9]=0};", id="omitted-designator-nine"),
])
def test_omitted_designated_extent_remains_unknown(declaration):
    # In C the respective extents are1 and10, not initializer entry count.
    # This API does not infer either omitted extent.
    result = query(declaration, 0)
    assert result["array_bounds_status"] == "unavailable"
    assert result["violation"] is None


@pytest.mark.parametrize("declaration,extent,index", [
    pytest.param("int Data[1]={0};", 1, 0, id="extent1-last-valid"),
    pytest.param("int Data[1]={0};", 1, 1, id="extent1-one-past"),
    pytest.param("int Data[2]={0,0};", 2, 1, id="extent2-full-last-valid"),
    pytest.param("int Data[2]={0,0};", 2, 2, id="extent2-full-one-past"),
    pytest.param("int Data[4]={0,/*gap*/0};", 4, 3, id="extent4-partial-last-valid"),
    pytest.param("int Data[4]={0,/*gap*/0};", 4, 4, id="extent4-partial-one-past"),
])
def test_supported_explicit_extents_keep_their_numeric_boundary(declaration, extent, index):
    # The source guard restricts the integer domain to exactly this index.
    # Ordinary mathematical range membership supplies the independent oracle.
    expected_violation = index not in range(extent)
    result = query(declaration, index)
    assert result["array_bounds_status"] == "checked"
    assert result["violation"] is expected_violation
