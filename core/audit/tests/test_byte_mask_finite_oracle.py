"""Finite mathematical byte-domain oracle for the original typed mask API.

Each row enumerates all256 values of its declared byte domain. C/CPP and
explicit LP64/i16 frames are balanced across numeric pairs, not a complete
cross-product. These are source-entry model checks, not C execution or ABI
inference. The retained original fixture uses real JSON/SMT/Z3.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import integer_comparison
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def diagnostic_pins():
    values = tuple(os.environ.get(key) for key in (
        "SMT_DIAGNOSTIC_MASK_SHA256", "SMT_DIAGNOSTIC_TYPES_SHA256", "SMT_DIAGNOSTIC_TEST_SHA256"))
    if all(value is None for value in values):
        return
    assert all(values), "diagnostic pins must be all absent or all supplied"
    audit = Path(integer_comparison.__file__).parent
    for path, expected in zip((audit / "integer_mask_comparison.py",
                               audit / "arithmetic_expression_types.py", Path(__file__)), values):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


@pytest.mark.parametrize("source_type,language,abi,mask,rhs", [
    pytest.param('signed char', 'c', 'lp64', 0, -1, id='signed-byte-c-lp64-mask0-rhsminus1'),
    pytest.param('signed char', 'cpp', 'i16', 0, 0, id='signed-byte-cpp-i16-mask0-rhs0'),
    pytest.param('signed char', 'c', 'lp64', 0, 1, id='signed-byte-c-lp64-mask0-rhs1'),
    pytest.param('signed char', 'cpp', 'i16', 0, 2, id='signed-byte-cpp-i16-mask0-rhs2'),
    pytest.param('signed char', 'c', 'lp64', 0, 128, id='signed-byte-c-lp64-mask0-rhs128'),
    pytest.param('signed char', 'cpp', 'i16', 0, 255, id='signed-byte-cpp-i16-mask0-rhs255'),
    pytest.param('signed char', 'c', 'lp64', 0, 256, id='signed-byte-c-lp64-mask0-rhs256'),
    pytest.param('signed char', 'cpp', 'lp64', 5, -1, id='signed-byte-cpp-lp64-mask5-rhsminus1'),
    pytest.param('signed char', 'c', 'i16', 5, 0, id='signed-byte-c-i16-mask5-rhs0'),
    pytest.param('signed char', 'cpp', 'lp64', 5, 1, id='signed-byte-cpp-lp64-mask5-rhs1'),
    pytest.param('signed char', 'c', 'i16', 5, 2, id='signed-byte-c-i16-mask5-rhs2'),
    pytest.param('signed char', 'cpp', 'lp64', 5, 128, id='signed-byte-cpp-lp64-mask5-rhs128'),
    pytest.param('signed char', 'c', 'i16', 5, 255, id='signed-byte-c-i16-mask5-rhs255'),
    pytest.param('signed char', 'cpp', 'lp64', 5, 256, id='signed-byte-cpp-lp64-mask5-rhs256'),
    pytest.param('signed char', 'c', 'i16', 128, -1, id='signed-byte-c-i16-mask128-rhsminus1'),
    pytest.param('signed char', 'cpp', 'lp64', 128, 0, id='signed-byte-cpp-lp64-mask128-rhs0'),
    pytest.param('signed char', 'c', 'i16', 128, 1, id='signed-byte-c-i16-mask128-rhs1'),
    pytest.param('signed char', 'cpp', 'lp64', 128, 2, id='signed-byte-cpp-lp64-mask128-rhs2'),
    pytest.param('signed char', 'c', 'i16', 128, 128, id='signed-byte-c-i16-mask128-rhs128'),
    pytest.param('signed char', 'cpp', 'lp64', 128, 255, id='signed-byte-cpp-lp64-mask128-rhs255'),
    pytest.param('signed char', 'c', 'i16', 128, 256, id='signed-byte-c-i16-mask128-rhs256'),
    pytest.param('signed char', 'cpp', 'i16', 255, -1, id='signed-byte-cpp-i16-mask255-rhsminus1'),
    pytest.param('signed char', 'c', 'lp64', 255, 0, id='signed-byte-c-lp64-mask255-rhs0'),
    pytest.param('signed char', 'cpp', 'i16', 255, 1, id='signed-byte-cpp-i16-mask255-rhs1'),
    pytest.param('signed char', 'c', 'lp64', 255, 2, id='signed-byte-c-lp64-mask255-rhs2'),
    pytest.param('signed char', 'cpp', 'i16', 255, 128, id='signed-byte-cpp-i16-mask255-rhs128'),
    pytest.param('signed char', 'c', 'lp64', 255, 255, id='signed-byte-c-lp64-mask255-rhs255'),
    pytest.param('signed char', 'cpp', 'i16', 255, 256, id='signed-byte-cpp-i16-mask255-rhs256'),
    pytest.param('unsigned char', 'cpp', 'lp64', 0, -1, id='unsigned-byte-cpp-lp64-mask0-rhsminus1'),
    pytest.param('unsigned char', 'c', 'i16', 0, 0, id='unsigned-byte-c-i16-mask0-rhs0'),
    pytest.param('unsigned char', 'cpp', 'lp64', 0, 1, id='unsigned-byte-cpp-lp64-mask0-rhs1'),
    pytest.param('unsigned char', 'c', 'i16', 0, 2, id='unsigned-byte-c-i16-mask0-rhs2'),
    pytest.param('unsigned char', 'cpp', 'lp64', 0, 128, id='unsigned-byte-cpp-lp64-mask0-rhs128'),
    pytest.param('unsigned char', 'c', 'i16', 0, 255, id='unsigned-byte-c-i16-mask0-rhs255'),
    pytest.param('unsigned char', 'cpp', 'lp64', 0, 256, id='unsigned-byte-cpp-lp64-mask0-rhs256'),
    pytest.param('unsigned char', 'c', 'i16', 5, -1, id='unsigned-byte-c-i16-mask5-rhsminus1'),
    pytest.param('unsigned char', 'cpp', 'lp64', 5, 0, id='unsigned-byte-cpp-lp64-mask5-rhs0'),
    pytest.param('unsigned char', 'c', 'i16', 5, 1, id='unsigned-byte-c-i16-mask5-rhs1'),
    pytest.param('unsigned char', 'cpp', 'lp64', 5, 2, id='unsigned-byte-cpp-lp64-mask5-rhs2'),
    pytest.param('unsigned char', 'c', 'i16', 5, 128, id='unsigned-byte-c-i16-mask5-rhs128'),
    pytest.param('unsigned char', 'cpp', 'lp64', 5, 255, id='unsigned-byte-cpp-lp64-mask5-rhs255'),
    pytest.param('unsigned char', 'c', 'i16', 5, 256, id='unsigned-byte-c-i16-mask5-rhs256'),
    pytest.param('unsigned char', 'cpp', 'i16', 128, -1, id='unsigned-byte-cpp-i16-mask128-rhsminus1'),
    pytest.param('unsigned char', 'c', 'lp64', 128, 0, id='unsigned-byte-c-lp64-mask128-rhs0'),
    pytest.param('unsigned char', 'cpp', 'i16', 128, 1, id='unsigned-byte-cpp-i16-mask128-rhs1'),
    pytest.param('unsigned char', 'c', 'lp64', 128, 2, id='unsigned-byte-c-lp64-mask128-rhs2'),
    pytest.param('unsigned char', 'cpp', 'i16', 128, 128, id='unsigned-byte-cpp-i16-mask128-rhs128'),
    pytest.param('unsigned char', 'c', 'lp64', 128, 255, id='unsigned-byte-c-lp64-mask128-rhs255'),
    pytest.param('unsigned char', 'cpp', 'i16', 128, 256, id='unsigned-byte-cpp-i16-mask128-rhs256'),
    pytest.param('unsigned char', 'c', 'lp64', 255, -1, id='unsigned-byte-c-lp64-mask255-rhsminus1'),
    pytest.param('unsigned char', 'cpp', 'i16', 255, 0, id='unsigned-byte-cpp-i16-mask255-rhs0'),
    pytest.param('unsigned char', 'c', 'lp64', 255, 1, id='unsigned-byte-c-lp64-mask255-rhs1'),
    pytest.param('unsigned char', 'cpp', 'i16', 255, 2, id='unsigned-byte-cpp-i16-mask255-rhs2'),
    pytest.param('unsigned char', 'c', 'lp64', 255, 128, id='unsigned-byte-c-lp64-mask255-rhs128'),
    pytest.param('unsigned char', 'cpp', 'i16', 255, 255, id='unsigned-byte-cpp-i16-mask255-rhs255'),
    pytest.param('unsigned char', 'c', 'lp64', 255, 256, id='unsigned-byte-c-lp64-mask255-rhs256'),

])
def test_complete_byte_domain_mask_claims(source_type, language, abi, mask, rhs):
    diagnostic_pins()
    # Python's ordinary integer & with a nonnegative low8 mask supplies a
    # mathematical oracle: it equals masking the promoted16/32-bit pattern.
    # In both explicit frames every signed/unsigned byte promotes to signed
    # int, which represents the entire byte domain and all these literals.
    domain = range(-128, 128) if source_type == "signed char" else range(0, 256)
    assert len(domain) == 256
    parser = _get_parser(language)
    assert parser is not None
    for operator in ("==", "!="):
        outcomes = {(value & mask) == rhs if operator == "==" else (value & mask) != rhs
                    for value in domain}
        assert outcomes and outcomes <= {False, True}
        expression = f"(n & {mask}) {operator} {rhs}"
        source = f"int Read({source_type} n){{if({expression})return 1;return 0;}}"
        assert not parser.parse(source.encode()).root_node.has_error, source
        for requested in (False, True):
            hypothesis = f"Comparison is always {'true' if requested else 'false'} in `{expression}`."
            result = integer_comparison.check_integer_comparison(
                source, hypothesis, language=language, integer_abi=abi)
            if outcomes == {requested}:
                assert result["comparison_status"] == "checked", result
                assert result["matches_claim"] is True and result["constant_truth"] is requested
                assert result["entry_witness_validated"] is True
                assert result["checked_property"] == "constant-mask-comparison"
                assert result["proof_scope"] == "function-entry-source-model"
            else:
                # A wrong constant claim and either claim of a mixed result
                # must never be proved. No completeness verdict is required.
                assert result["matches_claim"] is not True, result
