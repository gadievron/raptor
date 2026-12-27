"""Caller checks decline unsigned nonzero literals without conversion facts."""

import pytest

from core.audit.api_boundary import Contract, _check_site, adjudicate_contract


@pytest.mark.parametrize(
    "argument, verdict, evidence",
    [
        pytest.param("-1u", "undecided", "unsigned literal; parameter conversion is not established", id="unsigned-int-nonzero"),
        pytest.param("-7U", "undecided", "unsigned literal; parameter conversion is not established", id="uppercase-unsigned-nonzero"),
        pytest.param("-1UL", "undecided", "unsigned literal; parameter conversion is not established", id="unsigned-long-nonzero"),
        pytest.param("-2ULL", "undecided", "unsigned literal; parameter conversion is not established", id="unsigned-long-long-nonzero"),
        pytest.param("-1L", "unguarded", "negative literal passed where the contract forbids it", id="signed-long-negative"),
        pytest.param("-1LL", "unguarded", "negative literal passed where the contract forbids it", id="signed-long-long-negative"),
        pytest.param("-0UL", "guarded", "non-negative integer literal", id="qualified-zero-first"),
        pytest.param("7u", "guarded", "non-negative integer literal", id="positive-unsigned-small"),
        pytest.param("-(1u)", "undecided", "no structural sign guard found in the window", id="unsupported-grouped-expression"),
    ],
)
def test_unsigned_negative_literal_conversion_boundary(argument, verdict, evidence):
    site = {"file": "calls.c", "caller": "caller", "line": 3,
            "code": f"accept({argument});", "args": [argument], "window": ""}
    check = _check_site(Contract("negative", "n", 0), site, "accept")
    assert (check.file, check.caller, check.line, check.code, check.argument) == (
        "calls.c", "caller", 3, f"accept({argument});", argument,
    )
    assert (check.verdict, check.grade, check.evidence) == (verdict, "structural", evidence)


@pytest.mark.parametrize(
    "argument, formal_type, verdict, outcome",
    [
        pytest.param("-1u", "unsigned int", "undecided", "inconclusive", id="public-matching-unsigned-int"),
        pytest.param("-1UL", "unsigned long", "undecided", "inconclusive", id="public-matching-unsigned-long"),
        pytest.param("-1L", "long", "unguarded", "confirmed", id="public-matching-signed-long"),
        pytest.param("-0u", "unsigned int", "guarded", "refuted", id="public-zero-first"),
        pytest.param("7u", "unsigned int", "guarded", "refuted", id="public-positive-unsigned-small"),
        pytest.param("value", "unsigned int", "undecided", "inconclusive", id="public-uncarried-variable-type"),
    ],
)
def test_public_unsigned_literal_refusal(tmp_path, argument, formal_type, verdict, outcome):
    source = (f"void accept({formal_type} n) {{ (void)n; }}\n"
              f"void caller({formal_type} value) {{\n"
              f"    accept({argument});\n"
              "}\n")
    (tmp_path / "calls.c").write_text(source)
    result = adjudicate_contract(tmp_path, "calls.c", "accept", Contract("negative", "n", 0))
    assert result.enumeration == "tree-scan"
    assert len(result.sites) == 1
    check = result.sites[0]
    assert (check.file, check.caller, check.line, check.argument, check.grade) == (
        "calls.c", "", 3, argument, "structural",
    )
    assert f"accept({argument});" in check.code
    assert check.verdict == verdict
    assert result.outcome == outcome
