"""Scalar negative-value obligations distinguish zero from negative magnitude."""

import pytest

from core.audit.api_boundary import Contract, _check_site, adjudicate_contract


@pytest.mark.parametrize(
    "argument, verdict, evidence",
    [
        pytest.param("-0", "guarded", "non-negative integer literal", id="minus-zero"),
        pytest.param("- 00", "guarded", "non-negative integer literal", id="spaced-zero-digits"),
        pytest.param("-0u", "guarded", "non-negative integer literal", id="unsigned-zero"),
        pytest.param("-0LL", "guarded", "non-negative integer literal", id="long-long-zero"),
        pytest.param("0", "guarded", "non-negative integer literal", id="ordinary-zero"),
        pytest.param("17", "guarded", "non-negative integer literal", id="positive-literal"),
        pytest.param("-1", "unguarded", "negative literal passed where the contract forbids it", id="negative-one"),
        pytest.param("-25", "unguarded", "negative literal passed where the contract forbids it", id="negative-nonzero"),
        pytest.param("value", "undecided", "no structural sign guard found in the window", id="unknown-scalar"),
        pytest.param("+0", "undecided", "no structural sign guard found in the window", id="unsupported-plus-form"),
    ],
)
def test_negative_literal_site(argument, verdict, evidence):
    site = {"file": "calls.c", "caller": "caller", "line": 3,
            "code": f"accept({argument});", "args": [argument], "window": ""}
    check = _check_site(Contract("negative", "n", 0), site, "accept")
    assert (check.file, check.caller, check.line, check.code, check.argument) == (
        "calls.c", "caller", 3, f"accept({argument});", argument,
    )
    assert (check.verdict, check.grade, check.evidence) == (verdict, "structural", evidence)


def test_missing_argument_remains_undecided():
    check = _check_site(Contract("negative", "n", 0),
                        {"file": "calls.c", "caller": "caller", "line": 3,
                         "code": "accept();", "args": []}, "accept")
    assert (check.file, check.caller, check.line, check.argument) == ("calls.c", "caller", 3, "")
    assert check.verdict == "undecided"
    assert check.evidence == "call passes 0 argument(s); parameter #1 not present"


@pytest.mark.parametrize(
    "argument, outcome, verdict",
    [
        pytest.param("-0", "refuted", "guarded", id="public-minus-zero"),
        pytest.param("- 00", "refuted", "guarded", id="public-spaced-zero"),
        pytest.param("-0u", "refuted", "guarded", id="public-unsigned-zero"),
        pytest.param("0", "refuted", "guarded", id="public-ordinary-zero"),
        pytest.param("-1", "confirmed", "unguarded", id="public-negative-one"),
        pytest.param("value", "inconclusive", "undecided", id="public-unknown-scalar"),
        pytest.param("+0", "inconclusive", "undecided", id="public-unsupported-plus"),
    ],
)
def test_public_negative_contract_uses_actual_site(tmp_path, argument, outcome, verdict):
    source = ("void accept(int n) { (void)n; }\n"
              "void caller(int value) {\n"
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
