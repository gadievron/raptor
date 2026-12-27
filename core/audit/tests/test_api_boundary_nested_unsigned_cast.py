"""Caller cast presence does not establish a whole nonnegative argument."""

import pytest

from core.audit.api_boundary import Contract, _check_site, adjudicate_contract


@pytest.mark.parametrize(
    "argument, verdict, evidence",
    [
        pytest.param("((unsigned int)1) ? -1 : -2", "undecided", "unsigned cast; whole argument and parameter conversion are not established", id="cast-in-condition-negative-result"),
        pytest.param("(unsigned int)value", "undecided", "unsigned cast; whole argument and parameter conversion are not established", id="whole-cast-variable-unknown-conversion"),
        pytest.param("-1", "unguarded", "negative literal passed where the contract forbids it", id="signed-negative-literal"),
        pytest.param("0", "guarded", "non-negative integer literal", id="plain-zero"),
    ],
)
def test_unsigned_cast_argument_boundary(argument, verdict, evidence):
    site = {"file": "calls.c", "caller": "caller", "line": 3,
            "code": f"accept({argument});", "args": [argument], "window": ""}
    check = _check_site(Contract("negative", "n", 0), site, "accept")
    assert (check.file, check.caller, check.line, check.code, check.argument) == (
        "calls.c", "caller", 3, f"accept({argument});", argument,
    )
    assert check.grade == "structural"
    assert (check.verdict, check.evidence) == (verdict, evidence)


@pytest.mark.parametrize(
    "argument, verdict, outcome",
    [
        pytest.param("((unsigned int)1) ? -1 : -2", "undecided", "inconclusive", id="public-cast-in-condition-negative-result"),
        pytest.param("(unsigned int)value", "undecided", "inconclusive", id="public-whole-cast-variable-unknown-conversion"),
        pytest.param("-1", "unguarded", "confirmed", id="public-signed-negative-literal"),
        pytest.param("0", "guarded", "refuted", id="public-plain-zero"),
    ],
)
def test_public_unsigned_cast_argument_boundary(tmp_path, argument, verdict, outcome):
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
