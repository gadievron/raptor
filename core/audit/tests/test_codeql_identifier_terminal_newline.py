"""Complete name validation before CodeQL query construction."""

from pathlib import Path

import pytest

from core.audit import codeql_validation as validation


@pytest.fixture(autouse=True)
def original_module_origin():
    expected = Path(__file__).resolve().parents[1] / "codeql_validation.py"
    assert Path(validation.__file__).resolve() == expected


@pytest.mark.parametrize("label", ["source_function", "sink_function"])
@pytest.mark.parametrize("name", [
    "parse_header", "ns::parse_header", "~Object", "ns::~Object",
    "f<T>", "f<const T &>", "ns::f<T,\n U*>",
])
def test_supported_name_rejects_an_appended_terminal_lf(name, label):
    assert validation._validate_identifier(name, label) is None
    with pytest.raises(ValueError, match=label):
        validation._validate_identifier(name + "\n", label)


@pytest.mark.parametrize("name", [
    "", 'bad"name', "ns::f\nextra", "ns::f\r\n", "f<T>::g",
    "operator+", "ns::::f", "a b", "a.b", "3f", "\n",
])
def test_existing_unsupported_spellings_remain_rejected(name):
    with pytest.raises(ValueError, match="source_function"):
        validation._validate_identifier(name, "source_function")


@pytest.mark.parametrize("name", ["f<const T &>", "ns::f<T,\n U*>"])
def test_internal_template_whitespace_preserves_base_name(name):
    assert validation._validate_identifier(name, "source_function") is None
    assert validation._codeql_base_name(name) == "f"
