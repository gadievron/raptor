"""Qualified tilde-prefixed names retain an identifier-start requirement."""

from pathlib import Path

import pytest

from core.audit import codeql_validation as validation


@pytest.fixture(autouse=True)
def original_module_origin():
    expected = Path(__file__).resolve().parents[1] / "codeql_validation.py"
    assert Path(validation.__file__).resolve() == expected


@pytest.mark.parametrize("label", ["source_function", "sink_function"])
@pytest.mark.parametrize("name", ["ns::~", "ns::~3", "a::b::~", "a::~3foo"])
def test_qualified_tilde_requires_an_identifier_start(name, label):
    with pytest.raises(ValueError, match=label):
        validation._validate_identifier(name, label)


@pytest.mark.parametrize("name", [
    "ns::~Widget", "ns::_", "ns::f", "a::b::~Widget", "ns::~_Widget",
    "ns::f<T>", "ns::f<unsigned int>",
])
def test_supported_qualified_spellings_and_terminal_boundary_remain(name):
    assert validation._validate_identifier(name, "source_function") is None
    with pytest.raises(ValueError, match="source_function"):
        validation._validate_identifier(name + "\n", "source_function")


@pytest.mark.parametrize("name", [
    "~", "~3", "ns::3foo", "ns::~~Widget", "ns::", "ns::f trailing",
])
def test_existing_refusals_remain(name):
    with pytest.raises(ValueError, match="source_function"):
        validation._validate_identifier(name, "source_function")
