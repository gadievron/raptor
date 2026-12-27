"""Template argument qualifications must not become a function's base name."""

from pathlib import Path

import pytest

from core.audit import codeql_validation as validation


@pytest.fixture(autouse=True)
def original_module_origin():
    expected = Path(__file__).resolve().parents[1] / "codeql_validation.py"
    assert Path(validation.__file__).resolve() == expected


@pytest.mark.parametrize(("name", "expected"), [
    ("ns::parse<types::Packet>", "parse"),
    ("load<std::uint8_t>", "load"),
    ("ns::merge<types::Packet, other::Item>", "merge"),
    ("ns::parse< const types::Packet >", "parse"),
])
def test_admitted_argument_qualifications_do_not_replace_function_name(name, expected):
    assert validation._validate_identifier(name, "source_function") is None
    assert validation._codeql_base_name(name) == expected


@pytest.mark.parametrize(("name", "expected"), [
    ("parse", "parse"), ("ns::parse", "parse"), ("~Parser", "~Parser"),
    ("ns::f<T>", "f"), ("ns::f<unsigned int>", "f"), ("ns::f< T >", "f"),
])
def test_existing_admitted_names_remain_precise(name, expected):
    assert validation._validate_identifier(name, "source_function") is None
    assert validation._codeql_base_name(name) == expected


@pytest.mark.parametrize(("name", "expected"), [
    ("f<T>::g", "g"), ("Box<types::Packet>::g", "g"), ("f<T>::g<U>", "g"),
])
def test_direct_normalizer_class_scope_contract_does_not_expand_validation(name, expected):
    with pytest.raises(ValueError):
        validation._validate_identifier(name, "source_function")
    assert validation._codeql_base_name(name) == expected


@pytest.mark.parametrize("name", [
    "ns::parse<types::Packet>\n", 'bad"name', "ns::f<types::Outer<Inner>>",
    "Box<T>::g", "f<", "f<T>>",
])
def test_unsupported_and_malformed_names_remain_refused(name):
    with pytest.raises(ValueError):
        validation._validate_identifier(name, "source_function")
