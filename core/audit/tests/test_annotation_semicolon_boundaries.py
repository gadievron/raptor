"""Annotation separators do not split the contents of a condition."""

import pytest

from core.audit.path_feasibility import extract_conditions_from_annotation


@pytest.mark.parametrize("condition", [
    'tag == "a;b"',
    r'tag == "a\\\";b"',
    'tag == R"stop(a;b)stop"',
    'left /* note; retained */ == right',
    'left == right // note; retained\n',
    'accept(first; second)',
    'table[first; second] == value',
    'value == {first; second}',
])
def test_internal_semicolons_preserve_complete_condition(condition: str) -> None:
    records = extract_conditions_from_annotation({
        "path_conditions": condition + "; count > 0; ",
    })
    assert [record.text for record in records] == [condition.strip(), "count > 0"]
    assert all(record.source == "annotation" for record in records)


@pytest.mark.parametrize("text", [
    'first > 0; tag == "unfinished; value',
    'first > 0; accept(second; third',
    'first > 0; table[second); third',
    'first > 0; value /* unfinished; note',
])
def test_incomplete_lexical_structure_is_not_split_into_new_predicates(text: str) -> None:
    records = extract_conditions_from_annotation({"path_conditions": text})
    assert [record.text for record in records] == [text]
