"""Raw quoted annotation text retains internal metadata separators."""

import pytest

from core.audit.path_feasibility import extract_conditions_from_annotation


@pytest.mark.parametrize("condition", [
    'tag == `first; second`',
    'tag == `first; "second"`',
    'tag == `first; // second`',
    'tag == `first; /* second`',
    'tag == `first; (second]`',
    'tag == `first;\nsecond`',
])
def test_raw_literal_internal_separator_is_preserved(condition: str) -> None:
    records = extract_conditions_from_annotation(
        {"path_conditions": condition + "; count > 0"},
    )
    assert [record.text for record in records] == [condition, "count > 0"]
    assert all(record.source == "annotation" for record in records)


def test_incomplete_raw_literal_retains_entire_record() -> None:
    text = 'first > 0; tag == `unfinished; second'
    records = extract_conditions_from_annotation({"path_conditions": text})
    assert [record.text for record in records] == [text]


def test_backticks_inside_ordinary_quoted_text_are_not_delimiters() -> None:
    condition = 'tag == "first`; second"'
    records = extract_conditions_from_annotation(
        {"path_conditions": condition + "; count > 0"},
    )
    assert [record.text for record in records] == [condition, "count > 0"]
