"""Group entries in prompts sent to the local model."""

from core.testing.stand_in_model import _group_entries


def test_group_entries_keep_the_file_function_and_first_line():
    text = "1. a.py:one:3-6\n12. src:b.py:two_2:14-18\n13. incomplete"
    assert _group_entries(text) == [("a.py", "one", "3"), ("src:b.py", "two_2", "14")]


def test_unrelated_numbers_do_not_hide_the_next_group_entry():
    text = "0" * 100_000 + "\n10. unit.js:small:1-3"
    assert _group_entries(text) == [("unit.js", "small", "1")]
