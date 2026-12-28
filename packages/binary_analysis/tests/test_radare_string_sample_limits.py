"""A disabled sample has no data and performs no sampling query."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from packages.binary_analysis.radare2_understand import BinaryContextMap, BinaryUnderstand


@pytest.mark.parametrize("limit", [-10, -1, 0])
def test_nonpositive_sample_limit_disables_sampling(tmp_path: Path, limit: int) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.strings_sample = ["previous sample"]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = json.dumps([{"string": text} for text in ["first string", "second string", "third string", "fourth string"]])
    with patch.object(understand, "_cmd_deg", return_value=payload) as query:
        understand._extract_strings(None, context, limit=limit)
    assert context.strings_sample == []
    query.assert_not_called()


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_positive_sample_limit_keeps_the_existing_query_and_bound(
    tmp_path: Path, limit: int,
) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    samples = ["first string", "second string", "third string"]
    payload = json.dumps([{"string": text} for text in samples])
    with patch.object(understand, "_cmd_deg", return_value=payload) as query:
        understand._extract_strings(None, context, limit=limit)
    assert context.strings_sample == samples[:limit]
    query.assert_called_once_with(
        None, context, "izj", understand._T_QUERY, what="string sample (izj)",
    )
