"""One fixed order for findings: by the place they point at.

Reports number findings by position. Scanners and packs run side by side and
finish in any order, so a position may only depend on the findings themselves.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from itertools import groupby
from typing import Any

from core.json import dumps_canonical

# The same fact has another name in the scanner, analysis and report rows.
_FILE = ("file", "file_path")
_LINE = ("line", "startLine", "start_line")
_COLUMN = ("start_column", "startColumn", "column")
_END_LINE = ("end_line", "endLine")
_END_COLUMN = ("end_column", "endColumn")
_ID = ("source_id", "finding_id", "id")
_LEVEL = ("scanner_level", "level")
# Where a finding stood in its input. That can change without the finding.
_POSITIONS = frozenset({"occurrence_ref", "sarif_run_index", "sarif_result_index"})


def _first(row: Mapping[str, Any], names: tuple[str, ...]) -> Any:
    return next((row[name] for name in names if row.get(name) not in (None, "")), None)


def _words(value: Any) -> str:
    return value if isinstance(value, str) else "" if value is None else repr(value)


def _number(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    # Scanner files may hold any JSON number, NaN and Infinity included.
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    return 0


def place_key(row: Mapping[str, Any]) -> tuple:
    """Sort key: file, line, rule, column, message, tool, end."""
    return (_words(_first(row, _FILE)), _number(_first(row, _LINE)), _words(row.get("rule_id")),
            _number(_first(row, _COLUMN)), _words(row.get("message")), _words(row.get("tool")),
            _number(_first(row, _END_LINE)), _number(_first(row, _END_COLUMN)))


def _content_key(row: Mapping[str, Any]) -> tuple:
    """What orders findings at one place. Only findings that are equal share it."""
    lasting = {name: value for name, value in row.items() if name not in _POSITIONS}
    return (_words(_first(row, _ID)), _words(_first(row, _LEVEL)), _words(row.get("cwe_id")),
            dumps_canonical(lasting), dumps_canonical(row))


def placed(rows: Sequence[Any], place: Callable[[Any], tuple] = place_key,
           content: Callable[[Any], tuple] = _content_key) -> list[int]:
    """The indexes of *rows* in the fixed order.

    *content* reads a whole row, so it is asked only for rows with equal places.
    """
    places = [place(row) for row in rows]
    result: list[int] = []
    for _place, group in groupby(sorted(range(len(rows)), key=places.__getitem__), places.__getitem__):
        same = list(group)
        result += sorted(same, key=lambda index: content(rows[index])) if len(same) > 1 else same
    return result


def in_place_order(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings in the order in which reports number them."""
    rows = list(findings)
    return [rows[index] for index in placed(rows)]


def place_numbers(findings: list[dict[str, Any]]) -> list[int]:
    """The number of each finding, for a list that is shown in another order."""
    numbers = [0] * len(findings)
    for number, index in enumerate(placed(findings), 1):
        numbers[index] = number
    return numbers
