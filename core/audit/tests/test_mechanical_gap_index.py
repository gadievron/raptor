"""Indexed gap lookups in the standing-Coccinelle lane keep the exact
semantics of the old linear whole-list scans.

``_run_mechanical_detectors`` used to rescan the entire gaps list once
per C file (for the per-file cache digest) and once per rule match (for
enclosing-function attribution) — O(c_files x gaps) + O(matches x gaps)
on repo-scale gap counts. Both now go through one ``_gaps_by_file``
indexing pass. These tests pin golden equivalence against verbatim
reimplementations of the old scans, including the edge cases the old
equality filters implied: missing ``file`` keys, explicit empty-string
files matched by an unresolvable match path, first-containing-span wins,
and falsy ``line_end`` widening.
"""

from __future__ import annotations

from typing import Any

from core.audit.detector_cache import gap_spans_digest
from core.audit.orchestrator import _enclosing_gap_name, _gaps_by_file

# Representative gap list: interleaved files (order inside a file must
# survive indexing), overlapping spans, a missing-file gap, an
# empty-string-file gap, a falsy line_end, and missing span keys.
_GAPS: list[dict[str, Any]] = [
    {"file": "a.c", "name": "first", "line_start": 10, "line_end": 20},
    {"file": "b.c", "name": "beta", "line_start": 1, "line_end": 5},
    {"file": "a.c", "name": "overlap", "line_start": 10, "line_end": 30},
    {"name": "nofile", "line_start": 1, "line_end": 99},
    {"file": "", "name": "emptyfile", "line_start": 1, "line_end": 99},
    {"file": "a.c", "name": "zero_end", "line_start": 40, "line_end": 0},
    {"file": "c.c", "name": "bare"},
]


def _old_file_gaps_digest(gaps: list[dict[str, Any]], src_fp: str) -> str:
    """Verbatim pre-index per-file digest input (the golden reference)."""
    return gap_spans_digest(g for g in gaps if g.get("file") == src_fp)


def _old_enclosing_name(
    gaps: list[dict[str, Any]], rel: str, f_line: int,
) -> str:
    """Verbatim pre-index per-match attribution scan."""
    func_name = ""
    for gap in gaps:
        if gap.get("file") != rel:
            continue
        gs = gap.get("line_start", 0)
        ge = gap.get("line_end", gs + 9999)
        if gs <= f_line <= (ge or gs + 9999):
            func_name = gap.get("name", "")
            break
    return func_name


class TestIndexedDigest:
    def test_digest_matches_linear_filter_per_file(self):
        index = _gaps_by_file(_GAPS)
        for src_fp in ("a.c", "b.c", "c.c", "", "missing.c"):
            assert gap_spans_digest(index.get(src_fp, ())) == \
                _old_file_gaps_digest(_GAPS, src_fp)

    def test_index_preserves_gap_list_order_within_a_file(self):
        index = _gaps_by_file(_GAPS)
        assert [g["name"] for g in index["a.c"]] == [
            "first", "overlap", "zero_end",
        ]
        # Missing-key gaps group under None, never under "".
        assert [g["name"] for g in index[None]] == ["nofile"]
        assert [g["name"] for g in index[""]] == ["emptyfile"]


class TestEnclosingAttribution:
    def test_matches_linear_scan_across_edge_cases(self):
        index = _gaps_by_file(_GAPS)
        probes = [
            ("a.c", 15),     # two containing spans: FIRST in list order
            ("a.c", 25),     # only the second span contains it
            ("a.c", 40),     # falsy line_end widens to start + 9999
            ("a.c", 9),      # before every span
            ("b.c", 3),
            ("c.c", 5),      # missing line_start/line_end defaults
            ("", 50),        # unresolvable match path vs empty-file gap
            ("missing.c", 1),
        ]
        for rel, line in probes:
            assert _enclosing_gap_name(index.get(rel, ()), line) == \
                _old_enclosing_name(_GAPS, rel, line), (rel, line)

    def test_first_containing_span_wins(self):
        index = _gaps_by_file(_GAPS)
        assert _enclosing_gap_name(index["a.c"], 15) == "first"

    def test_missing_file_gaps_never_match_a_string_path(self):
        index = _gaps_by_file(_GAPS)
        # The old filter compared gap.get("file") (None) != rel (str):
        # a missing-file gap can never attribute a match.
        assert _enclosing_gap_name(index.get("nofile", ()), 1) == ""
        assert _enclosing_gap_name(index.get("", ()), 50) == "emptyfile"
