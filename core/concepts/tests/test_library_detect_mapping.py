"""Header-to-subtree mapping determinism.

``Path.glob`` yields filesystem order, which varies across hosts and
directory histories; the mapper takes the first match, so an unsorted
glob made the mapped subtree (and everything keyed off it) flap
between runs. The pin: with the same header present in several
subtrees, the pick is the lexicographically first, however the
directories were created.
"""

from __future__ import annotations

from pathlib import Path

from core.concepts.library_detect import _map_headers_to_subtrees


def _mk_header(root: Path, subtree: str, name: str) -> None:
    d = root / subtree
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("#pragma once\n", encoding="utf-8")


class TestMapHeadersToSubtrees:
    def test_multi_match_pick_is_lexicographic(self, tmp_path):
        # Created in reverse lexicographic order on purpose: a
        # filesystem that yields creation order would surface zeta
        # first without the sort.
        for subtree in ("zeta", "midl", "alpha"):
            _mk_header(tmp_path, subtree, "common.h")
        mapped = _map_headers_to_subtrees(
            {"common.h"}, "libdemo", tmp_path,
        )
        assert mapped == [(str(tmp_path / "alpha"), "libdemo_alpha")]

    def test_recursive_fallback_pick_is_lexicographic(self, tmp_path):
        # No depth-1 match: the ** fallback must be deterministic too.
        for subtree in ("zeta/inner", "alpha/inner"):
            _mk_header(tmp_path, subtree, "deep.h")
        mapped = _map_headers_to_subtrees(
            {"deep.h"}, "libdemo", tmp_path,
        )
        assert mapped == [(str(tmp_path / "alpha"), "libdemo_alpha")]
