"""Release-only unlock scanning: hoisted precompiled patterns keep the
per-line loop's exact semantics.

The release-only heuristic in ``_check_early_release_c`` used to rebuild
the unlock vocabulary and recompile one regex per unlock name on EVERY
source line. The compiled scanners are now hoisted (and memoised per
vocabulary identity); these tests pin the behaviours the hoist must not
change: seed-then-vocab attribution order (list order, NOT leftmost
match in the line), the suffix forms, comment skipping, and golden
equivalence against a verbatim reimplementation of the old per-line loop.
"""

from __future__ import annotations

import re

import pytest

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")

from core.audit.condition_smt import (  # noqa: E402
    _LOCK_PAIRS,
    DomainVocabulary,
    _release_only_unlock_patterns,
    check_early_release,
)


def _old_release_only_scan(
    lines: list[str], vocab: DomainVocabulary,
) -> list[tuple[int, str, str]]:
    """Verbatim pre-hoist per-line loop (the golden reference)."""
    release_only: list[tuple[int, str, str]] = []
    for _i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        seed_unlocks = [u for _, u in _LOCK_PAIRS]
        vocab_unlocks = sorted(
            {r for _, r in vocab.lock_pairs} | vocab.lock_releases,
        )
        for unlock_name in seed_unlocks + vocab_unlocks:
            unlock_pat = re.compile(
                r"\b" + re.escape(unlock_name)
                + r"(?:_irq(?:restore)?|_bh)?\s*\(",
            )
            if unlock_pat.search(line):
                release_only.append((0, "caller_held", unlock_name))
                break
    return release_only


def _new_release_only_scan(
    lines: list[str], vocab: DomainVocabulary,
) -> list[tuple[int, str, str]]:
    """The hoisted scan exactly as _check_early_release_c now runs it."""
    release_only: list[tuple[int, str, str]] = []
    combined_unlock_pat, ordered_unlock_pats = _release_only_unlock_patterns(
        vocab.lock_pairs, vocab.lock_releases,
    )
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        if not combined_unlock_pat.search(line):
            continue
        for unlock_name, unlock_pat in ordered_unlock_pats:
            if unlock_pat.search(line):
                release_only.append((0, "caller_held", unlock_name))
                break
    return release_only


_VOCAB = DomainVocabulary(
    lock_releases=frozenset({"my_release", "aaa_drop_lock"}),
    lock_pairs=frozenset({("grab_ctx", "drop_ctx")}),
)

# Representative fixture: seed names, vocab names, suffix forms,
# comments, a line carrying BOTH a vocab and a seed unlock (list order
# vs leftmost-in-line), and non-matching noise.
_FIXTURE_LINES = [
    "int helper(struct s *p) {",
    "    my_release(&p->other);",
    "    v = p->field;",
    "    // spin_unlock(&p->lock);  commented out",
    "    /* mutex_unlock(&m); */",
    "    aaa_drop_lock(&p->aux); spin_unlock_irqrestore(&p->lock, flags);",
    "    drop_ctx(p);",
    "    read_unlock_bh(&p->rw);",
    "    no_unlock_here(p);",
    "    spin_unlocked = 1;",
    "    *v = 1;",
    "}",
]


class TestPatternBuilder:
    def test_seed_names_precede_sorted_vocab_names(self):
        combined, ordered = _release_only_unlock_patterns(
            _VOCAB.lock_pairs, _VOCAB.lock_releases,
        )
        names = [name for name, _ in ordered]
        seeds = [u for _, u in _LOCK_PAIRS]
        assert names == seeds + ["aaa_drop_lock", "drop_ctx", "my_release"]
        # Suffix forms accepted by both the combined pre-filter and the
        # per-name attribution patterns.
        for form in (
            "my_release(", "my_release_irq(", "my_release_irqrestore(",
            "my_release_bh(", "my_release (",
        ):
            assert combined.search(form)
            assert dict(ordered)["my_release"].search(form)
        # Word boundary: a prefixed identifier is not an unlock call.
        assert not combined.search("xmy_release(")
        # Assignment (no call parenthesis) is not an unlock call.
        assert not combined.search("my_released = 1;")

    def test_memoised_per_vocabulary_identity(self):
        first = _release_only_unlock_patterns(
            _VOCAB.lock_pairs, _VOCAB.lock_releases,
        )
        again = _release_only_unlock_patterns(
            _VOCAB.lock_pairs, _VOCAB.lock_releases,
        )
        assert first is again
        other = _release_only_unlock_patterns(frozenset(), frozenset())
        assert other is not first
        assert [n for n, _ in other[1]] == [u for _, u in _LOCK_PAIRS]


class TestGoldenEquivalence:
    def test_scan_matches_old_per_line_loop(self):
        assert (
            _new_release_only_scan(_FIXTURE_LINES, _VOCAB)
            == _old_release_only_scan(_FIXTURE_LINES, _VOCAB)
        )

    def test_scan_matches_with_empty_vocab(self):
        empty = DomainVocabulary()
        assert (
            _new_release_only_scan(_FIXTURE_LINES, empty)
            == _old_release_only_scan(_FIXTURE_LINES, empty)
        )

    def test_list_order_beats_leftmost_in_line(self):
        # Line 5 has the vocab name first in the line and the seed name
        # later: attribution must still pick the SEED name (list order),
        # exactly as the old loop did.
        scanned = _new_release_only_scan(_FIXTURE_LINES, _VOCAB)
        assert scanned == _old_release_only_scan(_FIXTURE_LINES, _VOCAB)
        assert ("caller_held", "spin_unlock") == scanned[1][1:]
        assert [name for _, _, name in scanned] == [
            "my_release",       # line 1: vocab-only line
            "spin_unlock",      # line 5: seed wins over leftmost vocab hit
            "drop_ctx",         # line 6: vocab pair release
            "read_unlock",      # line 7: seed with _bh suffix
        ]


class TestEndToEnd:
    def test_release_only_race_still_detected(self):
        # Caller-held lock: value read before the scope unlock, pointer
        # dereferenced after it — the release-only heuristic must still
        # produce the race verdict with the hoisted patterns.
        src = "\n".join(_FIXTURE_LINES)
        result = check_early_release(src, vocab=_VOCAB)
        assert result.early_release_found
        assert result.lock_type == "caller_held"
        assert result.variable == "v"

    def test_no_unlocks_is_not_applicable(self):
        src = "int helper(struct s *p) {\n    v = p->field;\n    return v;\n}"
        result = check_early_release(src, vocab=_VOCAB)
        assert not result.early_release_found
        assert not result.applicable
        assert result.reasoning == "no lock acquires found"
