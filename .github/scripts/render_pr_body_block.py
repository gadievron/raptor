#!/usr/bin/env python3
"""Render untrusted text as an inert fenced block for an auto-PR body.

The scheduled SCA refresh workflows embed upstream-derived text in the
pull-request bodies they open: typosquat candidate lists (names chosen
by whoever registers packages), per-source refresh logs and validation
verdicts (which quote upstream payload fragments on failure). Pasted
raw, that text renders as active markup in the very review surface
that exists to adjudicate it — a candidate name or log line carrying
``` breaks out of any fixed-length fence, and control/bidi characters
reorder or hide what the reviewer sees.

This helper renders such text inert before it joins a PR body:

* non-printables (ESC/CSI/OSC, C1, bidi overrides, ...) become visible
  ``\\xHH``/``\\uHHHH`` escapes via the
  ``core.security.log_sanitisation`` contract (newlines and tabs are
  structure, not smuggling vectors, and are preserved);
* total length is bounded with an explicit elision marker;
* the block is wrapped in a backtick fence computed to be LONGER than
  any backtick run inside the content, so no embedded line can close
  the fence early.

Prints the fenced block to stdout. A missing or empty input file
prints the ``--fallback`` text inside the fence instead (the workflows
treat absence as "status unavailable", never as an error).

Usage:
    python3 .github/scripts/render_pr_body_block.py \
        --file "$RUNNER_TEMP/refresh.log" \
        [--fallback '(content unavailable)'] [--max-chars N]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# .github/scripts/ → repo root. Same precedent as
# refresh_public_suffix_list.py: CI scripts run outside the launcher,
# so they locate the repo relative to themselves.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.security.log_sanitisation import escape_nonprintable  # noqa: E402

# PR-body budget for one embedded block. Lower would truncate
# legitimately long per-source refresh logs mid-diagnosis; higher
# risks breaching GitHub's 65536-character PR body limit once the
# surrounding prose and a SECOND block join it (the calibration PR
# embeds two blocks plus checklists).
DEFAULT_MAX_CHARS = 20000

ELISION_MARKER = "[... elided: block truncated at {limit} characters ...]"

# A fence must out-run every backtick run in the content; CommonMark's
# minimum fence is 3, so 4 keeps the output a fence even for
# backtick-free content while never shrinking below the content+1 rule.
MIN_FENCE = 4


def render_block(text: str, max_chars: int = DEFAULT_MAX_CHARS) -> str:
    """Return ``text`` as a fenced block no embedded line can escape."""
    escaped = escape_nonprintable(text, preserve_newlines=True)
    if len(escaped) > max_chars:
        escaped = (
            escaped[:max_chars]
            + "\n"
            + ELISION_MARKER.format(limit=max_chars)
        )
    longest_run = 0
    run = 0
    for ch in escaped:
        run = run + 1 if ch == "`" else 0
        longest_run = max(longest_run, run)
    fence = "`" * max(MIN_FENCE, longest_run + 1)
    return f"{fence}text\n{escaped}\n{fence}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True, help="input text file")
    parser.add_argument(
        "--fallback",
        default="(content unavailable)",
        help="text rendered when the input file is missing or empty",
    )
    parser.add_argument(
        "--max-chars", type=int, default=DEFAULT_MAX_CHARS,
        help="truncation bound with an explicit elision marker",
    )
    args = parser.parse_args(argv)

    path = Path(args.file)
    try:
        # errors="replace": a byte-garbled upstream log must still
        # render (replacement chars are data here, not a failure).
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    if not text.strip():
        text = args.fallback
    print(render_block(text, args.max_chars))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
