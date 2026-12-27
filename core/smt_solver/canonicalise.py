r"""English-aliased pre-canonicalisation for SMT encoder parsers.

LLM output frequently uses english operator phrases — "is greater than",
"equals", "is at least" — instead of the canonical symbolic forms.
This module applies a small ordered set of regex rewrites *before* the
parser sees the input, mapping common english forms to ``>``, ``<``,
``>=``, ``<=``, ``==``, ``!=`` (with NULL / 0 specialisations for the
``is null`` / ``is zero`` / ``is non-null`` / ``is non-zero`` family).

Coverage at a glance:
- Relational: ``is greater than``, ``is less than``, ``is at least``,
  ``is at most``, ``is greater than or equal to``, ``is less than or
  equal to``, ``exceeds``, ``below``, ``does not exceed``, ``up to``.
- Equality: ``equals``, ``is equal to``, ``is not equal to``,
  ``does not equal``.
- Null/zero: ``is null``, ``is zero``, ``is non-null``, ``is non-zero``
  (``-`` and a single space accepted between ``non`` and the noun).

Design intent:
- Rewrites are *additive*: phrases the per-parser grammar already
  recognises (notably one-gadget's native ``is writable`` suffix form
  and bracketed memory references like ``[rsp+0x8]``) are NOT touched
  here, so existing parse paths keep their dedicated rejection
  messages.  The exception is ``is null``: both encoders see the
  rewritten ``== NULL`` form first, but they encode it identically to
  the dedicated grammar would have done.
- Order matters — longer, more-specific phrases are tried before
  shorter ones (``is greater than or equal to`` before ``is greater
  than``; ``does not exceed`` before ``exceeds``).
- Word boundaries (``\b``) keep rewrites from firing inside
  identifiers (``equalsValue`` must NOT become ``==Value``).
- ``up to N`` is read as inclusive (``<= N``).  Some writers treat it
  as exclusive; the inclusive reading is the convention in maths/CS
  and is documented at the rewrite site.

Used by:
  packages/codeql/smt_path_validator.py :: _parse_condition
  packages/exploit_feasibility/smt_onegadget.py :: _parse_atom
"""

from __future__ import annotations

import re

from .call_arguments import non_code_spans

# (pattern, replacement) pairs.  Replacements include surrounding spaces
# because the english phrases don't always sit next to whitespace; the
# trailing collapse-whitespace pass tidies up.
#
# Order matters — rewrites are applied sequentially.  Longer, more-
# specific phrases must precede their shorter prefixes; otherwise the
# shorter pattern eats part of the longer one and leaves a malformed
# tail like ``is == to``.  In particular:
#   - ``is greater than or equal to`` before ``is greater than``
#   - ``does not exceed`` before ``exceeds``
#   - ``is non-null`` before ``is null``
_REWRITES: tuple[tuple[re.Pattern[str], str], ...] = (
    # Longer phrases first.
    (re.compile(r'\bis[ \t]+greater[ \t]+than[ \t]+or[ \t]+equal[ \t]+to\b', re.IGNORECASE), ' >= '),
    (re.compile(r'\bis[ \t]+less[ \t]+than[ \t]+or[ \t]+equal[ \t]+to\b',    re.IGNORECASE), ' <= '),
    (re.compile(r'\bis[ \t]+not[ \t]+equal[ \t]+to\b',                 re.IGNORECASE), ' != '),
    (re.compile(r'\bdoes[ \t]+not[ \t]+equal\b',                    re.IGNORECASE), ' != '),
    (re.compile(r'\bdoes[ \t]+not[ \t]+exceed\b',                   re.IGNORECASE), ' <= '),
    (re.compile(r'\bis[ \t]+at[ \t]+least\b',                       re.IGNORECASE), ' >= '),
    (re.compile(r'\bis[ \t]+at[ \t]+most\b',                        re.IGNORECASE), ' <= '),
    (re.compile(r'\bis[ \t]+greater[ \t]+than\b',                   re.IGNORECASE), ' > '),
    (re.compile(r'\bis[ \t]+less[ \t]+than\b',                      re.IGNORECASE), ' < '),
    (re.compile(r'\bis[ \t]+equal[ \t]+to\b',                       re.IGNORECASE), ' == '),
    # Negative null/zero forms before the positive ones.
    (re.compile(r'\bis[ \t]+non[- \t]?zero\b',                    re.IGNORECASE), ' != 0 '),
    (re.compile(r'\bis[ \t]+non[- \t]?null\b',                    re.IGNORECASE), ' != NULL '),
    # Positive forms — close the asymmetry with the negated counterparts
    # above.  Without these, a writer using ``ptr is null`` got an
    # ``UNRECOGNIZED_FORM`` rejection from the path validator (one_gadget
    # has its own native ``is NULL`` suffix grammar, but the rewrite is
    # semantically identical for it: both reach ``lhs == 0``).
    # Lookbehind requires a non-whitespace LHS before `is null` /
    # `is zero`. Pre-fix `is null` at the start of a line (or
    # surrounded by whitespace only — empty constraint cell, fragment
    # extracted from a longer prose) rewrote to ` == NULL `, an
    # operator-less expression that the downstream parser then
    # rejected with `UNRECOGNIZED_FORM` — but the operator's actual
    # input was visibly malformed and they got a misleading
    # "rewrite-then-parse failed" diagnostic instead of the more
    # helpful "missing left-hand side". With the lookbehind the
    # rewrite simply doesn't fire on lhs-less input; the original
    # `is null` reaches the parser unchanged and the unrecognised-
    # form rejection is keyed to the original token (operator can
    # find it in their source).
    (re.compile(r'(?<=\S)[ \t]+is[ \t]+null\b',                     re.IGNORECASE), ' == NULL '),
    (re.compile(r'(?<=\S)[ \t]+is[ \t]+zero\b',                     re.IGNORECASE), ' == 0 '),
    # ``up to N`` is read as inclusive (``<= N``) — the most common
    # convention in maths/CS, though some writers treat it as exclusive.
    # Document the choice rather than guess case-by-case.
    #
    # Pre-fix the rewrite was `\bup\s+to\b` (no follow-on constraint).
    # That fired on ANY `up to` in the input — including:
    #   * `pointer scaled up to 8 bytes`  → `pointer scaled <= 8 bytes`
    #     — the `up to` was DESCRIPTIVE, not relational.
    #   * `it goes up to a function called X` → `it goes <= a
    #     function called X`
    #   * `the buffer is sized up to allow growth` → `the buffer is
    #     sized <= allow growth`
    # The relational rewrite ate narrative text and corrupted the
    # downstream parser's view of the condition.
    #
    # Require a numeric literal (decimal or hex) AFTER `up to` so the
    # rewrite only fires when the canonical form is unambiguous.
    # Lookahead (`(?=...)`) keeps the literal AS the next token for
    # the parser. Loses some legitimate non-numeric cases (`up to N`
    # with `N` as a variable) — those callers should write `<= N`
    # directly.
    (re.compile(r'\bup[ \t]+to(?=[ \t]+(?:0x[0-9a-f]+|\d))',        re.IGNORECASE), ' <= '),
)

MAX_CANONICALISE_CHARS = 256 * 1024

_WHITESPACE_RUN = re.compile(r'[ \t]+')


# Consume both whitespace boundaries in one pass. A word used as the
# right operand must not be reconsidered as another English operator.
_WORD_OPERATORS = {'equals': '==', 'exceeds': '>', 'below': '<'}
_WORD_OPERATOR_RE = re.compile(
    r'(?<=[A-Za-z0-9_)\]])[ \t]+(equals|exceeds|below)[ \t]+'
    r'(?=[A-Za-z0-9_(\[+\-])', re.IGNORECASE,
)
_GROUPED_NAMES = re.compile(r'[ \t]*[A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*)*[ \t]*')


def _rewrite_word_operators(code: str, protected_spans=()) -> str:
    # Guard context spans comments without changing raw match eligibility.
    # Literal contents cannot supply parentheses or grouped type names.
    masked_context = list(code)
    for start, end, comment in protected_spans:
        for index in range(start, end):
            if code[index] not in '\r\n':
                masked_context[index] = ' ' if comment else '~'
    context = ''.join(masked_context)

    # A grouped name followed by an alias and unary +/- or a call is also
    # a possible C cast: `(Type) equals - 1` or `(Type) equals (1)`.
    # Preserve that ambiguity for the parser instead of inventing a
    # comparison with an operand named Type.
    opens = []
    matching_open = {}
    for index, char in enumerate(context):
        if char == '(':
            opens.append(index)
        elif char == ')' and opens:
            matching_open[index] = opens.pop()

    last_actual_rewrite = -1
    protected_index = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal last_actual_rewrite, protected_index
        # Include both immediate operand characters, just as a code-piece
        # match must have its lookbehind and lookahead inside that piece.
        first = match.start() - 1
        after = match.end() + 1
        while (
            protected_index < len(protected_spans)
            and protected_spans[protected_index][1] <= first
        ):
            protected_index += 1
        if (
            protected_index < len(protected_spans)
            and protected_spans[protected_index][0] < after
        ):
            return match.group()
        left = first
        if code[left] == ')' and code[match.end()] in '+-(':
            opening = matching_open.get(left)
            if (
                opening is not None
                and _GROUPED_NAMES.fullmatch(context, opening + 1, left)
                and not (opening < last_actual_rewrite < left)
            ):
                before = opening - 1
                while before >= 0 and context[before] in ' \t':
                    before -= 1
                if before < 0 or not (context[before].isalnum() or context[before] in '_)]'):
                    return match.group()
        last_actual_rewrite = match.start()
        return ' ' + _WORD_OPERATORS[match.group(1).casefold()] + ' '

    return _WORD_OPERATOR_RE.sub(replace, code)


def canonicalise(text: str) -> str:
    r"""Rewrite common english operator aliases to canonical syntax.

    Oversized input raises ValueError; no prefix is returned. Rewrites
    consume horizontal whitespace only, preserving logical line boundaries.

    Idempotent: input that's already symbolic passes through unchanged
    (modulo whitespace collapse).

    Pre-fix the trailing whitespace collapse used `r'\s+'` which
    matches NEWLINES + tabs + spaces. Multi-line condition
    inputs — `_substitute_calls(_canonicalise(text), ...)` is
    called with whatever the caller hands it, including
    LLM-emitted JSON arrays where the parser has joined
    multiple distinct conditions with newlines — got their
    structural newlines collapsed into single spaces, merging
    independent conditions into one parser-confused glob:

        cond1: ``a > 0\nb > 0`` (two conditions)
        post-canonicalise: ``a > 0 b > 0`` (parser sees one
        malformed condition with two operands).

    Restrict the collapse to `[ \t]+` (spaces + tabs only) so
    newlines survive as logical separators. The downstream
    parsers tokenise per-line, so preserving the newline keeps
    the multi-condition structure intact. Internal multi-space
    runs from rewrite expansion still collapse fine.
    """
    text = str.__str__(text)
    # Refuse the complete input before scanning. A truncated prefix can
    # accidentally become a valid condition with different semantics.
    if len(text) > MAX_CANONICALISE_CHARS:
        raise ValueError(f"condition exceeds canonicalisation limit {MAX_CANONICALISE_CHARS}")
    out = text
    def rewrite_code(code):
        if code and not code.isspace():
            for pat, repl in _REWRITES:
                code = pat.sub(repl, code)
        return _WHITESPACE_RUN.sub(' ', code)

    # Keep literals and comments byte-for-byte. Their punctuation and
    # English text do not belong to the condition grammar.
    pieces = []
    protected_spans = []
    start = 0
    offset = 0
    for span in non_code_spans(out):
        code = rewrite_code(out[start:span.start])
        if start == 0:
            code = code.lstrip()
        pieces.append(code)
        offset += len(code)
        opaque = out[span.start:span.end]
        pieces.append(opaque)
        protected_spans.append((offset, offset + len(opaque), span.comment))
        offset += len(opaque)
        start = span.end
    # Trim only outer code, stopping at either protected boundary.
    tail = rewrite_code(out[start:]).rstrip()
    if start == 0:
        tail = tail.lstrip()
    pieces.append(tail)
    return _rewrite_word_operators(''.join(pieces), protected_spans)
