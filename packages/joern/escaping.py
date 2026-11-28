"""Public anti-injection chokepoint for Joern/CPGQL query construction.

Every dynamic value interpolated into Scala/CPGQL query text — method
names, sink names, parameter names, file paths — must pass through
this module. It is deliberately public: consumers across ``core/audit``
(``_util``, ``joern_backend``, ``joern_verify``, ``sweep``,
``type_confusion``), ``core/orchestration`` (``joern_hunt``), and the
rest of ``packages/joern`` (``runner``, ``server``, ``semantics``,
``lang_config``) depend on these exact semantics. A private name would
tell maintainers "free to change", while a semantic change here
silently weakens escaping for every distant consumer — so the contract
below is the API, guarded by ``packages/joern/tests/test_escaping.py``.

Division of labour:

- :func:`validate_substitution_value` is the GATE — it rejects
  anything that is not a bare or dotted identifier, so quote-breakout,
  statement-splicing, and newline-smuggling payloads never reach a
  query template slot.
- :func:`escape_scala_string` is the BELT — defence in depth for
  values (such as filesystem paths) that legitimately carry characters
  the gate would reject, neutralising the Scala string-literal
  metacharacters.

Validated identifier slots should apply both (validate, then escape);
free-text slots like paths get the escape only and must land inside a
double-quoted Scala literal.
"""

from __future__ import annotations

import re

_IDENTIFIER_QUALIFIED_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
)


def validate_substitution_value(value: str) -> bool:
    """Gate a value destined for a Joern/CPGQL query template slot.

    Accepts ONLY bare identifiers (``parse_header``) and dotted
    qualified names (``java.lang.Runtime``) where every segment is
    ``[A-Za-z_][A-Za-z0-9_]*``. Everything else is rejected: the empty
    string, whitespace, quotes, backslashes, semicolons, parentheses,
    leading/trailing/doubled dots, ``$`` interpolation markers, and any
    control character — i.e. every character that could terminate a
    Scala string literal or splice additional statements into the
    rendered query.

    ``fullmatch``, not ``match`` — a ``$`` anchor alone admits a
    trailing newline, and one admitted name with a raw newline breaks
    out of the single-line literal it is substituted into.
    """
    if not value:
        return False
    return bool(_IDENTIFIER_QUALIFIED_RE.fullmatch(value))


def escape_scala_string(value: str) -> str:
    """Escape a value for a double-quoted Scala string-literal context.

    Neutralises, in this order (backslash FIRST, so later escapes are
    not themselves re-escaped):

    - ``\\`` → ``\\\\`` (escape-sequence smuggling)
    - ``"`` → ``\\"`` (literal breakout — the injection primitive)
    - ``\\n`` → ``\\\\n`` and ``\\r`` → ``\\\\r`` (line splitting: a raw
      newline ends the single-line literal AND splits the one-line
      ``MARKER:{json}`` record transport)

    Other control characters (tab included) pass through unchanged —
    they cannot terminate the literal. This is defence in depth behind
    :func:`validate_substitution_value`, and the only escape for
    free-text slots (file paths) that the gate cannot admit.
    """
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )
