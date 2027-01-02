"""Recognise calls that give memory or another resource back.

Whether such a call is right depends on the callers and on what happens to
the object afterwards, so no reading of the function alone can settle it.
Names decide: a wrong match only costs one review.
"""

from __future__ import annotations

import re

from core.audit.source_view import sanitized_view_with_status

_CALL = re.compile(r"(?<![\w$])([A-Za-z_]\w*)\s*\(")
_DELETE_OPERATOR = re.compile(r"(?<![\w$])(?<!operator )delete\b(?!\s*[;,)])")
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_RELEASE_WORDS = frozenset({
    "close", "closedir", "closefrom", "closelog", "closesocket", "dealloc",
    "deallocate", "decref", "destroy", "dispose", "free", "freeaddrinfo",
    "freeifaddrs", "freelocale", "munmap", "release", "unmap", "unpin", "unref",
})
#: Everyday words for other things outside C and C++ (``map.delete(key)``).
_C_RELEASE_WORDS = _RELEASE_WORDS | {"delete", "put"}
_OTHER_WORDS = frozenset({"carefree", "disclose", "enclose"})


def _releases(name: str, words: frozenset[str]) -> bool:
    return any(
        word in words or (word.endswith(("free", "close")) and word not in _OTHER_WORDS)
        for word in map(str.lower, _WORDS.findall(name))
    )


def calls_release_function(source: str, *, function: str, language: str) -> bool:
    """Whether the text of *function* calls a function that releases something."""
    if not source:
        return False
    view = sanitized_view_with_status(source, language=language)
    # Text that the lexer had to guess at may hide a call.
    text = source if view.ambiguous else view.text
    c_family = language in ("c", "cpp")
    if language == "cpp" and _DELETE_OPERATOR.search(text):
        return True
    words = _C_RELEASE_WORDS if c_family else _RELEASE_WORDS
    own = re.split(r"::|\.", function)[-1].lstrip("~")
    header = True
    for match in _CALL.finditer(text):
        name = match.group(1)
        if header and name == own:
            header = False  # The definition itself is no call.
            continue
        if _releases(name, words):
            return True
    return False
