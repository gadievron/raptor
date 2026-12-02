"""Bounded raw C source review, with no grammar or semantic assurance.

The two prefix layouts here describe demonstrated physical review candidates.
They do not assign meaning to annotations, expand macros or establish that a
compiler sees any particular function. Ordinary error-free admission is separate.
"""
from __future__ import annotations

from dataclasses import asdict
import json
import re

from .c_header_identity import CHeaderLimits, observe_c_function

SOURCE_REVIEW_ROLE = "SOURCE-REVIEW-ONLY"
MAX_SOURCE_BYTES = 1024 * 1024
MAX_REVIEW_BYTES = 64 * 1024
MAX_DESCRIPTOR_BYTES = 512 * 1024
_LIMITS = CHeaderLimits(source_bytes=MAX_SOURCE_BYTES)
# Physical header layouts only. Every admitted record still carries all errors
# and unknown semantics. In particular ERROR may cover `void`, not an annotation.
_PREFIXES = (
    re.compile(rb"static[ \t\r\n]+void[ \t\r\n]+__sched[ \t\r\n]+"),
    re.compile(rb"static[ \t\r\n]+__always_inline[ \t\r\n]+void[ \t\r\n]+"),
)
_LOSSES = (
    "c-header-parse-errors-retained",
    "c-grammar-completeness-unknown",
    "c-annotation-semantics-unknown",
    "c-preprocessor-semantics-unknown",
    "c-definition-availability-unknown",
    "c-control-flow-type-and-abi-unverified",
)


def _query_valid(source, name, line_start, line_end):
    return (type(source) is bytes and 0 < len(source) <= MAX_SOURCE_BYTES
            and type(name) is str and 0 < len(name) <= _LIMITS.identifier_chars
            and name.isidentifier() and type(line_start) is int and line_start > 0
            and (line_end is None or type(line_end) is int and line_end >= line_start))


def observe_c_source_review(tree, source: bytes, name: str, line_start: int,
                            line_end: int | None = None) -> dict | None:
    """Describe one exact raw-tree occurrence for source-only model review.

    Tree/source identity, literal body/declarator isolation, traversal bounds and
    malformed-header/body refusal are owned by the raw physical observer. An
    exact line pin selects a physical occurrence, never a preprocessed variant.
    """
    if not _query_valid(source, name, line_start, line_end):
        return None
    result = observe_c_function(tree, source, name, line_start=line_start, limits=_LIMITS)
    observed = result.observation
    if (result.status != "observed" or observed is None or not observed.header_errors
            or (line_end is not None and observed.line_end != line_end)
            or observed.review_end_byte - observed.review_start_byte > MAX_REVIEW_BYTES):
        return None
    prefix = source[observed.start_byte:observed.name_start_byte]
    if not any(pattern.fullmatch(prefix) for pattern in _PREFIXES):
        return None
    # JSON-native DATA only. Revalidation below reobserves fresh bytes and does
    # not reconstruct a compiler receipt, source custody or a verification fact.
    observation = asdict(observed)
    observation["header_errors"] = [asdict(item) for item in observed.header_errors]
    observation["opaque_header_identifiers"] = list(observed.opaque_header_identifiers)
    review_source = source[observed.review_start_byte:observed.review_end_byte].decode("utf-8")
    descriptor = {
        "version": 1,
        "role": SOURCE_REVIEW_ROLE,
        "observation": observation,
        "review_source": review_source,
        "losses": list(_LOSSES),
        "grammar_complete": False,
        "annotation_semantics_known": False,
        "preprocessor_semantics_known": False,
        "definition_availability_known": False,
        "compiler_verified": False,
        "cfg_verified": False,
        "types_verified": False,
        "abi_verified": False,
    }
    encoded = json.dumps(descriptor, ensure_ascii=True, allow_nan=False).encode("utf-8")
    return descriptor if len(encoded) <= MAX_DESCRIPTOR_BYTES else None


def capture_c_source_review(source: bytes, name: str, line_start: int,
                            line_end: int | None = None) -> dict | None:
    """Parse bounded original bytes; never run target code or a preprocessor."""
    if not _query_valid(source, name, line_start, line_end):
        return None
    try:
        source.decode("utf-8")
        from .extractors import _ts_parser_for
        parser = _ts_parser_for("c")
        if parser is None:
            return None
        tree = parser.parse(source)
    except (ImportError, AttributeError, ValueError, UnicodeError):
        return None
    return observe_c_source_review(tree, source, name, line_start, line_end)


def validate_c_source_review(descriptor: object, source: bytes, name: str,
                             line_start: int, line_end: int | None = None) -> bool:
    """Require exact fresh raw observation, including every explicit loss.

    Descriptor equality is strict JSON equality: bool/integer substitutions,
    added keys and silently dropped uncertainty do not pass. This comparison
    grants only bounded source-review admission, never semantic authority.
    """
    if type(descriptor) is not dict:
        return False
    try:
        # Do not serialise unbounded borrowed metadata before checking its raw
        # scalar/container shape. A retained descriptor has a fixed small tree.
        if (len(descriptor) != 13 or set(descriptor) != {
                "version", "role", "observation", "review_source", "losses",
                "grammar_complete", "annotation_semantics_known", "preprocessor_semantics_known",
                "definition_availability_known", "compiler_verified", "cfg_verified",
                "types_verified", "abi_verified"}
                or type(descriptor.get("review_source")) is not str
                or len(descriptor["review_source"]) > MAX_REVIEW_BYTES
                or type(descriptor.get("observation")) is not dict
                or len(descriptor["observation"]) > 32
                or type(descriptor.get("losses")) is not list
                or len(descriptor["losses"]) != len(_LOSSES)):
            return False
        # A fresh finite observation is the schema as well as the expected
        # identity. Compare borrowed values only within its bounded shape.
        fresh = capture_c_source_review(source, name, line_start, line_end)
        if fresh is None or not _same_json_value(descriptor, fresh):
            return False
        return True
    except (TypeError, ValueError, UnicodeError, RecursionError, OverflowError):
        return False


def _same_json_value(value, expected):
    """Bound by the trusted freshly produced schema before any deep encoding."""
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return (len(value) == len(expected) and value.keys() == expected.keys()
                and all(_same_json_value(value[key], item) for key, item in expected.items()))
    if type(expected) is list:
        return len(value) == len(expected) and all(_same_json_value(a, b) for a, b in zip(value, expected))
    if type(expected) is str:
        return len(value) == len(expected) and value == expected
    return type(expected) in (bool, int, type(None)) and value == expected
