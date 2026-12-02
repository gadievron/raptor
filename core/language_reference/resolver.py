"""Bounded demand lookup over reviewed, immutable language reference entries."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Literal


@dataclass(frozen=True)
class ReferenceContext:
    """Configured facts, supplied by the pipeline rather than the reviewer.

    A source suffix or binary ABI does not establish a language edition.
    Unknown edition returns conditional material, never a guessed mode.
    """

    language: str
    edition: str | None = None


@dataclass(frozen=True)
class ReferenceEntry:
    entry_id: str
    version: int
    language: str
    editions: tuple[str, ...]
    title: str
    topics: tuple[str, ...]
    summary: str
    rule: str
    conditions: tuple[str, ...]
    required_target_facts: tuple[str, ...]
    citations: tuple[str, ...]
    prerequisites: tuple[str, ...] = ()
    examples: tuple[str, ...] = ()

    def render_core(self) -> str:
        """One indivisible prompt unit; fitting must not slice its conditions."""
        return "\n".join((
            f"{self.entry_id} v{self.version}: {self.title}",
            f"Applicability: {self.language}; editions: {', '.join(self.editions)}.",
            self.rule,
            "Conditions: " + " ".join(self.conditions),
            "Target facts needed: " + "; ".join(self.required_target_facts),
            "Source: " + "; ".join(self.citations),
            *(("Original examples (illustrative, not target evidence):\n" + "\n".join(self.examples),)
              if self.examples else ()),
        ))


@dataclass(frozen=True)
class ReferenceAnswer:
    request_id: str
    status: Literal["answered", "needs_target_facts", "ambiguous", "unsupported"]
    entries: tuple[ReferenceEntry, ...] = ()
    reason: str = ""
    missing_facts: tuple[str, ...] = ()
    pack_version: str = "c-integers-2"
    # Presentation provenance only, never applicability or delivery authority.
    selection_origin: Literal["requested", "initial"] = "requested"
    selection_kind: Literal["topic", "entry_id"] = "topic"
    # Labels of supplied material, never a claim about the reviewed target.
    representation: Literal["language-reference"] = field(default="language-reference", init=False)
    applicability_domain: Literal["source-language"] = field(default="source-language", init=False)
    correspondence_ids: tuple[str, ...] = field(default=(), init=False)

    def material_envelope(self) -> dict:
        """This resolver never issues source/build/module correspondence."""
        return {"representation": self.representation, "applicability_domain": self.applicability_domain,
                "correspondence_ids": list(self.correspondence_ids)}


_TOKEN = re.compile(r"[a-z0-9_]+")
_MAX_TOPIC_CHARS = 512
_MAX_ENTRY_ID_CHARS = 96
_MAX_CANDIDATES = 3
_MAX_PACK_ENTRIES = 256
_STOP_WORDS = frozenset((
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does",
    "for", "from", "how", "i", "in", "is", "it", "of", "on", "or", "that",
    "the", "their", "these", "this", "to", "what", "when", "which", "with",
))


def _tokens(text: str) -> frozenset[str]:
    return frozenset(_TOKEN.findall(text.casefold())) - _STOP_WORDS


def reference_packs() -> tuple[tuple[str, tuple[ReferenceEntry, ...]], ...]:
    """One owned catalogue for lookup, delivered-input checks and resume.

    Existing C and Python entries retain their identity; their enlarged
    packs have successor versions. Other languages have separate pack labels.
    A changed entry or example is part of the cache and rendered identity.
    """
    from .c_integer import ENTRIES
    from . import python_library, security_notes

    def validate_entries(entries):
        if (not isinstance(entries, tuple) or len(entries) > _MAX_PACK_ENTRIES
                or any(not isinstance(entry, ReferenceEntry) for entry in entries)):
            raise ValueError("reference pack is outside immutable bounds")

    # Validate raw owners before composition or reading member attributes.
    # In particular, a mutable catalogue must never be repaired by tuple().
    entries: tuple[ReferenceEntry, ...]
    for entries in (ENTRIES, python_library.ENTRIES, security_notes.ENTRIES):
        validate_entries(entries)
    labels = security_notes.PACK_VERSIONS
    if (not isinstance(labels, tuple) or len(labels) > 32
            or any(not isinstance(row, tuple) or len(row) != 2
                   or any(not isinstance(value, str) or not value for value in row)
                   for row in labels)):
        raise ValueError("invalid reference pack labels")
    notes = {language: tuple(e for e in security_notes.ENTRIES if e.language == language)
             for language in dict.fromkeys(e.language for e in security_notes.ENTRIES)}
    packs = (
        (ReferenceAnswer("", "unsupported").pack_version, ENTRIES + notes["c"]),
        (python_library.PACK_VERSION, python_library.ENTRIES + notes["python"]),
        *((version, notes[language]) for language, version in security_notes.PACK_VERSIONS
          if language not in {"c", "python"}),
    )
    for version, entries in packs:
        validate_entries(entries)
        if not isinstance(version, str) or not version:
            raise ValueError("invalid reference pack version")
    return packs


def _pack_for_language(language: str):
    # A language/version spelling is never an alias for another pack.
    matches = tuple((version, entries) for version, entries in reference_packs()
                    if entries and all(e.language == language for e in entries))
    return matches[0] if len(matches) == 1 else ("", ())


def _missing_context_facts(context: ReferenceContext) -> tuple[str, ...]:
    # An edition label does not identify these target runtime contracts.
    mode_facts = {
        "tsx": ("JSX transform and runtime identity",),
        "shell": ("shell dialect",),
        "asm": ("ISA", "execution mode", "assembler syntax"),
        "yaml": ("YAML schema and parser", "workflow consumer"),
    }
    return (("language edition",) if context.edition is None else ()) + mode_facts.get(context.language, ())


def lookup(
    request_id: str,
    topic: str,
    context: ReferenceContext,
    *,
    entry_id: str | None = None,
) -> ReferenceAnswer:
    """Return full candidate bundles without IO, model calls or target claims.

    Exact IDs bypass ranking, never applicability checks. Topic similarity
    selects reading only. Near top-ranked candidates remain ambiguous.
    Prerequisites travel with each candidate so promotion conditions cannot
    disappear from the usual-conversions rule.
    """
    if context.language == "inc":
        return ReferenceAnswer(request_id, "unsupported",
                               reason="ambiguous include language; refine source content before lookup",
                               pack_version="",
                               selection_kind="entry_id" if entry_id is not None else "topic")
    try:
        pack_version, entries = _pack_for_language(context.language)
    except (ValueError, KeyError):
        return ReferenceAnswer(request_id, "unsupported",
                               reason="reference pack is outside immutable bounds",
                               pack_version="")

    if not isinstance(topic, str) or len(topic) > _MAX_TOPIC_CHARS:
        return ReferenceAnswer(request_id, "unsupported", reason="invalid or oversized topic",
                               pack_version=pack_version)
    if not isinstance(entries, tuple) or len(entries) > _MAX_PACK_ENTRIES:
        return ReferenceAnswer(request_id, "unsupported", reason="reference pack is outside immutable bounds",
                               pack_version=pack_version)
    if entry_id is not None and (not isinstance(entry_id, str) or len(entry_id) > _MAX_ENTRY_ID_CHARS):
        return ReferenceAnswer(request_id, "unsupported", reason="invalid reference entry identity",
                               pack_version=pack_version)
    terms = _tokens(topic) if entry_id is None else frozenset()
    try:
        answer = _lookup_cached(terms, context, entry_id, entries, pack_version)
    except TypeError:
        return ReferenceAnswer(request_id, "unsupported", reason="reference lookup inputs are not immutable",
                               pack_version=pack_version)
    return replace(answer, request_id=request_id, pack_version=pack_version,
                   selection_kind="entry_id" if entry_id is not None else "topic")


@lru_cache(maxsize=128)
def _lookup_cached(
    terms: frozenset[str], context: ReferenceContext, entry_id: str | None,
    pack: tuple[ReferenceEntry, ...], pack_version: str,
) -> ReferenceAnswer:
    """Share only immutable reading; IDs and delivery stay with each caller.

    The full pack is part of the key: ranking metadata and prerequisite links
    can change without changing rendered rule text. The captured pack label
    also keys the template and is rebound by the caller with its request ID.
    """
    request_id = ""
    available = tuple(e for e in pack if e.language == context.language)
    if not available:
        return ReferenceAnswer(request_id, "unsupported", reason="language is outside this reference pack")
    if context.edition is not None:
        available = tuple(e for e in available if context.edition in e.editions)
        if not available:
            return ReferenceAnswer(request_id, "unsupported", reason="language edition is outside this reference pack")
    if entry_id is not None:
        candidates = tuple(e for e in available if e.entry_id == entry_id)
    else:
        ranked = sorted((
            (4 * len(terms & _tokens(e.title))
             + 2 * len(terms & _tokens(" ".join(e.topics)))
             + len(terms & _tokens(e.summary)), e)
            for e in available
        ), key=lambda pair: (-pair[0], pair[1].entry_id))
        highest = ranked[0][0] if ranked else 0
        # A one-point summary-word advantage must not decide a broad topic.
        # Keep candidates within 80% of the highest score. This is an initial
        # retrieval policy, not an applicability or semantic-confidence test.
        candidates = tuple(e for score, e in ranked if score > 0 and 5 * score >= 4 * highest)
    if not candidates:
        return ReferenceAnswer(request_id, "unsupported", reason="no reviewed entry matches this request")
    if len(candidates) > _MAX_CANDIDATES:
        return ReferenceAnswer(request_id, "ambiguous", reason="too many near-ranked entries; narrow the topic")
    by_id = {e.entry_id: e for e in available}
    bundle: dict[str, ReferenceEntry] = {}
    # Entries on the active expansion path: an entry lands in `bundle`
    # only after its prerequisites, so bundle membership alone cannot
    # terminate a prerequisite cycle (A→B→A recursed forever).
    expanding: set[str] = set()

    def add(entry: ReferenceEntry) -> None:
        if entry.entry_id in bundle or entry.entry_id in expanding:
            return
        expanding.add(entry.entry_id)
        for required in entry.prerequisites:
            prereq = by_id.get(required)
            # A prerequisite outside the filtered pack (other
            # language/edition, or an unknown id) is skipped: the
            # bundle carries the applicable reading rather than
            # KeyError-ing the whole lookup.
            if prereq is not None:
                add(prereq)
        expanding.discard(entry.entry_id)
        bundle[entry.entry_id] = entry

    for candidate in candidates:
        add(candidate)
    entries = tuple(bundle.values())
    missing_facts = _missing_context_facts(context)
    if len(candidates) > 1:
        return ReferenceAnswer(request_id, "ambiguous", entries,
                               "near-ranked reading candidates; applicability is not established",
                               missing_facts)
    if missing_facts:
        return ReferenceAnswer(request_id, "needs_target_facts", entries,
                               ("conditional C11 material; target language edition is unknown" if context.language == "c" else
                                "conditional Python 3 material; target language edition is unknown" if context.language == "python" else
                                "conditional reference material; target edition or runtime facts are unknown"),
                               missing_facts)
    return ReferenceAnswer(request_id, "answered", entries,
                           "reference supplied; target applicability still requires code review")
