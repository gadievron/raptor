"""Per-occurrence reduction DATA, consumed only through original ACK custody.

These values neither issue G nor change a legacy review status. Callers must
retain the original outcome/history and authenticate the original source input
again after this computation and before committing the transition.
"""
from dataclasses import dataclass
from struct import pack as _claim_pack
from types import GetSetDescriptorType as _claim_GetSetDescriptorType
from types import MemberDescriptorType as _claim_MemberDescriptorType

from .claim_adjudication import ClaimContract, reduce_claims
from .prepared_claim_context import CONTRACT_ID, OBLIGATION
from .refutation_source import SourceIdentity
from .review_claims import read_history
from .source_claim_reduction import SourceClaimSnapshot, SourceClaimState, _bounded_inputs


@dataclass(frozen=True)
class OutcomeClaimState:
    claim_id: str
    revision_id: str
    intake_pass_id: str
    state: SourceClaimState


@dataclass(frozen=True)
class SourceOutcomeClaimTransition:
    occurrence: tuple[str, str, int]
    origin_pass_id: str
    claims: tuple[OutcomeClaimState, ...] = ()
    unavailable_reason: str = ""


def _plain_history(value):
    # Admit closed JSON primitives BEFORE the existing history decoder delegates
    # to JSON. No foreign mapping, iterator, equality or serialiser is admitted.
    pending = [(value, 0)]
    nodes = 0
    text_bytes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > 16384 or depth > 32:
            return False
        kind = type(item)
        if kind is str:
            try:
                text_bytes += len(item.encode("utf-8"))
            except UnicodeEncodeError:
                return False
            if text_bytes > 65536:
                return False
        elif kind is dict:
            if len(item) > 1024:
                return False
            rows = dict.copy(item)
            if any(type(key) is not str for key in rows):
                return False
            pending.extend((key, depth + 1) for key in rows)
            pending.extend((child, depth + 1) for child in rows.values())
        elif kind is list:
            if len(item) > 1024:
                return False
            pending.extend((child, depth + 1) for child in list.copy(item))
        elif kind is float:
            if item - item != 0:
                return False
        elif kind is not int and kind is not bool and kind is not type(None):
            return False
    return True


def reduce_source_outcome_claims(snapshot, history, *, occurrence, source,
                                 origin_pass_id, owner_pass_id):
    """Join original intake references to exact admitted contexts, never by name.

    IHV intake pass IDs intentionally differ from the original review owner ID.
    Run-level snapshot states are ignored; only matching contexts and their
    original facts are freshly reduced. Unsupported/ambiguous references remain
    unresolved, and an incomplete or mismatched envelope grants nothing.
    """
    if (type(occurrence) is not tuple or len(occurrence) != 3
            or type(occurrence[0]) is not str or type(occurrence[1]) is not str
            or type(occurrence[2]) is not int or occurrence[2] <= 0
            or type(origin_pass_id) is not str or not origin_pass_id
            or type(owner_pass_id) is not str or owner_pass_id != origin_pass_id
            or type(source) is not SourceIdentity
            or type(source.sha256) is not str or type(source.version) is not tuple
            or any(type(part) is not int for part in source.version)):
        raise ValueError("source_outcome_claim_identity_invalid")

    def unavailable(reason):
        return SourceOutcomeClaimTransition(occurrence, origin_pass_id, (), reason)

    if (type(snapshot) is not SourceClaimSnapshot or snapshot.unavailable_reason
            or type(snapshot.contexts) is not tuple or type(snapshot.facts) is not tuple
            or not _bounded_inputs(list(snapshot.contexts), list(snapshot.facts), {}, [])
            or not _plain_history(history)):
        return unavailable("source_outcome_claim_inputs_unavailable")
    decoded = read_history(history)
    if decoded is None or decoded["complete"] is not True:
        return unavailable("source_outcome_claim_history_incomplete")
    review = decoded.get("review")
    origin = review.get("origin") if type(review) is dict else None
    identity = origin.get("source_identity") if type(origin) is dict else None
    if (type(origin) is not dict or origin.get("pass_id") != origin_pass_id
            or (origin.get("file"), origin.get("function"), origin.get("line_start")) != occurrence
            or type(identity) is not dict or identity.get("sha256") != source.sha256
            or identity.get("version") != list(source.version)):
        return unavailable("source_outcome_claim_origin_mismatch")
    references = {}
    ambiguous = set()
    for intake in decoded["intakes"]:
        # Merged histories deliberately have no single contributing review.
        if "review" in intake and intake["review"] != review:
            return unavailable("source_outcome_claim_contributor_unmapped")
        for row in intake["claims"]:
            ref = row["reference"]
            if (set(ref) != {"claim_id", "revision_id", "revision", "parent_revision",
                             "pass_id", "file", "function", "line_start"}
                    or any(type(ref.get(key)) is not str or not ref[key]
                           for key in ("claim_id", "revision_id", "pass_id", "file", "function"))
                    or type(ref["line_start"]) is not int
                    or (ref["file"], ref["function"], ref["line_start"]) != occurrence
                    or type(ref["revision"]) is not int or ref["revision"] <= 0
                    or (ref["parent_revision"] is not None and type(ref["parent_revision"]) is not str)):
                return unavailable("source_outcome_claim_reference_invalid")
            key = (ref["claim_id"], ref["revision_id"])
            if key in references:
                ambiguous.add(key)
            references[key] = ref
    ambiguous.update((context.claim_id, context.revision_id)
                     for context in snapshot.contexts
                     if (context.claim_id, context.revision_id) in references
                     and (context.occurrence != occurrence or context.source != source))
    contexts = [context for context in snapshot.contexts
                if (context.claim_id, context.revision_id) in references
                and (context.claim_id, context.revision_id) not in ambiguous
                and context.occurrence == occurrence and context.source == source]
    # Reducer detects duplicate conflicting context definitions. Never select a
    # context from another source/occurrence merely because its IDs match.
    facts = [fact for fact in snapshot.facts if fact.context in contexts]
    contract = ClaimContract("smt", "check-overflow-v1", frozenset({OBLIGATION}))
    reduced = reduce_claims(contexts, facts, contracts={CONTRACT_ID: contract},
                           unadmitted_claims=list(references))
    states = []
    for row in reduced["claims"]:
        key = (row["claim_id"], row["revision_id"])
        state = SourceClaimState(row["claim_id"], row["revision_id"], row["state"],
                                 row.get("reason", ""), tuple(row["accepted_event_ids"]),
                                 tuple(row["missing_obligations"]))
        states.append(OutcomeClaimState(*key, references[key]["pass_id"], state))
    return SourceOutcomeClaimTransition(occurrence, origin_pass_id, tuple(states))

def native_source_claim_data_pin(value, layouts, _primitives=(
        type, tuple, list, dict, set, frozenset, str, int, bool, float, type(None),
        len, any, enumerate, zip, sorted, reversed, next, id, ValueError,
        _claim_GetSetDescriptorType, _claim_MemberDescriptorType, _claim_pack, bytes.hex)) :
    """Bounded structural DATA pin using privately enrolled tuple6 layouts.

    This is not layout enrollment/currentness or publication authority. The
    original caller must authenticate the exact private layout tuple and full
    class custody before calling and at its final inline consume barrier.
    Dictionary order is immaterial; sequence order and float bits are retained.
    """
    # Local primitive references are intentionally retained for inline copying.
    (CType, CTuple, CList, CDict, CSet, CFrozenSet, CStr, CInt, CBool, CFloat,
     CNoneType, CLen, CAny, CEnumerate, CZip, CSorted, CReversed, CNext, CId,
     CError, CGetSet, CMember, CPack, CHex) = _primitives

    if CType(layouts) is not CTuple or CLen(layouts) > 16:
        raise CError("source_claim_pin_layouts")
    for layout in layouts:
        if CType(layout) is not CTuple or CLen(layout) != 6:
            raise CError("source_claim_pin_layout")
        cls, names, mro, dictionary, slots, observed = layout
        if (CType(cls) is not CType or CType(names) is not CTuple or CLen(names) > 256
                or CAny(CType(name) is not CStr or not name or CLen(name) > 256 for name in names)
                or CLen(CSet(names)) != CLen(names) or CType(mro) is not CTuple or CLen(mro) > 64
                or CAny(CType(base) is not CType for base in mro)
                or CType.__getattribute__(cls, "__mro__") is not mro
                or CType(observed) is not CTuple):
            raise CError("source_claim_pin_layout")
        if dictionary is None:
            if CType(slots) is not CTuple or CLen(slots) != CLen(names):
                raise CError("source_claim_pin_slots")
            for name, slot in CZip(names, slots):
                if (CType(slot) is not CMember or slot.__objclass__ is not cls
                        or slot.__name__ != name
                        or CType.__getattribute__(cls, "__dict__").get(name) is not slot):
                    raise CError("source_claim_pin_slot")
        elif (CType(dictionary) is not CGetSet
                or dictionary.__name__ != "__dict__"
                or not CAny(base is dictionary.__objclass__ for base in mro)
                or (CType.__getattribute__(dictionary.__objclass__, "__dict__").get("__dict__") is not dictionary
                    and not (dictionary.__objclass__ is CType.__getattribute__(CType, "__mro__")[-1]
                        and CAny(CType.__getattribute__(base, "__dict__").get("__dict__") is dictionary for base in mro)))
                or slots is not None):
            raise CError("source_claim_pin_dictionary")
    if CAny(left[0] is right[0] for index, left in CEnumerate(layouts)
           for right in layouts[index + 1:]):
        raise CError("source_claim_pin_duplicate_layout")
    pending = [(False, (), value, 0)]
    active = CSet()
    tokens = []
    text_bytes = 0
    nodes = 0
    while pending:
        exiting, path, current, depth = pending.pop()
        if exiting:
            active.remove(CId(current))
            continue
        nodes += 1
        if nodes > 16384 or depth > 32:
            raise CError("source_claim_pin_bound")
        kind = CType(current)
        if kind is CStr:
            if CLen(current) > 65536:
                raise CError("source_claim_pin_text_bound")
            text_bytes += CLen(CStr.encode(current, "utf-8"))
            if text_bytes > 8 * 1024 * 1024:
                raise CError("source_claim_pin_text_bound")
            tokens.append((path, "str", current))
            continue
        if kind is CInt:
            if CInt.bit_length(current) > 4096:
                raise CError("source_claim_pin_integer_bound")
            tokens.append((path, "int", current))
            continue
        if kind is CBool:
            tokens.append((path, "bool", current))
            continue
        if kind is CNoneType:
            tokens.append((path, "none", None))
            continue
        if kind is CFloat:
            tokens.append((path, "float64", CHex(CPack("!d", current))))
            continue
        if CId(current) in active:
            raise CError("source_claim_pin_cycle")
        active.add(CId(current))
        pending.append((True, path, current, depth))
        if kind is CDict:
            if CLen(current) > 1024:
                raise CError("source_claim_pin_container_bound")
            pairs = CTuple(CDict.items(current))
            if CAny(CType(key) is not CStr for key, _ in pairs):
                raise CError("source_claim_pin_foreign_key")
            for key, _ in pairs:
                if CLen(key) > 65536:
                    raise CError("source_claim_pin_text_bound")
                text_bytes += CLen(CStr.encode(key, "utf-8"))
                if text_bytes > 8 * 1024 * 1024:
                    raise CError("source_claim_pin_text_bound")
            closed = CDict(pairs)
            rows = CTuple((key, closed[key]) for key in CSorted(closed))
            tokens.append((path, "dict", CTuple(key for key, _ in rows)))
        elif kind is CList or kind is CTuple:
            if CLen(current) > 1024:
                raise CError("source_claim_pin_container_bound")
            rows = CTuple(CEnumerate(current))
            tokens.append((path, "list" if kind is CList else "tuple", CLen(rows)))
        elif kind is CFrozenSet:
            if CLen(current) > 1024 or CAny(CType(item) is not CStr for item in current):
                raise CError("source_claim_pin_set")
            rows = CTuple(CEnumerate(CSorted(current)))
            tokens.append((path, "frozenset-str", CLen(rows)))
        else:
            selected = CNext(((index, layout) for index, layout in CEnumerate(layouts)
                             if kind is layout[0]), None)
            if selected is None:
                raise CError("source_claim_pin_foreign_type")
            index, (cls, names, _mro, dictionary, slots, _observed) = selected
            if dictionary is None:
                rows = CTuple((name, CMember.__get__(slot, current, cls))
                             for name, slot in CZip(names, slots))
            else:
                raw = CGetSet.__get__(dictionary, current, cls)
                if CType(raw) is not CDict or CLen(raw) != CLen(names):
                    raise CError("source_claim_pin_data_dictionary")
                pairs = CTuple(CDict.items(raw))
                if CAny(CType(key) is not CStr for key, _ in pairs):
                    raise CError("source_claim_pin_foreign_key")
                if CSet(key for key, _ in pairs) != CSet(names):
                    raise CError("source_claim_pin_data_fields")
                closed = CDict(pairs)
                rows = CTuple((name, closed[name]) for name in names)
            tokens.append((path, "dto", (index, names)))
        for name, child in CReversed(rows):
            pending.append((False, (*path, name), child, depth + 1))
    return CTuple(tokens)
