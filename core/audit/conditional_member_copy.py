"""UNAPPLIED/UNQUALIFIED local validator proposal; shadow-only integration.

The run owner executes source validation itself and retains private results.
Neither a supplied observation/hash, condition string nor build-ID placeholder
can issue a fact. This proves only the registered conditional size statement.
"""
from itertools import islice
from .conditional_data import _conditional_field, _conditional_fields, _conditional_mapping, _conditional_copy, _conditional_state
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
from threading import Lock
from uuid import uuid4

from core.atomic_fs import write_bytes_atomically
from core.source import open_regular_beneath
from core.inventory.extractors import _ts_parser_for
from core.inventory._ts_cache import parse_budget_s

from .claim_support_contracts import ConclusionSignature
from .refutation_source import SourceIdentity
from .member_copy_observation import SyntaxSpan
from .claim_adjudication import ClaimContext, ClaimContract, FactEvent
from .claims import ClaimRevision, hypothesis_material_key
from .conditional_member_policy import POLICY_ID, POLICY_VERSION, STATEMENT, conclusion_signature
from .integer_literals import integer_literal_value
from .member_copy_observation import (
    MemberCopyObservation, _check_tree, _named, _text,
    observe_member_copy,
)
from .refutation_source import capture_source_identity

CONTRACT_ID = "conditional-member-narrow-alloc-copy-v1"
OBLIGATION = "closed-conditional-pre-copy-size-relation"
MECHANISM = "unsigned-member-narrow-alloc-wide-copy-v1"
# Preserved issuer taxonomy only: this validator never proves CWE classification.
# In particular unsigned narrowing supplies no signed-input CWE-195 argument.
# Candidate registration, not installed in any live registry by this proposal.
REGISTRATION_CANDIDATE = ClaimContract("conditional-member-copy", "1", frozenset({OBLIGATION}), frozenset())


@dataclass(frozen=True)
class ValidationUnavailable:
    reason: str


@dataclass(frozen=True)
class _Validated:
    revision_reference: dict
    material_key: tuple
    context: ClaimContext
    conclusion: object
    observation: MemberCopyObservation
    request_id: str
    invocation_id: str
    magic_value: int
    allocated: int
    copied: int


@dataclass(frozen=True)
class _ReviewRecord:
    root: Path
    out_dir: Path
    result: _Validated
    relative: str
    raw: bytes
    definition_sha256: str



def _capture_original_observation_defaults():
    # Exact original five init=False DATA defaults. Never whitelist a property
    # or accept a new arbitrary class scalar as a later issuance baseline.
    expected = (
        ("status", "source_bound_conditional_observation"),
        ("contract", "unsigned-member-narrow-alloc-wide-copy-v1"),
        ("authority", False), ("source_verified", False),
        ("unresolved", (
            "preprocessing-and-system-header-bindings", "fixed-width-typedef-semantics",
            "ABI-size_t-and-header-layout", "malloc-and-memcpy-library-bindings",
            "external-object-validity-and-aliasing", "allocation-success",
            "atomic-multi-file-build-snapshot", "claim-mechanism-verification")),
    )
    namespace = type.__getattribute__(MemberCopyObservation, "__dict__")
    captured = []
    for name, original in expected:
        actual = namespace.get(name)
        if (type(actual) is not type(original)
                or type(actual) is tuple and any(type(item) is not str for item in actual)
                or actual != original):
            raise ValueError("conditional original observation default unavailable")
        captured.append((name, actual))
    return tuple(captured)


_OBSERVATION_DEFAULTS = _capture_original_observation_defaults()


def _conditional_observation_values(value, fields):
    if type(value) is not MemberCopyObservation:
        raise ValueError("conditional original observation type")
    namespace = type.__getattribute__(MemberCopyObservation, "__dict__")
    if any(namespace.get(name) is not original for name, original in _OBSERVATION_DEFAULTS):
        raise ValueError("conditional original observation default changed")
    # The original generated constructor leaves these five fields in class
    # storage. An explicit instance mutation still participates in the pin.
    state = _conditional_state(value)
    defaults = tuple(dict.get(state, name, original) for name, original in _OBSERVATION_DEFAULTS)
    return _conditional_fields(value, fields[:7]) + defaults

def _conditional_builtin_pin(value):
    """Bounded immutable primitive snapshot; no serializer, IO or callbacks.

    Only exact builtin containers/scalars and the closed original result types
    are traversed. A replaced/custom object is refused before attribute reads.
    """
    shapes = (
        (_Validated, ("revision_reference", "material_key", "context", "conclusion", "observation",
                     "request_id", "invocation_id", "magic_value", "allocated", "copied")),
        (ClaimContext, ("claim_id", "revision_id", "source", "contract", "dependencies",
                       "assumptions", "occurrence", "parent_revision_id")),
        (ConclusionSignature, ("statement", "conclusion_kind", "effect_scope", "conditions")),
        (SourceIdentity, ("sha256", "version")),
        (SyntaxSpan, ("role", "file", "start_byte", "end_byte", "sha256")),
        (MemberCopyObservation, ("source_units", "spans", "member_type_spellings", "argument_roles",
            "declared_cwe", "class_admission", "claim_reference", "status", "contract",
            "authority", "source_verified", "unresolved")),
    )
    remaining = [4096]
    text_remaining = [512 * 1024]
    def freeze(item, depth):
        remaining[0] -= 1
        if remaining[0] < 0 or depth > 32:
            raise ValueError("conditional primitive pin bound")
        kind = type(item)
        if item is None or kind is bool:
            return (kind, item)
        if kind is str and len(item) <= 65536:
            text_remaining[0] -= len(item)
            if text_remaining[0] < 0:
                raise ValueError("conditional aggregate text pin bound")
            return (str, item)
        if kind is int and -2**256 < item < 2**256:
            return (int, item)
        if kind is float:
            # No arbitrary equality/format hooks: exact native finite value.
            if item != item or item in (float("inf"), -float("inf")):
                raise ValueError("nonfinite conditional pin")
            return (float, item)
        if kind is tuple or kind is list:
            if len(item) > 1024:
                raise ValueError("conditional sequence pin bound")
            children = tuple(item[:1025])
            if len(children) > 1024:
                raise ValueError("conditional sequence pin bound")
            return (kind, tuple(freeze(child, depth + 1) for child in children))
        if kind is dict:
            if len(item) > 1024:
                raise ValueError("conditional mapping pin bound")
            pairs = tuple(islice(dict.items(item), 1025))
            if len(pairs) > 1024 or any(type(key) is not str or len(key) > 4096 for key, _ in pairs):
                raise ValueError("conditional mapping pin bound")
            text_remaining[0] -= sum(len(key) for key, _ in pairs)
            if text_remaining[0] < 0:
                raise ValueError("conditional aggregate text pin bound")
            return (dict, tuple((key, freeze(child, depth + 1)) for key, child in sorted(pairs)))
        fields = next((names for candidate, names in shapes if kind is candidate), None)
        if fields is None:
            raise ValueError("non-original conditional pin type")
        values = (_conditional_observation_values(item, fields)
                  if kind is MemberCopyObservation else _conditional_fields(item, fields))
        return (kind, tuple(freeze(child, depth + 1) for child in values))
    return freeze(value, 0)



def _conditional_claim_hypothesis(revision):
    """Original ClaimRevision stores DATA in _hypothesis; public property copies.

    Read the original C dictionary field then copy closed builtin material;
    never invoke even the legitimate deepcopy property under a pure boundary.
    """
    if type(revision) is not ClaimRevision:
        raise ValueError("conditional original claim revision type")
    material = _conditional_field(revision, "_hypothesis")
    if type(material) is not dict:
        raise ValueError("conditional original claim hypothesis mapping")
    return _conditional_copy(material)

def _current(root, units):
    return tuple((file, capture_source_identity(root, file)) for file, _ in units) == units


def _magic_value(root, observation):
    """Validate an additional guard premise; no byte-order/packet-layout guess."""
    caller = _conditional_field(observation, 'source_units')[0][0]
    stream = open_regular_beneath(root, caller, "rb")
    if stream is None:
        return None
    with stream:
        raw = stream.read(32769)
    expected = dict(_conditional_field(observation, 'source_units'))[caller]
    if len(raw) > 32768 or hashlib.sha256(raw).hexdigest() != _conditional_field(expected, 'sha256'):
        return None
    if parse_budget_s() <= 0:
        return None
    parser = _ts_parser_for("c")
    # The preceding real observation enforced configured/native parser bounds;
    # recheck the native bound before the additional parse, without mutating it.
    if parser is None or type(getattr(parser, "timeout_micros", None)) is not int or parser.timeout_micros <= 0:
        return None
    tree = parser.parse(raw)
    _check_tree(tree.root_node, 4096, 64)
    functions = [n for n in _named(tree.root_node) if n.type == "function_definition"]
    if len(functions) != 1:
        return None
    statements = _named(functions[0].child_by_field_name("body"))
    condition = statements[3].child_by_field_name("condition")
    stack = [condition] if condition is not None else []
    values = []
    while stack:
        node = stack.pop()
        if node.type == "number_literal":
            values.append(integer_literal_value(_text(node, raw)))
        stack.extend(node.children)
    return values[0] if len(values) == 1 and type(values[0]) is int and 0 <= values[0] < 1 << 32 else None


class ConditionalMemberValidatorOwner:
    """Project-owned run-local execution/retention boundary, not JSON ingress.

    The owner must be selected explicitly by reviewed project registration.
    No existing pipeline factory, publication switch or export is changed.
    """
    def __init__(self, registration, *, current_revision):
        if registration is not REGISTRATION_CANDIDATE:
            raise ValueError("project registration required")
        if not callable(current_revision):
            raise TypeError("pipeline-owned current revision accessor required")
        self._current_revision = current_revision
        self._validated = {}
        self._review_contexts: dict[str, object] = {}
        self._review_context_pins: dict[str, tuple] = {}
        self._review_acknowledged: dict[str, tuple] = {}
        self._review_runtime: dict[str, object] = {}
        self._review_by_reference: dict[str, object] = {}
        self._reference_lock = Lock()

    def validate(self, root, *, revision, requested_conclusion, size_max_refinement=None):
        if type(revision) is not ClaimRevision or self._current_revision() is not revision:
            return ValidationUnavailable("pipeline-revision-required")
        try:
            expected = conclusion_signature(size_max_refinement=size_max_refinement)
        except ValueError:
            return ValidationUnavailable("model-size-refinement-unavailable")
        if requested_conclusion != expected:
            return ValidationUnavailable("closed-conclusion-or-condition-mismatch")
        material = _conditional_claim_hypothesis(revision)
        if set(material) != {"mechanism", "mechanism_kind", "cwe"}:
            return ValidationUnavailable("claim-shape-outside-closed-contract")
        if (material.get("mechanism") != STATEMENT or material.get("mechanism_kind") != MECHANISM
                or type(material.get("cwe")) is not str
                or material["cwe"] not in {"CWE-190", "CWE-195", "CWE-680"}):
            return ValidationUnavailable("explicit-per-claim-class-and-mechanism-unavailable")
        key = hypothesis_material_key(material)
        if key is None or any(len(value.encode("utf-8")) > 4096 for value in key):
            return ValidationUnavailable("claim-material-unavailable")
        # H remains symbolic and positive. The known size_t16 refinement cannot
        # satisfy SIZE_MAX >= H+65537 and cannot preserve memcpy's count.
        if size_max_refinement is not None and size_max_refinement <= 65537:
            return ValidationUnavailable("conditional-size-domain-inconsistent")
        request_id, invocation_id = uuid4().hex, uuid4().hex
        try:
            observed = observe_member_copy(root, claim_revision=revision)
            if type(observed) is not MemberCopyObservation:
                return ValidationUnavailable("source-premises-unavailable")
            if (_conditional_field(observed, 'declared_cwe') != material["cwe"]
                    or _conditional_field(observed, 'claim_reference') != (_conditional_field(revision, 'claim_id'), _conditional_field(revision, 'revision_id'))):
                return ValidationUnavailable("claim-occurrence-mismatch")
            magic = _magic_value(root, observed)
            if magic is None:
                return ValidationUnavailable("accepted-magic-domain-unavailable")
            # The registered rule justifies these numeric roles under the
            # explicit standard typedef/effect conditions, not observed ABI.
            copied = 65537
            allocated = copied % (1 << 16)
            if not 0 < allocated < copied < 1 << 32:
                return ValidationUnavailable("conditional-relation-not-established")
            dependencies = tuple(f"source:{file}:{_conditional_field(identity, 'sha256')}:{_conditional_field(identity, 'version')}"
                                 for file, identity in _conditional_field(observed, 'source_units'))
            context = ClaimContext(_conditional_field(revision, 'claim_id'), _conditional_field(revision, 'revision_id'),
                                   dict(_conditional_field(observed, 'source_units'))[_conditional_field(revision, 'file')], CONTRACT_ID,
                                   dependencies + (f"policy:{POLICY_ID}:{POLICY_VERSION}",),
                                   _conditional_field(expected, 'conditions'), (_conditional_field(revision, 'file'), _conditional_field(revision, 'function'), _conditional_field(revision, 'line_start')),
                                   revision.parent_revision)
            result = _Validated(revision.reference(), key, context, expected, observed,
                                request_id, invocation_id, magic, allocated, copied)
            if self._current_revision() is not revision or not _current(root, _conditional_field(observed, 'source_units')):
                return ValidationUnavailable("source-changed")
        except Exception:
            return ValidationUnavailable("conditional-validation-unavailable")
        reference = uuid4().hex
        with _conditional_field(self, '_reference_lock'):
            _conditional_field(self, '_validated')[reference] = result
        return reference

    def context_for_review(self, reference, *, root, revision, out_dir):
        """Retain a non-fact advisory snapshot without spending the fact handle.

        Publication still consumes its original handle exactly once and performs
        its own checks. A later review may withdraw that claim; this snapshot then
        remains prior context only, never a grant for its successor.
        """
        from .conditional_review_context import ConditionalResultContext
        with _conditional_field(self, '_reference_lock'):
            result = _conditional_field(self, '_validated').get(reference) if type(reference) is str else None
            cached = _conditional_field(self, '_review_by_reference').get(reference) if type(reference) is str else None
        if result is None or type(revision) is not ClaimRevision:
            return None
        if (self._current_revision() is not revision or revision.reference() != _conditional_field(result, 'revision_reference')
                or hypothesis_material_key(_conditional_claim_hypothesis(revision)) != _conditional_field(result, 'material_key')
                or not _current(root, _conditional_field(_conditional_field(result, 'observation'), 'source_units'))):
            return None
        if type(cached) is ConditionalResultContext:
            if cached.current(Path(root)):
                return cached
            with _conditional_field(self, '_reference_lock'):
                if _conditional_field(self, '_validated').get(reference) is result:
                    _conditional_field(self, '_validated').pop(reference, None)
            return None
        raw = self._review_result_bytes(result)
        if len(raw) > 65536:
            return None
        relative = f"conditional-review-results/{uuid4().hex}.json"
        try:
            write_bytes_atomically(Path(out_dir) / relative, raw, root=out_dir, replace=False, mode=0o600)
            from core.json import dumps_canonical
            definition = hashlib.sha256(dumps_canonical({"definition": revision.reference(),
                                                        "hypothesis": _conditional_claim_hypothesis(revision)}).encode()).hexdigest()
            record = _ReviewRecord(Path(root).resolve(), Path(out_dir).resolve(), result, relative, raw, definition)
            token = uuid4().hex
            context = ConditionalResultContext(self, token, record)
            with _conditional_field(self, '_reference_lock'):
                if _conditional_field(self, '_validated').get(reference) is not result:
                    return None
                _conditional_field(self, '_review_contexts')[token] = context
                _conditional_field(self, '_review_context_pins')[token] = (context, record, _conditional_field(record, 'root'), _conditional_field(record, 'out_dir'),
                    result, relative, raw, definition, _conditional_builtin_pin(result))
            if (self._current_revision() is not revision or not context.current(Path(root))):
                with _conditional_field(self, '_reference_lock'):
                    _conditional_field(self, '_review_contexts').pop(token, None)
                    _conditional_field(self, '_review_context_pins').pop(token, None)
                    if _conditional_field(self, '_validated').get(reference) is result:
                        _conditional_field(self, '_validated').pop(reference, None)
                return None
            with _conditional_field(self, '_reference_lock'):
                previous = _conditional_field(self, '_review_by_reference').setdefault(reference, context)
                if previous is not context:
                    _conditional_field(self, '_review_contexts').pop(token, None)
                    _conditional_field(self, '_review_context_pins').pop(token, None)
            return previous
        except BaseException:
            # Failed/cancelled retention cannot leave a stronger publishable grant.
            with _conditional_field(self, '_reference_lock'):
                if _conditional_field(self, '_validated').get(reference) is result:
                    _conditional_field(self, '_validated').pop(reference, None)
            raise

    def _review_context_current(self, context, context_or_root):
        from .conditional_review_context import ConditionalResultContext
        if type(context) is not ConditionalResultContext:
            return False
        with _conditional_field(self, '_reference_lock'):
            pin = self._review_context_pin(context)
        if pin is None:
            return False
        record = pin[1]
        try:
            # The private initial bytes, not mutable frozen DTO fields, bind
            # the result and every original source dependency before/after IO.
            if self._review_result_bytes(_conditional_field(record, 'result')) != pin[6]:
                return False
            if isinstance(context_or_root, dict):
                if (context_or_root.get("file"), context_or_root.get("function"),
                        context_or_root.get("line_start")) != context.occurrence:
                    return False
            elif not isinstance(context_or_root, (str, Path)) or Path(context_or_root).resolve() != pin[2]:
                return False
            if not _current(pin[2], _conditional_field(_conditional_field(_conditional_field(record, 'result'), 'observation'), 'source_units')):
                return False
            stream = open_regular_beneath(pin[3], pin[5], "rb")
            if stream is None:
                return False
            with stream:
                if stream.read(65537) != pin[6]:
                    return False
            if (self._review_result_bytes(_conditional_field(record, 'result')) != pin[6]
                    or not _current(pin[2], _conditional_field(_conditional_field(_conditional_field(record, 'result'), 'observation'), 'source_units'))):
                return False
            with _conditional_field(self, '_reference_lock'):
                return self._review_context_pin(context) is pin
        except (OSError, ValueError, TypeError, AttributeError, RecursionError, OverflowError):
            return False

    @staticmethod
    def _review_result_bytes(result):
        if type(result) is not _Validated:
            return None
        return json.dumps({"schema_version": 1, "meaning": "conditional-review-context-not-authority",
                           "result": asdict(result)}, allow_nan=False, sort_keys=True).encode()

    def _review_context_pin(self, context):
        """Pure private issuance check; caller holds the reference lock."""
        try:
            from .conditional_review_context import ConditionalResultContext
            if (type(context) is not ConditionalResultContext or _conditional_field(context, '_owner') is not self
                    or type(_conditional_field(context, '_token')) is not str):
                return None
            pin = _conditional_field(self, '_review_context_pins').get(_conditional_field(context, '_token'))
            if (type(pin) is not tuple or len(pin) != 9 or pin[0] is not context
                    or _conditional_field(self, '_review_contexts').get(_conditional_field(context, '_token')) is not context
                    or _conditional_field(context, '_record') is not pin[1] or type(pin[1]) is not _ReviewRecord):
                return None
            record = pin[1]
            try:
                unchanged = _conditional_builtin_pin(_conditional_field(record, 'result')) == pin[8]
            except (ValueError, TypeError, AttributeError, RuntimeError):
                return None
            return pin if (_conditional_field(record, 'root') is pin[2] and _conditional_field(record, 'out_dir') is pin[3]
                and _conditional_field(record, 'result') is pin[4] and _conditional_field(record, 'relative') is pin[5]
                and _conditional_field(record, 'raw') is pin[6] and _conditional_field(record, 'definition_sha256') is pin[7] and unchanged) else None
        except (ValueError, TypeError, AttributeError):
            return None

    @staticmethod
    def _review_ack_builtin(outcome):
        from .orchestrator import ReviewOutcome
        if type(outcome) is not ReviewOutcome:
            raise ValueError("non-original conditional ACK outcome")
        review = _conditional_field(outcome, "review_result")
        if type(review) is not dict:
            raise ValueError("non-original conditional ACK review")
        review = _conditional_mapping(review)
        return _conditional_builtin_pin({
            name: _conditional_field(outcome, name)
            for name in ("file", "function", "line", "status", "body", "hypothesis", "hypotheses")
        } | {"conditional_verification_requests": review.get("conditional_verification_requests"),
             "review_claims": review.get("review_claims")})

    @staticmethod
    def _review_ack_material(outcome):
        from core.json import dumps_canonical
        review = _conditional_field(outcome, 'review_result')
        if type(review) is not dict:
            return None
        review = _conditional_mapping(review)
        material = dumps_canonical({"file": _conditional_field(outcome, 'file'), "function": _conditional_field(outcome, 'function'),
            "line": _conditional_field(outcome, 'line'), "status": _conditional_field(outcome, 'status'), "body": _conditional_field(outcome, 'body'),
            "hypothesis": _conditional_field(outcome, 'hypothesis'), "hypotheses": _conditional_field(outcome, 'hypotheses'),
            "conditional_verification_requests": review.get("conditional_verification_requests"),
            "review_claims": review.get("review_claims")})
        return material if len(material.encode()) <= 512 * 1024 else None

    def _acknowledge_review_context(self, context, outcome, producer):
        # The producer pinned the actual signed ACK BEFORE any physical callback.
        # Never snapshot a new outcome after those callbacks have returned.
        from .conditional_review_deferral import _claim_original_ack
        if not context.pending_current(self._review_context_root(context)):
            return False
        with _conditional_field(self, '_reference_lock'):
            if self._review_context_pin(context) is None:
                return False
            original_ack = _claim_original_ack(producer, self, context, outcome)
            if original_ack is None or _conditional_field(context, '_token') in _conditional_field(self, '_review_acknowledged'):
                return False
            _conditional_field(self, '_review_acknowledged')[_conditional_field(context, '_token')] = original_ack
            return True


    def _review_context_root(self, context):
        try:
            with _conditional_field(self, '_reference_lock'):
                pin = self._review_context_pin(context)
                return pin[2] if pin is not None else None
        except (ValueError, TypeError, AttributeError):
            return None

    def _review_acknowledged_for(self, context, outcome=None):
        try:
            with _conditional_field(self, '_reference_lock'):
                pin = self._review_context_pin(context)
                ack = _conditional_field(self, '_review_acknowledged').get(_conditional_field(context, '_token')) if pin is not None else None
            if (pin is None or type(ack) is not tuple or len(ack) != 4
                    or outcome is not None and ack[0] is not outcome):
                return False
            try:
                material = self._review_ack_material(ack[0])
            except (TypeError, ValueError, AttributeError, RecursionError, OverflowError):
                return False
            with _conditional_field(self, '_reference_lock'):
                return (material is not None and material == ack[1]
                    and self._review_context_pin(context) is pin
                    and _conditional_field(self, '_review_acknowledged').get(_conditional_field(context, '_token')) is ack
                    and self._review_ack_identity_current(context))
        except (ValueError, TypeError, AttributeError):
            return False

    def _review_ack_identity_current(self, context):
        # Caller retains the reference lock. Pure bounded original builtins only.
        try:
            ack = _conditional_field(self, '_review_acknowledged').get(_conditional_field(context, '_token'))
            if type(ack) is not tuple or len(ack) != 4:
                return False
            try:
                from .conditional_review_deferral import _original_ack_identity_current
                return (self._review_ack_builtin(ack[0]) == ack[2]
                    and _original_ack_identity_current(ack[3], self, context, ack[0]))
            except (ValueError, TypeError, AttributeError, RuntimeError):
                return False
        except (ValueError, TypeError, AttributeError):
            return False

    def _review_context_pending(self, context, context_or_root):
        try:
            if not self._review_context_current(context, context_or_root):
                return False
            revision = self._current_revision()
            if (type(revision) is not ClaimRevision
                    or revision.reference() != _conditional_field(_conditional_field(_conditional_field(context, '_record'), 'result'), 'revision_reference')
                    or hypothesis_material_key(_conditional_claim_hypothesis(revision)) != _conditional_field(_conditional_field(_conditional_field(context, '_record'), 'result'), 'material_key')
                    or not self._review_context_current(context, context_or_root)):
                return False
            return self._current_revision() is revision
        except (OSError, ValueError, TypeError):
            return False

    def shadow_inputs(self, reference, *, root, revision, out_dir: Path):
        """Retain/recheck an owner's executed result before constructing facts.

        No caller-filled raw-reference string, observation object or deserialized
        proof can enter here. Unresolved external conditions remain on context.
        """
        # Burn on attempt: atomically remove BEFORE any caller callback or I/O.
        # Failed/cancelled retention never restores this handle. A new validation
        # execution is required; no automatic retry or cached-result resurrection.
        with _conditional_field(self, '_reference_lock'):
            result = _conditional_field(self, '_validated').pop(reference, None) if type(reference) is str else None
        if result is None or type(revision) is not ClaimRevision:
            return ValidationUnavailable("owned-executed-result-unavailable")
        if (self._current_revision() is not revision
                or revision.reference() != _conditional_field(result, 'revision_reference')
                or hypothesis_material_key(_conditional_claim_hypothesis(revision)) != _conditional_field(result, 'material_key')
                or not _current(root, _conditional_field(_conditional_field(result, 'observation'), 'source_units'))):
            return ValidationUnavailable("claim-or-source-changed")
        raw = json.dumps({"schema_version": 1, "policy": [POLICY_ID, POLICY_VERSION],
                          "meaning": "conditional-source-model-only", "actual_build_admitted": False,
                          "declared_cwe_role": "issuer-provenance-only", "issuer_cwe_verified": False,
                          "result": asdict(result)}, allow_nan=False, sort_keys=True).encode("utf-8")
        if len(raw) > 65536:
            return ValidationUnavailable("result-retention-budget")
        relative = f"conditional-member-results/{uuid4().hex}.json"
        try:
            write_bytes_atomically(out_dir / relative, raw, root=out_dir, replace=False, mode=0o600)
            stream = open_regular_beneath(out_dir, relative, "rb")
            if stream is None:
                return ValidationUnavailable("retained-result-unavailable")
            with stream:
                if stream.read(65537) != raw:
                    return ValidationUnavailable("retained-result-mismatch")
            if self._current_revision() is not revision or not _current(root, _conditional_field(_conditional_field(result, 'observation'), 'source_units')):
                return ValidationUnavailable("source-changed-after-retention")
        except Exception:
            return ValidationUnavailable("result-retention-unavailable")
        event = FactEvent(uuid4().hex, _conditional_field(result, 'context'), OBLIGATION,
                          REGISTRATION_CANDIDATE.adapter, _conditional_field(REGISTRATION_CANDIDATE, 'version'),
                          "completed", "supports_fact", _conditional_field(result, 'request_id'), _conditional_field(result, 'request_id'),
                          True, relative)
        # This tuple is for explicit shadow inspection only. No call to the
        # publisher/reducer/legacy verdict or export mutation is introduced.
        return ([_conditional_field(result, 'context')], [event], {CONTRACT_ID: REGISTRATION_CANDIDATE}, [])
