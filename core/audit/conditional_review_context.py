"""Run-owned advisory snapshots of executed conditional checks, not fact grants."""
from __future__ import annotations
from .conditional_data import _conditional_field, _conditional_state

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .conditional_member_copy import ConditionalMemberValidatorOwner, _ReviewRecord

from core.json import dumps_canonical
from hashlib import sha256


@dataclass(frozen=True)
class ConditionalResultContext:
    """Only the validator owner's identity registry admits an instance."""
    _owner: ConditionalMemberValidatorOwner
    _token: str
    _record: _ReviewRecord

    def __deepcopy__(self, memo):
        # A prepared frame keeps the original owner capability, not a new grant.
        return self

    @property
    def version(self):
        result = _conditional_field(_conditional_field(self, '_record'), 'result')
        # New claim/pass/request UUIDs are provenance, never informational novelty.
        semantic = {"conclusion": _conditional_state(_conditional_field(result, 'conclusion')),
                    "source_units": [(name, _conditional_field(identity, 'sha256'), _conditional_field(identity, 'version'))
                                     for name, identity in _conditional_field(_conditional_field(result, 'observation'), 'source_units')],
                    "allocated": _conditional_field(result, 'allocated'), "copied": _conditional_field(result, 'copied'),
                    "magic": _conditional_field(result, 'magic_value'), "root": str(_conditional_field(_conditional_field(self, '_record'), 'root'))}
        return sha256(dumps_canonical(semantic).encode()).hexdigest()

    @property
    def occurrence(self):
        ref = _conditional_field(_conditional_field(_conditional_field(self, '_record'), 'result'), 'revision_reference')
        return ref["file"], ref["function"], ref["line_start"]

    def current(self, context_or_root):
        try:
            return _conditional_field(self, '_owner')._review_context_current(self, context_or_root)
        except (ValueError, TypeError, AttributeError):
            return False

    def pending_current(self, context_or_root):
        """Before first dispatch only: the issuing revision must still be current."""
        try:
            return _conditional_field(self, '_owner')._review_context_pending(self, context_or_root)
        except (ValueError, TypeError, AttributeError):
            return False

    def bind_runtime(self, runtime):
        try:
            with _conditional_field(_conditional_field(self, '_owner'), '_reference_lock'):
                if _conditional_field(self, '_owner')._review_context_pin(self) is None:
                    return False
                previous = _conditional_field(_conditional_field(self, '_owner'), '_review_runtime').setdefault(_conditional_field(self, '_token'), runtime)
                return previous is runtime
        except (ValueError, TypeError, AttributeError):
            return False

    def owned_by_runtime(self, runtime):
        try:
            with _conditional_field(_conditional_field(self, '_owner'), '_reference_lock'):
                return (_conditional_field(self, '_owner')._review_context_pin(self) is not None
                    and _conditional_field(_conditional_field(self, '_owner'), '_review_runtime').get(_conditional_field(self, '_token')) is runtime)
        except (ValueError, TypeError, AttributeError):
            return False

    def dispatch_identity_current(self, runtime):
        """Pure issued-family identity only; never perform source IO here."""
        try:
            with _conditional_field(_conditional_field(self, '_owner'), '_reference_lock'):
                return (_conditional_field(self, '_owner')._review_context_pin(self) is not None
                    and _conditional_field(_conditional_field(self, '_owner'), '_review_runtime').get(_conditional_field(self, '_token')) is runtime
                    and _conditional_field(self, '_owner')._review_ack_identity_current(self))
        except (ValueError, TypeError, AttributeError):
            return False

    def acknowledged_for_outcome(self, outcome):
        try:
            return _conditional_field(self, '_owner')._review_acknowledged_for(self, outcome)
        except (ValueError, TypeError, AttributeError):
            return False

    def acknowledged(self):
        try:
            return _conditional_field(self, '_owner')._review_acknowledged_for(self)
        except (ValueError, TypeError, AttributeError):
            return False

    def source_inputs(self):
        from .review_input_scope import CapturedReviewInput
        return tuple(CapturedReviewInput("target", _conditional_field(_conditional_field(self, '_record'), 'root'), name, identity)
                     for name, identity in _conditional_field(_conditional_field(_conditional_field(_conditional_field(self, '_record'), 'result'), 'observation'), 'source_units'))

    def delivery_metadata(self):
        ref = _conditional_field(_conditional_field(_conditional_field(self, '_record'), 'result'), 'revision_reference')
        return {"claim_reference": {key: ref[key] for key in ("claim_id", "revision_id")},
                "definition_sha256": _conditional_field(_conditional_field(self, '_record'), 'definition_sha256'),
                "retained_result": _conditional_field(_conditional_field(self, '_record'), 'relative'),
                "retained_sha256": sha256(_conditional_field(_conditional_field(self, '_record'), 'raw')).hexdigest(),
                "role": "conditional-result-context-not-authority"}


def render_conditional_result(value, ctx=None):
    if type(value) is not ConditionalResultContext or not value.current(ctx if ctx is not None else _conditional_field(_conditional_field(value, '_record'), 'root')):
        return ""
    from .context import _defend_identifier
    result = _conditional_field(_conditional_field(value, '_record'), 'result')
    signature = _conditional_field(result, 'conclusion')
    file, function, line = value.occurrence
    lines = ["\n### Executed conditional source-model result (advisory)",
             "This result belongs to a separate prior claim at this occurrence. Re-evaluate the actual implementation and all independent concerns.",
             "It is not target execution, ABI/build admission, CWE proof, a refutation, or permission to emit a verified finding.",
             f"Source occurrence: {_defend_identifier(file)}:{line} ({_defend_identifier(function)}).",
             _conditional_field(signature, 'statement'),
             f"Conditional size relation: copied count {_conditional_field(result, 'copied')}; requested allocation {_conditional_field(result, 'allocated')}.",
             "Every condition below is required. None is established as a target fact by this result:"]
    lines.extend("- " + condition for condition in _conditional_field(signature, 'conditions'))
    lines.append("State which conditions still need evidence; do not treat these assumptions as proven or transfer support to another claim.")
    return "\n".join(lines)
