"""Boundary validation for LLM structured responses.

Validates, normalises, and scores LLM-returned dicts field-by-field
rather than all-or-nothing.  Runs at the generate_structured boundary
so consumers receive a quality-scored response with bad fields nulled
and flagged, instead of either a raw unchecked dict or an exception.

Works with both schema formats used in the codebase:
  - Simple: {"field": "type description"}
  - JSON Schema: {"properties": {...}, "required": [...]}
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from core.schema_constants import (
    AGENTIC_RULING_VALUES,
    CONFIDENCE_LEVELS,
    SEVERITY_LEVELS,
    VULN_TYPES,
    normalise_vuln_type,
)

_CVSS_RE = re.compile(
    r"^CVSS:3\.[01]/"
    r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/"
    r"C:[NLH]/I:[NLH]/A:[NLH]$"
)
_CWE_RE = re.compile(r"^CWE-\d+$")


class _ModelRefusalError(RuntimeError):
    """A received model refusal, retaining its completion for usage accounting."""

    def __init__(self, message: str, completion: object | None = None) -> None:
        super().__init__(message)
        self.last_completion = completion


def _llm_truncation_error(msg: str) -> RuntimeError:
    """Output-truncation error with the typed classification marker.

    Every output-truncation guard raises through this constructor so
    consumers can classify ATTRIBUTE-FIRST (``llm_truncation=True``)
    instead of matching the four guards' divergent message phrasings
    (the Gemini native guard says neither "output token limit" nor
    the instructor leg's exact wording). Message-phrase matching
    stays a legacy fallback for wrappers that re-raise with a copied
    string. Stays a ``RuntimeError`` (not a subclass) so existing
    ``except RuntimeError`` call sites and retry taxonomies are
    untouched.
    """
    err = RuntimeError(msg)
    err.llm_truncation = True  # type: ignore[attr-defined]
    return err

class SchemaUnknownFieldError(ValueError):
    """An LLM structured response carried top-level fields outside the
    requested schema.

    Raised at the ``generate_structured`` boundary (the mandatory
    strict floor — the ``extra="forbid"`` equivalent for the dict-based
    schema format). A schema-invalid response is treated exactly like a
    malformed response: the client's retry / fallback machinery handles
    it, and the model's schema-validity scorecard cell records the
    failure.
    """


# Schemas that legitimately accept open-ended top-level shapes, keyed
# by their full property-name signature. Registering a signature here
# is an EXPLICIT, reviewable exemption from the unknown-field floor —
# never skip silently by weakening the check itself. Each entry must
# carry a comment explaining why the open shape is legitimate.
# (Schemas can also opt out in-band by declaring
# ``"additionalProperties": True`` — that is the JSON-Schema-native
# way to say "open object" and is honoured below.)
_OPEN_SCHEMA_SIGNATURES: frozenset = frozenset({
    # (empty — no consumer currently needs an open top-level shape)
})


# LLM-output parse sites that do NOT flow through generate_structured
# (they parse free-form ``generate`` text) and are explicitly exempted
# from conversion to the unknown-field floor, each with a reason. This
# registry exists so exemptions are documented and greppable rather
# than silent; a new free-form JSON parse of LLM output should either
# implement the floor locally (see core/audit/batch_glance.py,
# core/audit/llm_summaries.py, core/audit/spec_inference.py for the
# pattern) or be added here with a reason.
EXEMPT_FREEFORM_PARSE_SITES: tuple = (
    (
        "core/audit/dark_verify/_prompts.py",
        "parse_witness_response",
        (
            "prompt-module owned by the prompt-envelope work stream; the "
            "parse extracts an explicit field set into DarkWitnessSpec "
            "(unknown fields never propagate) and witness execution runs "
            "under the fail-closed sandbox"
        ),
    ),
    (
        "libexec/raptor-study-prep",
        "_llm_seed_concepts_from_names",
        (
            "response is a JSON array of identifier strings intersected "
            "against a mechanical allowlist (study-list names) — only "
            "already-known identifiers survive, so unknown values are "
            "structurally impossible"
        ),
    ),
    (
        "core/dataflow/barrier_synth.py",
        "default_completer/_extract_ql",
        (
            "output is CodeQL source text (open-ended code by design), not "
            "structured JSON; the synthesised query is validated by "
            "compiling and running it against before/after databases"
        ),
    ),
)


def _allowed_top_level_keys(schema: dict[str, Any]) -> set[str] | None:
    """Return the set of permitted top-level keys, or None when the
    schema does not describe a closed object (strict check skipped).

    Handles both schema formats used in the codebase:
      - JSON Schema: ``{"properties": {...}}`` — closed unless
        ``additionalProperties`` is explicitly truthy.
      - Simple: ``{"field": "type description"}`` (all-str values) —
        always closed.
    Unrecognised shapes (top-level arrays, mixed dicts) return None so
    the floor never rejects a response the schema didn't constrain.
    """
    if not isinstance(schema, dict) or not schema:
        return None
    if "properties" in schema:
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            return None
        if schema.get("additionalProperties"):
            return None  # explicitly-open object
        keys = set(props)
    elif "type" not in schema and all(isinstance(v, str) for v in schema.values()):
        # Simple format. A top-level "type" key marks a JSON Schema
        # fragment (e.g. {"type": "array"}) rather than a field list —
        # skip those conservatively. (A simple schema with a field
        # literally named "type" also skips: conservative, never
        # rejects a response the schema didn't clearly constrain.)
        keys = set(schema)
    else:
        return None
    if frozenset(keys) in _OPEN_SCHEMA_SIGNATURES:
        return None
    return keys


def unknown_response_fields(
    raw: Any,
    schema: dict[str, Any],
) -> list[str]:
    """Return the top-level keys of ``raw`` not permitted by ``schema``.

    Empty list means the response passes the strict floor (or the
    schema doesn't describe a closed object — see
    :func:`_allowed_top_level_keys`). Non-dict ``raw`` returns [] here;
    dict-shape enforcement stays with the caller's existing handling.
    """
    allowed = _allowed_top_level_keys(schema)
    if allowed is None or not isinstance(raw, dict):
        return []
    return sorted(k for k in raw if k not in allowed)


@dataclass
class FieldResult:
    """Outcome of validating a single field."""
    status: str   # "ok", "coerced", "missing", "invalid"
    original: Any = None


@dataclass
class ValidatedResponse:
    """Result of validate_structured_response."""
    data: dict[str, Any]
    quality: float
    incomplete: list[str] = field(default_factory=list)
    coerced: list[str] = field(default_factory=list)
    fields: dict[str, FieldResult] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


# ---- Field weights per schema ------------------------------------------------
# Keyed by a schema identifier (first required field tuple as a proxy).
# Unknown schemas get uniform weights.

_ANALYSIS_WEIGHTS: dict[str, float] = {
    "is_true_positive": 1.0,
    "is_exploitable": 1.0,
    "reasoning": 1.0,
    "confidence": 0.8,
    "severity_assessment": 0.8,
    "ruling": 0.8,
    "vuln_type": 0.7,
    "exploitability_score": 0.6,
    "attack_scenario": 0.5,
    "cvss_vector": 0.5,
    "cwe_id": 0.4,
    "dataflow_summary": 0.3,
    "remediation": 0.3,
    "false_positive_reason": 0.2,
    "impact": 0.3,
    "prerequisites": 0.2,
}

_FINDING_RESULT_WEIGHTS: dict[str, float] = {
    "finding_id": 1.0,
    "is_true_positive": 1.0,
    "is_exploitable": 1.0,
    "reasoning": 1.0,
    "confidence": 0.8,
    "severity_assessment": 0.8,
    "ruling": 0.8,
    "vuln_type": 0.7,
    "exploitability_score": 0.6,
    "attack_scenario": 0.5,
    "cvss_vector": 0.5,
    "cwe_id": 0.4,
    "dataflow_summary": 0.3,
    "remediation": 0.3,
    "false_positive_reason": 0.2,
    "tool": 0.1,
    "rule_id": 0.1,
    "exploit_code": 0.1,
    "patch_code": 0.1,
}

_DATAFLOW_VALIDATION_WEIGHTS: dict[str, float] = {
    "is_exploitable": 1.0,
    "source_attacker_controlled": 1.0,
    "sanitizers_effective": 0.9,
    "path_reachable": 0.9,
    "exploitability_confidence": 0.8,
    "exploitability_reasoning": 0.8,
    "false_positive": 0.7,
    "attack_complexity": 0.6,
    "source_type": 0.5,
    "source_reasoning": 0.5,
    "sanitizers_found": 0.4,
    "sanitizer_details": 0.3,
    "reachability_barriers": 0.3,
    "attack_prerequisites": 0.3,
    "attack_payload_concept": 0.3,
    "impact_if_exploited": 0.4,
    "cvss_estimate": 0.3,
    "false_positive_reason": 0.2,
}

# Registry: recognise schema by its field set and return the right weights.
_WEIGHT_REGISTRY: list[tuple[set[str], dict[str, float]]] = [
    ({"finding_id", "is_true_positive", "is_exploitable", "reasoning"}, _FINDING_RESULT_WEIGHTS),
    ({"source_attacker_controlled", "sanitizers_effective", "path_reachable"}, _DATAFLOW_VALIDATION_WEIGHTS),
    ({"is_true_positive", "is_exploitable", "reasoning"}, _ANALYSIS_WEIGHTS),
]

_DEFAULT_WEIGHT = 0.5

# Quality threshold below which ``quality_retry_prompt`` triggers a
# single retry pass. 0.5 == "half the weighted fields are missing or
# coerced from non-conformant values". Anything lower than this is
# noisier than a fresh call; anything higher would retry on responses
# that are already usable. Tuned on the agentic+/validate retry-rate
# data — at 0.5 the retry path lands on ~6% of structured responses
# and improves them in ~80% of those cases. Lifted from a magic
# default at ``quality_retry_prompt(..., threshold=0.5)`` so all
# callers (and the unit tests) reference one number.
_QUALITY_RETRY_THRESHOLD: float = 0.5


def _resolve_weights(schema: dict[str, Any]) -> dict[str, float]:
    """Pick the right weight table for a schema, or fall back to uniform."""
    props = _get_properties(schema)
    field_names = set(props)
    for signature, weights in _WEIGHT_REGISTRY:
        if signature <= field_names:
            return weights
    return dict.fromkeys(field_names, _DEFAULT_WEIGHT)


# ---- Schema helpers ----------------------------------------------------------

def _get_properties(schema: dict[str, Any]) -> dict[str, Any]:
    if "properties" in schema:
        return schema.get("properties", {})
    # Simple schema: values are description strings like "boolean" or
    # "float (0.0-1.0)".  Return as-is — _get_field_type and _is_nullable
    # both handle string descriptions.
    return schema


def _get_required(schema: dict[str, Any]) -> set[str]:
    if "properties" in schema:
        return set(schema.get("required", []))
    return set(schema)


def _get_field_type(field_spec: Any) -> str:
    """Extract the primary type from a JSON Schema property or simple description."""
    if isinstance(field_spec, str):
        parts = field_spec.split()
        token = parts[0].strip().lower() if parts else "string"
        return {"bool": "boolean", "str": "string", "int": "integer",
                "float": "number", "list": "array"}.get(token, token)
    if isinstance(field_spec, dict):
        t = field_spec.get("type", "string")
        if isinstance(t, list):
            return next((x for x in t if x != "null"), "string")
        return t
    return "string"


# Token-level match: a substring check on "null" also matched words
# that merely contain it ("nullify", "annulled"), silently marking a
# field nullable from unrelated description prose.
_NULLABLE_TOKEN_RE = re.compile(r"\bnull(?:able)?\b", re.IGNORECASE)


def _is_nullable(field_spec: Any) -> bool:
    if isinstance(field_spec, str):
        return bool(_NULLABLE_TOKEN_RE.search(field_spec))
    if isinstance(field_spec, dict):
        t = field_spec.get("type")
        if isinstance(t, list) and "null" in t:
            return True
    return False


# ---- Domain normalisers ------------------------------------------------------
# Each returns (normalised_value, was_coerced).

def _normalise_vuln_type(value: Any) -> tuple[Any, bool]:
    if not isinstance(value, str) or not value:
        return value, False
    normalised = normalise_vuln_type(value)
    return normalised, normalised != value


def _normalise_status_field(value: Any) -> tuple[Any, bool]:
    # Direct import from `core.status` (the helper's new home).
    # Pre-fix this imported from `packages.exploitability_validation.orchestrator`
    # which was a layering inversion (core → packages); deferred via
    # inline import but still a runtime cross-package coupling that
    # broke clean dependency analysis (and would have hit a circular
    # import the moment another core/ consumer also wanted the helper).
    from core.status import normalize_status
    if not isinstance(value, str) or not value:
        return value, False
    normalised = normalize_status(value)
    return normalised, normalised != value


def _normalise_severity(value: Any) -> tuple[Any, bool]:
    if not isinstance(value, str) or not value:
        return value, False
    lower = value.lower().strip()
    if lower in SEVERITY_LEVELS:
        return lower, lower != value
    return value, False


def _normalise_confidence(value: Any) -> tuple[Any, bool]:
    if not isinstance(value, str) or not value:
        return value, False
    lower = value.lower().strip()
    if lower in CONFIDENCE_LEVELS:
        return lower, lower != value
    return value, False


_DOMAIN_NORMALISERS: dict[str, Any] = {
    "vuln_type": _normalise_vuln_type,
    "ruling": _normalise_status_field,
    "severity_assessment": _normalise_severity,
    "confidence": _normalise_confidence,
    "final_status": _normalise_status_field,
    "status": _normalise_status_field,
}


# ---- Domain validators -------------------------------------------------------
# Each returns True if the value is acceptable after normalisation.

def _validate_vuln_type(value: Any) -> bool:
    return isinstance(value, str) and value in VULN_TYPES


def _validate_ruling(value: Any) -> bool:
    return isinstance(value, str) and value in AGENTIC_RULING_VALUES


def _validate_severity(value: Any) -> bool:
    return isinstance(value, str) and value in SEVERITY_LEVELS


def _validate_confidence(value: Any) -> bool:
    return isinstance(value, str) and value in CONFIDENCE_LEVELS


def _validate_cvss_vector(value: Any) -> bool:
    return isinstance(value, str) and bool(_CVSS_RE.match(value))


def _validate_cwe_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_CWE_RE.match(value))


def _validate_score_0_1(value: Any) -> bool:
    if not isinstance(value, (int, float)):
        return False
    if math.isnan(value) or math.isinf(value):
        return False
    return 0.0 <= value <= 1.0


def _validate_score_0_10(value: Any) -> bool:
    if not isinstance(value, (int, float)):
        return False
    if math.isnan(value) or math.isinf(value):
        return False
    return 0.0 <= value <= 10.0


_DOMAIN_VALIDATORS: dict[str, Any] = {
    "vuln_type": _validate_vuln_type,
    "ruling": _validate_ruling,
    "severity_assessment": _validate_severity,
    "confidence": _validate_confidence,
    "cvss_vector": _validate_cvss_vector,
    "cwe_id": _validate_cwe_id,
    "exploitability_score": _validate_score_0_1,
    "exploitability_confidence": _validate_score_0_1,
    "cvss_score_estimate": _validate_score_0_10,
    "cvss_estimate": _validate_score_0_10,
}


# ---- Schema enum enforcement -------------------------------------------------

def _enforce_enum(value: Any, enum_values: list[Any]) -> tuple[Any, bool, bool]:
    """Check a value against a schema ``enum`` list.

    Returns ``(value, ok, coerced)``. Exact membership passes the value
    untouched; a string that strip/casefolds onto a string member is
    coerced to that member (mirroring the severity/confidence domain
    normalisers); anything else fails — the caller nulls it. Non-string
    enum members (integers, booleans) require exact membership.
    """
    try:
        if value in enum_values:
            return value, True, False
    except TypeError:
        return value, False, False
    if isinstance(value, str):
        folded = value.strip().casefold()
        for member in enum_values:
            if isinstance(member, str) and member.strip().casefold() == folded:
                return member, True, True
    return value, False, False


def _validate_array_items(
    values: list[Any], items_spec: dict[str, Any],
) -> tuple["list[Any] | None", bool, bool]:
    """Validate array elements against the schema ``items`` spec.

    Returns ``(cleaned, coerced, lossy)``. Object items keep undeclared
    keys as-is; each declared property present on the item is
    type-coerced and enum-checked, and a failing property becomes None
    (the item survives so its good properties still flow). Nested
    arrays recurse. Scalar items failing type coercion or the enum are
    dropped. ``cleaned`` is None when every element of a non-empty
    array was dropped — silently returning ``[]`` would hide a
    wholesale discard, the same doctrine as the array branch of
    ``_coerce_value``. ``lossy`` reports any dropped item or nulled
    property so the caller can flag the field for the corrective retry.
    """
    item_type = _get_field_type(items_spec)
    cleaned: list[Any] = []
    coerced = False
    lossy = False
    if item_type == "object":
        item_props = items_spec.get("properties")
        for item in values:
            if not isinstance(item, dict):
                lossy = True
                continue
            if not isinstance(item_props, dict):
                cleaned.append(item)
                continue
            new_item = dict(item)
            for prop_name, prop_spec in item_props.items():
                if prop_name not in new_item:
                    continue
                pv = new_item[prop_name]
                if pv is None:
                    continue
                prop_type = _get_field_type(prop_spec)
                pv, prop_coerced = _coerce_value(pv, prop_type)
                coerced = coerced or prop_coerced
                if pv is None:
                    new_item[prop_name] = None
                    lossy = True
                    continue
                enum_values = (prop_spec.get("enum")
                               if isinstance(prop_spec, dict) else None)
                if isinstance(enum_values, list) and enum_values:
                    pv, enum_ok, enum_coerced = _enforce_enum(pv, enum_values)
                    coerced = coerced or enum_coerced
                    if not enum_ok:
                        new_item[prop_name] = None
                        lossy = True
                        continue
                if (prop_type == "array" and isinstance(pv, list)
                        and isinstance(prop_spec, dict)
                        and isinstance(prop_spec.get("items"), dict)):
                    pv, sub_coerced, sub_lossy = _validate_array_items(
                        pv, prop_spec["items"])
                    coerced = coerced or sub_coerced
                    lossy = lossy or sub_lossy
                new_item[prop_name] = pv
            cleaned.append(new_item)
    else:
        enum_values = items_spec.get("enum")
        nested_spec = items_spec.get("items")
        for item in values:
            item, item_coerced = _coerce_value(item, item_type)
            if item is None:
                lossy = True
                continue
            # Array-typed items recurse — without this, an
            # array-of-arrays passed its inner elements through with
            # their type/enum constraints unenforced.
            if (item_type == "array" and isinstance(item, list)
                    and isinstance(nested_spec, dict)):
                item, sub_coerced, sub_lossy = _validate_array_items(
                    item, nested_spec)
                item_coerced = item_coerced or sub_coerced
                lossy = lossy or sub_lossy
                if item is None:
                    lossy = True
                    continue
            if isinstance(enum_values, list) and enum_values:
                item, enum_ok, enum_coerced = _enforce_enum(item, enum_values)
                item_coerced = item_coerced or enum_coerced
                if not enum_ok:
                    lossy = True
                    continue
            coerced = coerced or item_coerced
            cleaned.append(item)
    if values and not cleaned:
        return None, coerced, True
    return cleaned, coerced, lossy


# ---- Type coercion -----------------------------------------------------------

def _coerce_value(value: Any, field_type: str) -> tuple[Any, bool]:
    """Coerce a value to the target type.  Returns (value, was_coerced)."""
    if field_type == "boolean":
        if isinstance(value, bool):
            return value, False
        if isinstance(value, str):
            # Strip before matching (mirrors the severity/confidence
            # normalisers) — 'true ' must not silently flip to False.
            # An unrecognised string is a FAILED coercion (None →
            # invalid + incomplete downstream, feeding the corrective
            # retry), never a silent False: fields like
            # ``is_exploitable`` must not be decided by garbage text.
            lowered = value.strip().lower()
            if lowered in ("true", "yes", "1"):
                return True, True
            if lowered in ("false", "no", "0"):
                return False, True
            return None, True
        if isinstance(value, (int, float)):
            return bool(value), True
        return None, True

    if field_type == "number":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return value, False
        try:
            return float(value), True
        except (ValueError, TypeError):
            return None, True

    if field_type == "integer":
        if isinstance(value, int) and not isinstance(value, bool):
            return value, False
        try:
            return int(value), True
        except (ValueError, TypeError):
            return None, True

    if field_type == "string":
        if isinstance(value, str):
            return value, False
        if value is None:
            return "", True
        return str(value), True

    if field_type == "array":
        if isinstance(value, list):
            return value, False
        if isinstance(value, str):
            return [value], True
        # No faithful array reading — substituting ``[]`` silently
        # discarded the whole value at near-full ("coerced") credit.
        # FAILED coercion instead: None → invalid + incomplete
        # downstream, so the data loss is visible and retryable.
        return None, True

    if field_type == "object":
        if isinstance(value, dict):
            return value, False
        # Same wholesale-discard hazard as the array branch above.
        return None, True

    return value, False


# ---- Main entry point --------------------------------------------------------

def validate_structured_response(
    raw: dict[str, Any],
    schema: dict[str, Any],
) -> ValidatedResponse:
    """Validate and normalise an LLM response dict against a schema.

    Per-field: coerce types, apply domain normalisers, validate domain
    constraints, score quality.  Keeps good fields, nulls bad ones,
    flags everything.
    """
    if not isinstance(raw, dict):
        return ValidatedResponse(
            data={}, quality=0.0,
            incomplete=list(_get_properties(schema).keys()),
            raw={},
        )

    properties = _get_properties(schema)
    required = _get_required(schema)
    weights = _resolve_weights(schema)

    data: dict[str, Any] = {}
    fields: dict[str, FieldResult] = {}
    incomplete: list[str] = []
    coerced_fields: list[str] = []

    weighted_score = 0.0
    total_weight = 0.0

    for field_name, field_spec in properties.items():
        weight = weights.get(field_name, _DEFAULT_WEIGHT)
        total_weight += weight
        field_type = _get_field_type(field_spec)
        nullable = _is_nullable(field_spec)

        if field_name not in raw:
            if nullable or field_name not in required:
                data[field_name] = None
                fields[field_name] = FieldResult(status="missing")
                # A missing optional field earns half its weight —
                # partial credit, not a free pass: a response omitting
                # every optional field scores 0.5, exactly at
                # _QUALITY_RETRY_THRESHOLD.
                weighted_score += weight * 0.5
            else:
                data[field_name] = None
                fields[field_name] = FieldResult(status="missing")
                incomplete.append(field_name)
            continue

        value = raw[field_name]
        original = value
        was_coerced = False

        # Null handling
        if value is None:
            if nullable:
                data[field_name] = None
                fields[field_name] = FieldResult(status="ok", original=original)
                weighted_score += weight
                continue
            data[field_name] = None
            fields[field_name] = FieldResult(status="invalid", original=original)
            incomplete.append(field_name)
            continue

        # Type coercion
        value, type_coerced = _coerce_value(value, field_type)
        was_coerced = was_coerced or type_coerced

        if value is None and not nullable:
            data[field_name] = None
            fields[field_name] = FieldResult(status="invalid", original=original)
            incomplete.append(field_name)
            continue

        # Domain normalisation
        normaliser = _DOMAIN_NORMALISERS.get(field_name)
        if normaliser is not None and value is not None:
            value, norm_coerced = normaliser(value)
            was_coerced = was_coerced or norm_coerced

        # Schema enum enforcement. The schema's own ``enum`` list is
        # the schema author's declared value set — honoured for EVERY
        # field, not just the names the domain tables happen to cover
        # (pre-fix, a field like "severity" with a schema enum but no
        # domain entry accepted arbitrary free text). The field-name
        # domain tables below remain the STRICTER overlay: a value the
        # schema enum admits can still be nulled by its domain
        # validator.
        enum_values = (field_spec.get("enum")
                       if isinstance(field_spec, dict) else None)
        if (isinstance(enum_values, list) and enum_values
                and value is not None):
            value, enum_ok, enum_coerced = _enforce_enum(value, enum_values)
            was_coerced = was_coerced or enum_coerced
            if not enum_ok:
                data[field_name] = None
                status = "coerced" if was_coerced else "invalid"
                fields[field_name] = FieldResult(status=status, original=original)
                incomplete.append(field_name)
                if was_coerced:
                    coerced_fields.append(field_name)
                    weighted_score += weight * 0.5
                else:
                    weighted_score += weight * 0.25
                continue

        # Domain validation. Rejected values are NULLED, honouring the
        # module contract ("nulls bad ones") — keeping them let e.g. a
        # score of 8 on a 0-1 scale flow into triage. Both branches
        # flag the field incomplete so the loss is visible and the
        # corrective retry can target it; the partial quality credit
        # (coerced 0.5 / invalid 0.25) is unchanged.
        validator = _DOMAIN_VALIDATORS.get(field_name)
        if validator is not None and value is not None and not validator(value):
            data[field_name] = None
            status = "coerced" if was_coerced else "invalid"
            fields[field_name] = FieldResult(status=status, original=original)
            incomplete.append(field_name)
            if was_coerced:
                coerced_fields.append(field_name)
                weighted_score += weight * 0.5
            else:
                weighted_score += weight * 0.25
            continue

        # Array item validation. A declared ``items`` spec is a
        # per-element contract — pre-fix the array passed as one
        # opaque blob, so nested enum fields (verdicts, confidence
        # tiers) carried arbitrary free text into consumers.
        items_spec = (field_spec.get("items")
                      if isinstance(field_spec, dict) else None)
        if (field_type == "array" and isinstance(value, list)
                and isinstance(items_spec, dict)):
            cleaned, items_coerced, lossy = _validate_array_items(
                value, items_spec)
            was_coerced = was_coerced or items_coerced
            if cleaned is None:
                # Every element failed — nulling beats returning [] at
                # near-full credit (wholesale discard must be visible).
                data[field_name] = None
                fields[field_name] = FieldResult(status="invalid", original=original)
                incomplete.append(field_name)
                weighted_score += weight * 0.25
                continue
            value = cleaned
            if lossy:
                # Some elements/properties were dropped or nulled —
                # keep the good remainder but flag the field so the
                # corrective retry can target the loss.
                data[field_name] = value
                fields[field_name] = FieldResult(status="coerced", original=original)
                coerced_fields.append(field_name)
                incomplete.append(field_name)
                weighted_score += weight * 0.5
                continue

        # Passed
        data[field_name] = value
        if was_coerced:
            fields[field_name] = FieldResult(status="coerced", original=original)
            coerced_fields.append(field_name)
            weighted_score += weight * 0.9
        else:
            fields[field_name] = FieldResult(status="ok", original=original)
            weighted_score += weight

    # Pre-fix the no-data branch (`total_weight == 0`) silently
    # returned `quality=0.0`, identical to "we have data and every
    # field scored 0". Downstream consumers that gate on quality
    # (consensus, retry decisions) can't tell whether:
    #   * The response had fields and they all failed (quality=0
    #     because every check returned 0) — operator should
    #     investigate the response.
    #   * The response had NO scorable fields (quality=0 because
    #     no data went in) — operator should investigate the
    #     SCHEMA / field-selection logic.
    # Both look the same in the output. Log a debug line on the
    # no-data path so the operator can grep for it when a quality
    # value is suspicious. Behaviour-equivalent (still returns 0).
    if total_weight > 0:
        quality = weighted_score / total_weight
    else:
        import logging
        logging.getLogger(__name__).debug(
            "response_validation: no scorable fields (total_weight=0); "
            "quality defaulting to 0 — verify schema / field-selection"
        )
        quality = 0.0
    quality = max(0.0, min(1.0, quality))

    # Deep-copy `raw` so a downstream caller mutating
    # `validated.raw["nested"]["field"]` doesn't reach back through
    # the shallow `dict(raw)` and mutate the original LLM response —
    # which OTHER readers (telemetry, retry-prompt construction,
    # judge dispatch) may still be reading. Cheap relative to the
    # LLM call cost; necessary for isolation.
    from copy import deepcopy
    return ValidatedResponse(
        data=data,
        quality=quality,
        incomplete=incomplete,
        coerced=coerced_fields,
        fields=fields,
        raw=deepcopy(raw),
    )


def _quality_retry_prompt(original_prompt: str, incomplete: list[str],
                         coerced: list[str]) -> str:
    """Build a retry prompt that tells the LLM which fields need fixing."""
    problems = []
    if incomplete:
        problems.append(
            f"Missing or invalid fields: {', '.join(incomplete)}")
    if coerced:
        problems.append(
            f"Fields that needed type coercion (please return correct types): "
            f"{', '.join(coerced)}")
    fix_section = "\n".join(f"- {p}" for p in problems)
    return (
        f"{original_prompt}\n\n"
        f"IMPORTANT: Your previous response had these problems:\n"
        f"{fix_section}\n\n"
        f"Please fix these fields and return the complete JSON again."
    )


def attempt_quality_retry(
    llm: Any,
    validated: ValidatedResponse,
    prompt: str,
    schema: dict[str, Any],
    *,
    system_prompt: str | None = None,
    task_type: Any = None,
    threshold: float = _QUALITY_RETRY_THRESHOLD,
) -> ValidatedResponse:
    """If `validated.quality` is below `threshold`, build a corrective
    retry prompt and call the LLM once more. Return whichever response
    is higher quality.

    Single-retry only — multi-pass compounds cost without strong
    evidence it improves quality further.

    No-ops when:
      * quality is already at/above threshold
      * `validated` has no `incomplete` / `coerced` fields to retry on
        (the threshold was tripped by something else — no actionable
        corrective prompt to build)
      * the LLM call raises or returns None (logged at debug)

    The helper is generic over the LLM interface — it expects a
    ``generate_structured(prompt=..., schema=..., system_prompt=...,
    task_type=...)`` method returning ``(raw, response)``. Both
    ``self.llm`` (LLMClient) and the dispatch path satisfy this.
    """
    if validated.quality >= threshold:
        return validated
    if not validated.incomplete and not validated.coerced:
        return validated

    retry_prompt = _quality_retry_prompt(
        prompt, validated.incomplete, validated.coerced,
    )

    kwargs: dict[str, Any] = {"prompt": retry_prompt, "schema": schema}
    if system_prompt is not None:
        kwargs["system_prompt"] = system_prompt
    if task_type is not None:
        kwargs["task_type"] = task_type

    try:
        raw_retry, _ = llm.generate_structured(**kwargs)
    except Exception as e:  # noqa: BLE001 — retry must never break the caller
        # Retry must never break the caller. Fall back to the original
        # validated response and let the caller log the low-quality
        # warning the same way it would have without retry.
        import logging
        logging.getLogger(__name__).debug(
            "quality_retry: generate_structured raised: %s", e,
        )
        return validated

    if raw_retry is None:
        return validated

    validated_retry = validate_structured_response(raw_retry, schema)
    return validated_retry if validated_retry.quality > validated.quality else validated
