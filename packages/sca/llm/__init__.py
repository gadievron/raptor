"""LLM-assisted analysis stages for ``raptor-sca``.

Shared infrastructure that every LLM stage uses:

1. ``get_llm_client()`` — obtain a configured :class:`LLMClient`.
2. ``run_stage()`` — the canonical call pattern: build prompt →
   preflight → generate_structured → validate → sanitise → telemetry.
3. Defence primitives re-exported for convenience.

All stages degrade gracefully: when no LLM is reachable the caller
gets ``None`` and the pipeline continues with mechanical-only results.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from core.llm.config import ModelConfig

from pydantic import BaseModel

from core.security.llm_response_schema import validate_response
from core.security.prompt_defense_profiles import get_profile_for
from core.security.prompt_envelope import (
    TaintedString,
    UntrustedBlock,
    build_prompt,
)
from core.security.prompt_input_preflight import PreflightResult, preflight
from core.security.prompt_output_sanitise import sanitise_string
from core.security.prompt_telemetry import defense_telemetry

logger = logging.getLogger(__name__)

_TASK_TYPE = "sca_review"


# ------------------------------------------------------------------
# Client factory
# ------------------------------------------------------------------

def get_llm_client():
    """Return a configured :class:`LLMClient`, or ``None`` if
    unavailable. SCA keeps its full-``LLMConfig`` shape (specialized
    fast-tier routing included) and its ``enabled`` gate; the client
    construction itself delegates to the soft-fail factory in
    :mod:`core.llm.factory`."""
    from core.llm._models_config_custody import UnusableModelsConfigError
    from core.llm.entry_endpoint import UnsupportedEndpointError
    from core.llm.litellm_migration import ModelsConfigMigrationRequired
    try:
        from core.llm.config import LLMConfig
        from core.llm.factory import get_client
        config = LLMConfig()
        if not config.primary_model or not config.primary_model.enabled:
            logger.info("sca.llm: no enabled LLM model — LLM stages disabled")
            return None
        client = get_client(config)
        if client is None:
            logger.info(
                "sca.llm: LLM client unavailable — LLM stages disabled",
            )
        return client
    except (ModelsConfigMigrationRequired, UnsupportedEndpointError) as reason:
        logger.warning("sca.llm: LLM stages disabled. %s", reason)
        return None
    except UnusableModelsConfigError as unusable:
        logger.warning("sca.llm: LLM stages disabled. %s", unusable.brief)
        return None
    except Exception:
        logger.info("sca.llm: LLM client unavailable — LLM stages disabled",
                     exc_info=True)
        return None


# ------------------------------------------------------------------
# Stage result
# ------------------------------------------------------------------

@dataclass
class StageResult:
    """Outcome of a single LLM stage invocation."""
    model: BaseModel | None
    raw: str | None
    preflight_hit: bool
    confidence_haircut: float
    cost: float
    error: str | None = None


# ------------------------------------------------------------------
# Canonical run helper
# ------------------------------------------------------------------

def run_stage(
    *,
    client,
    system: str,
    untrusted_blocks: tuple[UntrustedBlock, ...],
    slots: dict[str, TaintedString],
    schema_cls: type[BaseModel],
    model_id: str | None = None,
    task_type: str = _TASK_TYPE,
    _record_preflight: bool = True,
) -> StageResult:
    """Execute the full defence-in-depth LLM call pattern.

    1. ``preflight()`` on every untrusted block.
    2. ``build_prompt()`` with per-model defence profile.
    3. ``generate_structured()`` via the LLM client.
    4. ``validate_response()`` with single re-prompt on schema mismatch.
    5. ``sanitise_string()`` on every string field.
    6. Record telemetry.

    ``model_id`` (``provider/model_name``) routes the generation to that
    specific model: it is resolved to the matching ``ModelConfig`` on
    the client's config and passed to ``generate_structured`` as a
    per-call override, and the same ID selects the defence profile —
    the profile always corresponds to the model that actually
    generates. When the ID cannot be resolved the stage FAILS (error
    result) rather than silently generating with the primary model:
    callers pass ``model_id`` precisely because the primary must not
    answer (e.g. independent cross-family verification).

    Returns a :class:`StageResult`; ``model`` is ``None`` when the call
    fails or the response doesn't validate after re-prompt.
    """
    # 1. Preflight — aggregate across all untrusted blocks.
    pf_results: list[PreflightResult] = [preflight(block.content) for block in untrusted_blocks]
    any_hit = any(pf.has_injection_indicators for pf in pf_results)
    haircut = 0.5 if any_hit else 1.0

    if _record_preflight:
        for pf in pf_results:
            defense_telemetry.record_preflight(hit=pf.has_injection_indicators)

    # 2. Build prompt with defence envelope; resolve any explicit
    #    model routing before spending tokens.
    model_override = None
    if model_id is None:
        model_id = _resolve_model_id(client)
    else:
        model_override = _resolve_model_config(client, model_id)
        if model_override is None:
            logger.warning(
                "sca.llm: requested model %s not found on client config "
                "— refusing to generate with the default model", model_id,
            )
            return StageResult(
                model=None, raw=None, preflight_hit=any_hit,
                confidence_haircut=haircut, cost=0.0,
                error=f"model {model_id} not resolvable on client config",
            )
    profile = get_profile_for(model_id)
    bundle = build_prompt(
        system=system,
        profile=profile,
        untrusted_blocks=untrusted_blocks,
        slots=slots,
    )

    system_prompt = next(
        (m.content for m in bundle.messages if m.role == "system"), system)
    user_prompt = next(
        (m.content for m in bundle.messages if m.role == "user"), "")

    # 3. generate_structured — model_config overrides the client's
    #    default model selection for this call only.
    gen_kwargs: dict[str, Any] = {}
    if model_override is not None:
        gen_kwargs["model_config"] = model_override
    json_schema = schema_cls.model_json_schema()
    try:
        resp = client.generate_structured(
            prompt=user_prompt,
            schema=json_schema,
            system_prompt=system_prompt,
            task_type=task_type,
            **gen_kwargs,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("sca.llm: generate_structured failed: %s", exc)
        return StageResult(
            model=None, raw=None, preflight_hit=any_hit,
            confidence_haircut=haircut, cost=0.0,
            error=str(exc),
        )

    raw_text = resp.raw or ""
    cost = resp.cost or 0.0

    # 4. Validate response against Pydantic schema.
    import json as _json
    raw_for_validate = (
        _json.dumps(resp.result) if isinstance(resp.result, dict) else raw_text
    )

    _retry_fired = [False]
    # Mutable so the retry closure can add its own spend — the
    # schema-retry call is a second paid generation; dropping its
    # cost undercounted exactly the runs where the model misbehaved.
    _extra_cost = [0.0]

    def _retry():
        _retry_fired[0] = True
        r2 = client.generate_structured(
            prompt=user_prompt + "\n\nYour previous response did not match "
                   "the required JSON schema. Please try again, returning "
                   "ONLY valid JSON matching the schema.",
            schema=json_schema,
            system_prompt=system_prompt,
            task_type=task_type,
            **gen_kwargs,
        )
        _extra_cost[0] += r2.cost or 0.0
        return _json.dumps(r2.result) if isinstance(r2.result, dict) else (r2.raw or "")

    validated = validate_response(raw_for_validate, schema_cls, llm_call=_retry)

    # 5. Sanitise string fields.
    if validated is not None:
        validated = _sanitise_model(validated)

    # 6. Telemetry.
    defense_telemetry.record_response(
        model_id=model_id,
        profile_name=profile.name,
        nonce=getattr(bundle, "nonce", ""),
        raw_response=raw_text,
        schema_accepted=validated is not None,
        schema_retried=_retry_fired[0],
    )

    return StageResult(
        model=validated,
        raw=raw_text,
        preflight_hit=any_hit,
        confidence_haircut=haircut,
        cost=cost + _extra_cost[0],
    )


# ------------------------------------------------------------------
# Cross-family verification
# ------------------------------------------------------------------

def cross_family_check(
    *,
    client,
    system: str,
    untrusted_blocks: tuple[UntrustedBlock, ...],
    slots: dict[str, TaintedString],
    schema_cls: type[BaseModel],
    primary_result: StageResult,
    verdict_field: str = "verdict",
    high_severity_values: tuple[str, ...] = ("malicious", "suspicious"),
    task_type: str = _TASK_TYPE,
) -> StageResult:
    """Re-run a stage with a different-family model when the primary
    verdict is high-severity.

    Returns the primary result unchanged when:
    - the primary verdict is not high-severity,
    - no cross-family model is available,
    - the checker call fails.

    When both models agree, confidence stays. When they disagree, the
    conservative (higher-severity) verdict wins but confidence is capped
    at ``"medium"``. Severity order follows ``high_severity_values``
    (earlier = more severe; verdicts outside the tuple rank below all of
    them), so a checker that escalates — primary ``"suspicious"``,
    checker ``"malicious"`` — raises the verdict; a checker that
    downgrades keeps the primary's. The primary's other fields are kept
    either way.
    """
    if primary_result.model is None:
        return primary_result
    primary_verdict = getattr(primary_result.model, verdict_field, None)
    if primary_verdict not in high_severity_values:
        return primary_result

    checker_model = _select_checker(client)
    if checker_model is None:
        logger.debug("sca.llm: no cross-family model available")
        return primary_result

    checker_result = run_stage(
        client=client,
        system=system,
        untrusted_blocks=untrusted_blocks,
        slots=slots,
        schema_cls=schema_cls,
        model_id=checker_model,
        task_type=task_type + "_cross_check",
        _record_preflight=False,
    )

    if checker_result.model is None:
        return primary_result

    checker_verdict = getattr(checker_result.model, verdict_field, None)
    if checker_verdict == primary_verdict:
        logger.info("sca.llm: cross-family check agreed: %s", primary_verdict)
        return StageResult(
            model=primary_result.model,
            raw=primary_result.raw,
            preflight_hit=primary_result.preflight_hit,
            confidence_haircut=primary_result.confidence_haircut,
            cost=primary_result.cost + checker_result.cost,
        )

    # Conservative merge: the higher-severity verdict wins.
    def _severity_rank(verdict) -> int:
        try:
            return high_severity_values.index(verdict)
        except ValueError:
            return len(high_severity_values)

    winning = (checker_verdict
               if _severity_rank(checker_verdict) < _severity_rank(primary_verdict)
               else primary_verdict)
    logger.info(
        "sca.llm: cross-family disagreement: primary=%s checker=%s "
        "— taking conservative (%s)",
        primary_verdict, checker_verdict, winning,
    )
    updates: dict[str, Any] = {}
    if winning != primary_verdict:
        updates[verdict_field] = winning
    if hasattr(primary_result.model, "confidence"):
        cur = getattr(primary_result.model, "confidence", "medium")
        updates["confidence"] = cur if cur in ("low",) else "medium"
    model = (primary_result.model.model_copy(update=updates)
             if updates else primary_result.model)
    return StageResult(
        model=model,
        raw=primary_result.raw,
        preflight_hit=primary_result.preflight_hit,
        confidence_haircut=primary_result.confidence_haircut,
        cost=primary_result.cost + checker_result.cost,
    )


def _select_checker(client) -> str | None:
    """Pick a cross-family model from the client's config."""
    try:
        from core.llm.egress import is_local_main_model, may_take_over
        from core.security.llm_family import select_cross_family_checker
        primary = _resolve_model_id(client)
        candidates: list[str] = []
        cfg = client.config
        if hasattr(cfg, "consensus_models"):
            candidates.extend(
                f"{m.provider}/{m.model_name}" for m in cfg.consensus_models
                if m.enabled
            )
        if hasattr(cfg, "fallback_models"):
            candidates.extend(
                f"{m.provider}/{m.model_name}" for m in cfg.fallback_models
                if m.enabled and (
                    not is_local_main_model(cfg.primary_model)
                    or may_take_over(m, cfg.primary_model, cfg.primary_model))
            )
        return select_cross_family_checker(primary, candidates)
    except Exception:  # noqa: BLE001
        return None


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _resolve_model_id(client) -> str:
    """Best-effort model ID for defence-profile selection."""
    try:
        cfg = client.config.primary_model
        return f"{cfg.provider}/{cfg.model_name}"
    except Exception:  # noqa: BLE001
        return "unknown"


def _resolve_model_config(client, model_id: str) -> "ModelConfig | None":
    """Map a ``provider/model_name`` ID to the matching ``ModelConfig``
    on the client's config, or ``None`` when no configured model
    matches. Searched pools: primary, consensus, fallback, judge,
    aggregate — the same pools checker selection draws from."""
    try:
        cfg = client.config
    except Exception:  # noqa: BLE001
        return None
    candidates = []
    primary = getattr(cfg, "primary_model", None)
    if primary is not None:
        candidates.append(primary)
    for attr in ("consensus_models", "fallback_models",
                 "judge_models", "aggregate_models"):
        candidates.extend(getattr(cfg, attr, None) or [])
    for mc in candidates:
        try:
            if f"{mc.provider}/{mc.model_name}" == model_id:
                return mc
        except Exception:  # noqa: BLE001, S112 — malformed entry: skip
            continue
    return None


def _sanitise_model(m: BaseModel) -> BaseModel:
    """Apply ``sanitise_string`` to every ``str`` / ``list[str]`` field,
    recursing into nested Pydantic models and lists thereof."""
    updates: dict[str, Any] = {}
    for name in m.__class__.model_fields:
        val = getattr(m, name)
        if isinstance(val, str):
            updates[name] = sanitise_string(val, max_chars=1000)
        elif isinstance(val, BaseModel):
            updates[name] = _sanitise_model(val)
        elif isinstance(val, list) and val:
            if isinstance(val[0], str):
                updates[name] = [sanitise_string(s, max_chars=500) for s in val]
            elif isinstance(val[0], BaseModel):
                updates[name] = [_sanitise_model(item) for item in val]
    if updates:
        return m.model_copy(update=updates)
    return m


__all__ = [
    "StageResult",
    "TaintedString",
    "UntrustedBlock",
    "get_llm_client",
    "run_stage",
    "sanitise_string",
]
