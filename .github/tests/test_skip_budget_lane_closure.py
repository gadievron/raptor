"""Closure: every skip-budget lane a workflow checks is recorded.

``check_skip_budget.py`` treats an unrecorded lane as the adoption
path — it prints the observed count and exits 0, never failing. That
is correct for a brand-new lane, but it means a lane MISSING from
``skip_budget_baseline.json`` is silently ungated: its suites can
skip wholesale (toolchain regression, marker drift, a vanished
fixture host) and every run stays green. The baseline once recorded
3 lanes while the workflows checked 20+ — the tier and nightly lanes
ran with no budget at all.

This census derives the invoked-lane set from the workflow files
themselves (including the ``${TIER}/image|runner`` parameterization,
expanded from the ``_tier.yml`` callers' ``tier:`` inputs) and pins
it to the baseline keys in both directions:

* invoked but unrecorded — the silent-ungated hole above;
* recorded but never invoked — a stale key that reads as coverage
  while gating nothing (and would hide a lane rename).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
BASELINE = REPO / ".github" / "scripts" / "skip_budget_baseline.json"

_TIER_WORKFLOW = "./.github/workflows/_tier.yml"
#: The two per-tier execution paths _tier.yml checks (one budget
#: each — the profiles run under different provisioning).
_TIER_LANE_SUFFIXES = ("image", "runner")

_LANE_RE = re.compile(r"check_skip_budget\.py\s+(?P<args>[^\n]*)")
_LANE_ARG_RE = re.compile(r"--lane\s+(?P<lane>\"[^\"]+\"|'[^']+'|\S+)")


def _workflow_texts() -> dict[str, str]:
    files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    assert files, "workflow directory walk went vacuous"
    return {p.name: p.read_text(encoding="utf-8") for p in files}


def _invoked_lane_tokens(texts: dict[str, str]) -> dict[str, set[str]]:
    """Raw ``--lane`` tokens per workflow file (quotes stripped,
    ``${TIER}`` NOT yet expanded), with backslash continuations
    joined so split invocations keep their arguments."""
    tokens: dict[str, set[str]] = {}
    for name, text in texts.items():
        joined = text.replace("\\\n", " ")
        for m in _LANE_RE.finditer(joined):
            arg = _LANE_ARG_RE.search(m.group("args"))
            assert arg, (
                f"{name}: check_skip_budget.py invocation without a "
                f"parseable --lane argument: {m.group('args')!r}"
            )
            tokens.setdefault(name, set()).add(
                arg.group("lane").strip("\"'"))
    return tokens


def _tier_values(texts: dict[str, str]) -> set[str]:
    """``tier:`` inputs of every ``_tier.yml`` caller."""
    tiers: set[str] = set()
    for name, text in texts.items():
        chunks = text.split(f"uses: {_TIER_WORKFLOW}")[1:]
        for chunk in chunks:
            m = re.search(r"\btier:\s*(\S+)", chunk)
            assert m, (
                f"{name}: a _tier.yml caller carries no parseable "
                "tier: input — the lane expansion below would go blind"
            )
            tiers.add(m.group(1))
    return tiers


def _expanded_lanes(texts: dict[str, str]) -> set[str]:
    tiers = _tier_values(texts)
    lanes: set[str] = set()
    for name, tokens in _invoked_lane_tokens(texts).items():
        for token in tokens:
            if token.startswith("${TIER}/"):
                suffix = token.split("/", 1)[1]
                assert suffix in _TIER_LANE_SUFFIXES, (
                    f"{name}: unknown tier lane suffix {token!r}")
                assert tiers, (
                    f"{name}: ${{TIER}} lane with no _tier.yml callers "
                    "found — tier discovery broke")
                lanes.update(f"{tier}/{suffix}" for tier in tiers)
            else:
                # Any OTHER unexpanded expression would make the lane
                # key dynamic — budgets need stable keys.
                assert "$" not in token, (
                    f"{name}: unexpandable dynamic lane name {token!r}")
                lanes.add(token)
    return lanes


def test_lane_discovery_is_not_vacuous() -> None:
    texts = _workflow_texts()
    tiers = _tier_values(texts)
    lanes = _expanded_lanes(texts)
    # Known members pin the two extraction paths to reality: a literal
    # same-line lane, a literal continuation-split lane, and the
    # parameterized tier lanes.
    assert "redos-census" in lanes
    assert "nightly-slow" in lanes
    assert "engine" in tiers and "source_intel" in tiers
    assert "engine/image" in lanes and "engine/runner" in lanes


def test_every_invoked_lane_is_recorded_and_no_key_is_stale() -> None:
    lanes = _expanded_lanes(_workflow_texts())
    recorded = json.loads(BASELINE.read_text(encoding="utf-8"))
    unrecorded = sorted(lanes - recorded.keys())
    assert not unrecorded, (
        f"workflows check skip budgets for unrecorded lane(s) "
        f"{unrecorded} — the gate exits 0 with a notice for these, so "
        "their suites can skip wholesale and stay green. Seed an entry "
        "in skip_budget_baseline.json (--write-baseline on the lane's "
        "junit)."
    )
    stale = sorted(recorded.keys() - lanes)
    assert not stale, (
        f"baseline records lane(s) no workflow checks: {stale} — "
        "delete the stale key(s) (or fix the renamed lane's --lane "
        "argument)."
    )


def test_baseline_entries_keep_the_gate_readable_shape() -> None:
    recorded = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert recorded, "baseline went vacuous"
    for lane, entry in recorded.items():
        assert isinstance(entry, dict), f"{lane}: entry must be an object"
        assert isinstance(entry.get("skips"), int) and entry["skips"] >= 0, (
            f"{lane}: skips must be a non-negative integer")
        note = entry.get("note")
        assert isinstance(note, str) and note.strip(), (
            f"{lane}: every budget needs a provenance note — a bare "
            "number cannot be audited or reconciled")
