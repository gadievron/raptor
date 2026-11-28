"""Per-token LLM prices are single-homed in ``core.llm.model_data``.

Contract under test: ``MODEL_COSTS`` (plus its derived helpers
``resolve_model_costs`` / ``price_for`` / ``avg_cost_per_1k`` and the
class-token table ``MODEL_CLASS_FALLBACK_PRICES_PER_MTOK``) is the only
place runtime code may spell a per-token USD price. Inline fallback
prices in config builders drifted into four contradictory values for
the same provider — including the stale legacy Opus $15/$75-per-MTok
rate that had already caused a 3× budget over-count in a previously
duplicated table — so ``ModelConfig.cost_per_1k_tokens`` priced the
same model differently depending on which builder constructed it.

The census is a regex tripwire over the two idioms the drift used:

* ``.get("input"/"output", <nonzero price>)`` — an inline price riding
  as a dict-lookup default;
* ``cost_per_1k[_tokens] = <nonzero literal>`` — a direct hardcoded
  rate assignment.

Zero literals stay legal (``0.0`` means "free/untracked", not a price).
Like every literal-shape census this is a dev-time tripwire, not a
security boundary; it guards the exact respellings that drifted.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

#: Runtime trees swept. Tests are excluded (fixtures legitimately pin
#: prices to assert cost math); docs are not code.
_SWEPT_TREES = ("core", "packages", "libexec", "plugins", "engine")

#: The one module allowed to carry price literals.
_PRICING_AUTHORITY = "core/llm/model_data.py"

#: ``.get('input'|'output', <nonzero>)`` — inline price as default.
_GET_PRICE_RE = re.compile(
    r"""\.get\(\s*['"](?:input|output)['"]\s*,\s*0*\.0*[1-9]"""
)

#: ``cost_per_1k[_tokens] = <nonzero float literal>``.
_ASSIGN_PRICE_RE = re.compile(
    r"""cost_per_1k(?:_tokens)?\s*=\s*\(?\s*0\.0*[1-9]"""
)


def _is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    return (
        "tests" in parts
        or ".github" in parts
        or parts[-1].startswith("test_")
        or parts[-1].startswith("conftest")
    )


def _swept_files() -> list[Path]:
    files: list[Path] = []
    for tree in _SWEPT_TREES:
        root = REPO_ROOT / tree
        if not root.is_dir():
            continue
        if tree == "libexec":
            # libexec shims are extensionless Python/bash launchers.
            files.extend(p for p in root.iterdir() if p.is_file())
        else:
            files.extend(root.rglob("*.py"))
    return files


def test_no_runtime_module_hardcodes_per_token_prices() -> None:
    violations: list[str] = []
    for path in _swept_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel == _PRICING_AUTHORITY or _is_test_path(rel):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _GET_PRICE_RE.search(line) or _ASSIGN_PRICE_RE.search(line):
                violations.append(f"{rel}:{lineno}: {line.strip()}")
    assert not violations, (
        "per-token prices must live only in core/llm/model_data.py "
        "(use avg_cost_per_1k / price_for / resolve_model_costs):\n"
        + "\n".join(violations)
    )


def test_census_patterns_are_not_vacuous() -> None:
    """The regexes must still recognise the idioms they guard."""
    assert _GET_PRICE_RE.search('costs.get("input", 0.015)')
    assert _GET_PRICE_RE.search("cost_info.get('output', 0.005)")
    assert not _GET_PRICE_RE.search('costs.get("input", 0.0)')
    assert _ASSIGN_PRICE_RE.search("cost_per_1k_tokens=0.002,")
    assert _ASSIGN_PRICE_RE.search("cost_per_1k = 0.005")
    assert not _ASSIGN_PRICE_RE.search("cost_per_1k_tokens=0.0,")


def test_avg_cost_per_1k_catalog_hit_and_miss() -> None:
    from core.llm.model_data import (
        FALLBACK_AVG_COST_PER_1K,
        MODEL_COSTS,
        avg_cost_per_1k,
    )

    model = "claude-opus-5"
    row = MODEL_COSTS[model]
    assert avg_cost_per_1k(model) == (row["input"] + row["output"]) / 2.0
    # Canonical id-form chain: a Bedrock-prefixed spelling resolves too
    # (regional surcharge applies, so >= the bare-name average).
    assert avg_cost_per_1k(f"us.anthropic.{model}") >= avg_cost_per_1k(model)
    # Catalog miss → the ONE shared fallback, overridable for free models.
    assert avg_cost_per_1k("no-such-model-xyz") == FALLBACK_AVG_COST_PER_1K
    assert avg_cost_per_1k("no-such-model-xyz", default_per_1k=0.0) == 0.0


def test_anthropic_builder_catalog_miss_uses_shared_fallback(
    monkeypatch,
) -> None:
    """Regression: the anthropic builder's catalog-miss fallback was the
    stale $15/$75 legacy rate ($0.045/1K avg) — 9× the shared fallback."""
    import core.llm.config as config_mod
    from core.llm.model_data import FALLBACK_AVG_COST_PER_1K

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    monkeypatch.setitem(
        config_mod.PROVIDER_DEFAULT_MODELS, "anthropic", "not-in-catalog"
    )
    built = config_mod._build_anthropic_config()
    assert built is not None
    assert built.cost_per_1k_tokens == FALLBACK_AVG_COST_PER_1K


def test_class_token_fallback_table_single_homed() -> None:
    from core.llm.model_data import MODEL_CLASS_FALLBACK_PRICES_PER_MTOK
    from cve_diff.llm.client import MODEL_PRICES

    assert MODEL_PRICES is MODEL_CLASS_FALLBACK_PRICES_PER_MTOK
    # The drifted legacy Opus rate must never return.
    assert MODEL_PRICES["opus"] != (15.0, 75.0)
