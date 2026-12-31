"""Tests for the license-policy module."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import pytest

from packages.sca.license import (
    DEFAULT_POLICY,
    LicensePolicy,
    _spdx_from_npm,
    _spdx_from_pypi,
    detect_project_license,
    enrich_licenses,
    evaluate,
    load_policy,
)
from packages.sca.models import Confidence, Dependency, PinStyle


def _dep(
    name: str = "foo",
    version: str = "1.0.0",
    ecosystem: str = "PyPI",
    license: Optional[str] = None,
) -> Dependency:
    return Dependency(
        ecosystem=ecosystem,
        name=name,
        version=version,
        declared_in=Path("/repo/manifest"),
        scope="main",
        is_lockfile=False,
        pin_style=PinStyle.EXACT,
        direct=True,
        purl=f"pkg:{ecosystem.lower()}/{name}@{version}",
        parser_confidence=Confidence("high", reason="t"),
        declared_license=license,
    )


# ---------------------------------------------------------------------------
# evaluate — classification
# ---------------------------------------------------------------------------


def test_non_spdx_ecosystems_skipped() -> None:
    """GitHub Actions / Debian / OCI / Inline deps don't carry
    package-level SPDX metadata. Pre-fix the evaluator emitted
    ``license_unknown`` info findings for every such dep — 295 on
    one Cargo project (mostly GHA actions + Debian apt installs).
    These aren't license policy issues; they're metadata gaps.
    Skip the whole ecosystem rather than flooding the report."""
    deps = [
        _dep(ecosystem="GitHub Actions", license=None),
        _dep(ecosystem="Debian", license=None),
        _dep(ecosystem="OCI", license=None),
        _dep(ecosystem="Inline", license=None),
    ]
    # Use a strict policy to prove the skip path takes effect even
    # when default=deny would otherwise fire on unknown.
    policy = LicensePolicy(allow={"MIT"}, default="deny",
                            on_unknown="deny")
    findings = evaluate(deps, policy)
    assert findings == [], (
        "non-SPDX ecosystems must be skipped; got "
        f"{[(f.dependency.ecosystem, f.kind) for f in findings]}"
    )


def test_spdx_ecosystems_still_evaluated() -> None:
    """The skip list is allowlist-shaped — PyPI / npm / Maven /
    Cargo / etc. must still flow through ``evaluate``."""
    deps = [
        _dep(ecosystem="PyPI", license=None),
        _dep(ecosystem="npm", license=None),
        _dep(ecosystem="Maven", license=None),
        _dep(ecosystem="Cargo", license=None),
    ]
    policy = LicensePolicy(allow={"MIT"}, default="warn",
                            on_unknown="warn")
    findings = evaluate(deps, policy)
    assert len(findings) == 4
    assert all(f.kind == "license_unknown" for f in findings)


def test_go_currently_skipped_pending_enrichment() -> None:
    """Go modules don't have a centralized SPDX feed; until an
    enrich_go() implementation ships, treat Go like the other
    non-SPDX ecosystems and skip license evaluation. Pre-fix,
    Go's presence in the allowlist produced 977 ``license_unknown``
    info findings on Helm-3.5 (every Go module in the dep graph)."""
    deps = [_dep(ecosystem="Go", license=None)]
    policy = LicensePolicy(allow=set(), default="deny",
                            on_unknown="deny")
    findings = evaluate(deps, policy)
    assert findings == []


def test_allowed_license_emits_no_finding():
    deps = [_dep(license="MIT")]
    policy = LicensePolicy(allow={"MIT"}, default="deny")
    findings = evaluate(deps, policy)
    assert findings == []


def test_denied_license_emits_high_severity():
    deps = [_dep(license="AGPL-3.0")]
    findings = evaluate(deps, DEFAULT_POLICY)
    assert len(findings) == 1
    assert findings[0].kind == "license_denied"
    assert findings[0].severity == "high"
    assert findings[0].spdx == "AGPL-3.0"


def test_warned_license_emits_medium_severity():
    deps = [_dep(license="GPL-3.0")]
    findings = evaluate(deps, DEFAULT_POLICY)
    assert len(findings) == 1
    assert findings[0].kind == "license_warned"
    assert findings[0].severity == "medium"


def test_unknown_license_with_warn_policy_emits_info():
    deps = [_dep(license=None)]
    findings = evaluate(deps, DEFAULT_POLICY)  # on_unknown="warn"
    assert len(findings) == 1
    assert findings[0].kind == "license_unknown"
    assert findings[0].severity == "info"
    assert findings[0].spdx is None


def test_unknown_license_with_deny_policy_emits_high():
    policy = LicensePolicy(on_unknown="deny")
    findings = evaluate([_dep(license=None)], policy)
    assert findings[0].severity == "high"


def test_unknown_license_with_allow_policy_no_finding():
    policy = LicensePolicy(on_unknown="allow")
    findings = evaluate([_dep(license=None)], policy)
    assert findings == []


def test_default_action_deny_for_unmatched_license():
    """When ``default=deny``, a license not in any list (and not
    AGPL/etc.) gets denied. Strict policy."""
    policy = LicensePolicy(default="deny")
    findings = evaluate([_dep(license="WTFPL")], policy)
    assert findings[0].kind == "license_denied"


def test_default_action_warn_for_unmatched_license():
    policy = LicensePolicy(default="warn")
    findings = evaluate([_dep(license="WTFPL")], policy)
    assert findings[0].kind == "license_warned"


def test_default_action_allow_silent():
    policy = LicensePolicy(default="allow")
    findings = evaluate([_dep(license="WTFPL")], policy)
    assert findings == []


def test_dedup_same_dep_across_manifests():
    """Same dep declared in two manifests doesn't emit two findings."""
    d1 = _dep(name="bad", license="AGPL-3.0")
    d2 = _dep(name="bad", license="AGPL-3.0")
    findings = evaluate([d1, d2], DEFAULT_POLICY)
    assert len(findings) == 1


# ---------------------------------------------------------------------------
# evaluate — multi-license expressions
# ---------------------------------------------------------------------------


def test_or_expression_satisfied_by_any_allowed_choice():
    """``MIT OR Apache-2.0`` — operator only needs ONE choice in
    policy.allow. Common dual-license shape in OSS."""
    policy = LicensePolicy(allow={"MIT"}, deny={"AGPL-3.0"})
    findings = evaluate(
        [_dep(license="MIT OR Apache-2.0")], policy,
    )
    assert findings == []


def test_or_expression_all_denied_emits_denied():
    policy = LicensePolicy(deny={"AGPL-3.0", "SSPL-1.0"})
    findings = evaluate(
        [_dep(license="AGPL-3.0 OR SSPL-1.0")], policy,
    )
    assert findings[0].kind == "license_denied"


def test_or_expression_passes_when_any_choice_default_allowed():
    """OR expression with ``default="allow"`` (the baseline policy):
    if neither MIT nor Apache-2.0 is in the deny-list, BOTH pass
    individually via the default — so the OR is satisfied. Pre-fix
    the OR-handler required at least one choice in ``policy.allow``
    explicitly and over-flagged this canonical permissive
    dual-license declaration as ``license_incompatible``."""
    policy = LicensePolicy(allow={"BSD-3-Clause"}, deny={"GPL-3.0"})
    findings = evaluate(
        [_dep(license="MIT OR Apache-2.0")], policy,
    )
    assert not findings, (
        f"expected no finding for MIT OR Apache-2.0 under "
        f"default=allow policy; got {findings}"
    )


def test_or_expression_mixed_warn_deny_emits_incompatible():
    """OR with one choice ``warn`` + one ``deny`` (no policy-satisfying
    choice but not all-deny either): operator must pick / configure.
    Emits incompatible (medium)."""
    policy = LicensePolicy(
        warn={"GPL-3.0"}, deny={"AGPL-3.0"},
        default="deny",  # unmatched → deny so the OR can't slip
    )
    findings = evaluate(
        [_dep(license="GPL-3.0 OR AGPL-3.0")], policy,
    )
    assert len(findings) == 1
    assert findings[0].kind == "license_incompatible"


def test_or_expression_explicit_allow_choice_passes():
    """OR where one choice IS in ``policy.allow``: passes regardless
    of what the other choice is (operator has accepted that path)."""
    policy = LicensePolicy(
        allow={"MIT"}, default="deny",
    )
    findings = evaluate(
        [_dep(license="MIT OR GPL-3.0")], policy,
    )
    assert not findings


def test_and_expression_first_violation_terminates():
    """AND expression: the first denied/warned term emits the
    finding. ``GPL-3.0 AND BSD-3-Clause`` against deny={GPL-3.0}
    surfaces the denial."""
    policy = LicensePolicy(deny={"GPL-3.0"}, allow={"BSD-3-Clause"})
    findings = evaluate(
        [_dep(license="GPL-3.0 AND BSD-3-Clause")], policy,
    )
    assert findings[0].kind == "license_denied"


def test_with_expression_evaluates_base_license():
    """``GPL-2.0 WITH Classpath-exception-2.0`` is a license-with-
    exception. Today we evaluate only the base license (left side).
    Per-exception policy is a future refinement."""
    # Base allowed (via default) → pass.
    policy = LicensePolicy(allow=set(), deny={"AGPL-3.0"})
    findings = evaluate(
        [_dep(license="GPL-2.0 WITH Classpath-exception-2.0")], policy,
    )
    assert not findings
    # Base denied → deny finding (exception ignored).
    policy = LicensePolicy(deny={"GPL-2.0"}, default="allow")
    findings = evaluate(
        [_dep(license="GPL-2.0 WITH Classpath-exception-2.0")], policy,
    )
    assert findings and findings[0].kind == "license_denied"


def test_with_exception_respects_and_or_precedence():
    policy = LicensePolicy(allow={"Apache-2.0"}, default="deny")
    choice = "Apache-2.0\tWITH LLVM-exception OR MIT"
    assert evaluate([_dep(license=f"{choice} AND GPL-3.0-only")], policy) == []

    expression = f"({choice})\nAND GPL-3.0-only"
    dep = _dep(license=expression)
    finding, = evaluate([dep], policy)
    assert finding.kind == "license_denied"
    assert finding.spdx == "GPL-3.0-only"
    assert finding.dependency.declared_license == expression
    assert dep.declared_license == expression


def test_with_denied_base_applies_alongside_parenthesised_choice():
    expression = "GPL-2.0-only WITH Classpath-exception-2.0 AND (MIT OR Apache-2.0)"
    policy = LicensePolicy(deny={"GPL-2.0-only"})
    finding, = evaluate([_dep(license=expression)], policy)
    assert finding.kind == "license_denied"
    assert finding.spdx == "GPL-2.0-only"
    assert finding.dependency.declared_license == expression


def test_parenthesised_or_of_denied_licenses_is_denied():
    """``(AGPL-3.0-only OR SSPL-1.0)`` is valid SPDX-2.0 and both
    choices sit in the default deny list. The pre-fix flat splitter
    produced fragments (``(AGPL-3.0-only`` / ``SSPL-1.0)``) that
    missed the deny set's exact match and fell through to
    default-allow — a silent deny-list bypass steerable by the
    upstream package author."""
    findings = evaluate(
        [_dep(license="(AGPL-3.0-only OR SSPL-1.0)")], DEFAULT_POLICY,
    )
    assert findings and findings[0].kind == "license_denied"


def test_parenthesised_single_denied_id_is_denied():
    findings = evaluate([_dep(license="(AGPL-3.0-only)")], DEFAULT_POLICY)
    assert findings and findings[0].kind == "license_denied"


def test_parenthesised_permissive_or_still_passes():
    """Benign direction: parenthesised dual-licensing of permissive
    ids must keep emitting no finding."""
    assert evaluate([_dep(license="(MIT OR Apache-2.0)")],
                    DEFAULT_POLICY) == []


def test_nested_compound_expression_evaluates_all_parts():
    """``(MIT OR BSD-3-Clause) AND AGPL-3.0-only``: AND propagates the
    denied right operand even though the parenthesised OR passes."""
    assert evaluate(
        [_dep(license="(MIT OR BSD-3-Clause) AND Apache-2.0")],
        DEFAULT_POLICY,
    ) == []
    findings = evaluate(
        [_dep(license="(MIT OR BSD-3-Clause) AND AGPL-3.0-only")],
        DEFAULT_POLICY,
    )
    assert findings and findings[0].kind == "license_denied"


@pytest.mark.parametrize("expr", [
    "((AGPL-3.0-only",          # unbalanced open
    "AGPL-3.0-only))",          # unbalanced close
    "MIT )( Apache-2.0",        # balanced count, invalid nesting
    "( OR MIT)",                # empty operand
    "()",                       # empty expression
])
def test_unparseable_expression_takes_on_unknown_action(expr):
    """An expression the evaluator cannot decompose is an UNKNOWN
    license posture — it must take the operator's on_unknown action,
    never the default-allow leaf."""
    findings = evaluate([_dep(license=expr)], DEFAULT_POLICY)
    assert findings and findings[0].kind == "license_unknown"
    # on_unknown="deny" escalates; on_unknown="allow" is the
    # operator explicitly accepting unknowns.
    deny_policy = LicensePolicy(on_unknown="deny")
    findings = evaluate([_dep(license=expr)], deny_policy)
    assert findings and findings[0].severity == "high"
    allow_policy = LicensePolicy(on_unknown="allow")
    assert evaluate([_dep(license=expr)], allow_policy) == []


def test_deeply_wrapped_single_id_still_classifies():
    """Redundant-but-balanced wrapping is well-formed SPDX — it must
    evaluate to the inner id, not to unknown."""
    assert evaluate([_dep(license="(((MIT)))")], DEFAULT_POLICY) == []
    findings = evaluate([_dep(license="(((AGPL-3.0-only)))")],
                        DEFAULT_POLICY)
    assert findings and findings[0].kind == "license_denied"


def test_oversized_expression_fails_closed_fast():
    """The paren-peel step rescans the string once per stripped layer
    (quadratic worst case), so an unbounded registry-controlled
    expression is a CPU sink — a 120 KB all-paren wrap costs minutes
    without the length ceiling. Oversized input must short-circuit to
    license_unknown well before any parsing."""
    import time

    expr = "(" * 60000 + "MIT" + ")" * 60000  # ~120 KB hostile wrap
    start = time.monotonic()
    findings = evaluate([_dep(license=expr)], DEFAULT_POLICY)
    elapsed = time.monotonic() - start
    assert findings and findings[0].kind == "license_unknown"
    # Sub-millisecond in practice; generous bound for loaded CI hosts.
    assert elapsed < 5.0, f"oversized expression took {elapsed:.1f}s"


def test_large_but_capped_expression_still_classifies():
    """Benign direction of the length ceiling: a many-choice OR chain
    just under the cap keeps classifying normally."""
    choices = ["MIT", "Apache-2.0", "BSD-3-Clause"] * 100
    expr = " OR ".join(choices)          # ~3.7 KB, under the ceiling
    assert len(expr) <= 4096
    assert evaluate([_dep(license=expr)], DEFAULT_POLICY) == []
    denied = " OR ".join(["AGPL-3.0-only", "SSPL-1.0"] * 130)
    assert len(denied) <= 4096
    findings = evaluate([_dep(license=denied)], DEFAULT_POLICY)
    assert findings and findings[0].kind == "license_denied"


def test_pathological_operator_nesting_hits_ceiling():
    """Hostile registry metadata can nest operators arbitrarily deep;
    past the ceiling the evaluator reports unknown rather than
    recursing without bound."""
    expr = "MIT"
    for _ in range(15):
        expr = f"({expr} AND MIT)"
    findings = evaluate([_dep(license=expr)], DEFAULT_POLICY)
    assert findings and findings[0].kind == "license_unknown"


# ---------------------------------------------------------------------------
# _quote_seg — URL path segment hygiene
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("segment", [".", "..", ""])
def test_quote_seg_rejects_dot_and_empty_segments(segment):
    """``urllib.parse.quote`` never encodes ``.`` (always-safe set),
    so a coordinate of ``..`` survived encoding verbatim and traversed
    the composed registry path server-side. Dot/empty segments must
    raise instead."""
    from packages.sca.license import _quote_seg
    with pytest.raises(ValueError, match="dot segment"):
        _quote_seg(segment)


def test_quote_seg_rejects_dot_components_when_slash_safe():
    from packages.sca.license import _quote_seg
    with pytest.raises(ValueError, match="dot segment"):
        _quote_seg("vendor/../package", safe="/")


def test_quote_seg_keeps_dotted_names_and_versions():
    """Benign direction: dots WITHIN a segment (versions, reverse-DNS
    ids) are untouched."""
    from packages.sca.license import _quote_seg
    assert _quote_seg("1.2.3") == "1.2.3"
    assert _quote_seg("com.example") == "com.example"
    assert _quote_seg("vendor/package", safe="/") == "vendor/package"


def test_fetch_maven_license_skips_traversal_coordinates():
    """A hostile ``..`` artifact/version must never reach the HTTP
    client — the fetch degrades to None (→ license_unknown policy
    handling), and no URL is composed."""
    from packages.sca.license import _fetch_maven_license

    class _Http:
        def __init__(self):
            self.urls = []

        def get_bytes(self, url, **kw):
            self.urls.append(url)
            raise AssertionError("HTTP must not be reached")

    http = _Http()
    with pytest.raises(ValueError, match="dot segment"):
        _fetch_maven_license("com.example:..", "..", http=http, cache=None)
    assert http.urls == []


def test_enrich_one_skips_dep_with_traversal_coordinates(monkeypatch):
    """End-to-end through enrich_licenses: the ValueError is caught,
    the dep is skipped (not enriched), and no request fires."""
    class _Http:
        def get_bytes(self, url, **kw):
            raise AssertionError("HTTP must not be reached")

        def get_json(self, url, **kw):
            raise AssertionError("HTTP must not be reached")

    d = _dep(name="com.example:..", version="..", ecosystem="Maven",
             license=None)
    assert enrich_licenses([d], http=_Http(), cache=None) == 0
    assert d.declared_license is None


# ---------------------------------------------------------------------------
# load_policy
# ---------------------------------------------------------------------------


def test_load_policy_no_file_returns_default(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    policy = load_policy(target)
    assert policy is DEFAULT_POLICY


def test_load_policy_from_yaml(tmp_path):
    pytest.importorskip("yaml")
    target = tmp_path / "repo"
    target.mkdir()
    (target / ".raptor-sca-license-policy.yml").write_text(
        "allow:\n  - MIT\n  - Apache-2.0\n"
        "deny:\n  - AGPL-3.0\n"
        "warn:\n  - GPL-3.0\n"
        "default: warn\n"
        "on_unknown: deny\n"
    )
    policy = load_policy(target)
    assert policy.allow == {"MIT", "Apache-2.0"}
    assert policy.deny == {"AGPL-3.0"}
    assert policy.warn == {"GPL-3.0"}
    assert policy.default == "warn"
    assert policy.on_unknown == "deny"


def test_load_policy_malformed_yaml_falls_back(tmp_path):
    pytest.importorskip("yaml")
    target = tmp_path / "repo"
    target.mkdir()
    (target / ".raptor-sca-license-policy.yml").write_text("not: valid: yaml: [")
    policy = load_policy(target)
    assert policy is DEFAULT_POLICY


def test_load_policy_invalid_action_falls_back_to_default(tmp_path):
    pytest.importorskip("yaml")
    target = tmp_path / "repo"
    target.mkdir()
    (target / ".raptor-sca-license-policy.yml").write_text(
        "default: nonsense\non_unknown: also-bad\n"
    )
    policy = load_policy(target)
    # Action invalid -> default fallback ("allow"/"warn").
    assert policy.default == "allow"
    assert policy.on_unknown == "warn"


# ---------------------------------------------------------------------------
# enrich_licenses — registry-metadata extraction
# ---------------------------------------------------------------------------


def test_spdx_from_pypi_explicit_field():
    meta = {"info": {"license": "MIT"}}
    assert _spdx_from_pypi(meta) == "MIT"


def test_spdx_from_pypi_pep639_expression_wins():
    meta = {
        "info": {
            "license_expression": "Apache-2.0",
            "license": "free-text fallback",
        },
    }
    assert _spdx_from_pypi(meta) == "Apache-2.0"


def test_spdx_from_pypi_freetext_skipped():
    """Long free-text descriptions like 'see LICENSE file' aren't
    SPDX ids and shouldn't be returned."""
    meta = {"info": {"license": "see the LICENSE file in the source tree"}}
    assert _spdx_from_pypi(meta) is None


def test_spdx_from_pypi_trove_classifier_fallback():
    meta = {
        "info": {
            "license": "",
            "classifiers": [
                "Operating System :: POSIX",
                "License :: OSI Approved :: MIT License",
                "Programming Language :: Python :: 3",
            ],
        },
    }
    assert _spdx_from_pypi(meta) == "MIT"


def test_spdx_from_npm_top_level_string():
    meta = {"license": "ISC"}
    assert _spdx_from_npm(meta, version=None) == "ISC"


def test_spdx_from_npm_legacy_object_form():
    meta = {"license": {"type": "MIT", "url": "https://..."}}
    assert _spdx_from_npm(meta, version=None) == "MIT"


def test_spdx_from_npm_per_version_wins():
    meta = {
        "license": "MIT",
        "versions": {
            "1.0.0": {"license": "Apache-2.0"},
        },
    }
    # Per-version override beats top-level default.
    assert _spdx_from_npm(meta, version="1.0.0") == "Apache-2.0"


def test_spdx_from_npm_legacy_list_form():
    """Very old npm packages used ``licenses: [{type: ...}]``."""
    meta = {"licenses": [{"type": "MIT", "url": "..."}]}
    assert _spdx_from_npm(meta, version=None) == "MIT"


def test_enrich_licenses_no_http_skips():
    deps = [_dep(license=None)]
    enriched = enrich_licenses(deps, http=None)
    assert enriched == 0
    assert deps[0].declared_license is None


def test_enrich_licenses_skips_already_populated(monkeypatch):
    """A dep that already has declared_license isn't re-fetched."""
    deps = [_dep(license="MIT")]

    class _StubHttp:
        def get_json(self, *a, **kw):
            raise AssertionError("should not be called")

    enriched = enrich_licenses(deps, http=_StubHttp())
    assert enriched == 0
    assert deps[0].declared_license == "MIT"


def test_enrich_licenses_propagates_to_duplicates(monkeypatch):
    """A dep declared in multiple manifests (same ecosystem + name,
    possibly different versions / paths) creates multiple
    ``Dependency`` objects. ``enrich_licenses`` deduplicates the
    fetch-loop by ``(ecosystem, name)`` to avoid thundering-herd
    registry calls — but historically only set ``declared_license``
    on the single representative chosen for the fetch.

    The remaining duplicates kept ``declared_license=None``,
    triggering spurious ``license_unknown`` findings during
    evaluation. Surfaced 2026-05-21 by the dogfood scan: ``urllib3``
    declared in both ``requirements.txt`` AND a GHA workflow's
    ``pip install``, plus ``pytest`` / ``openai`` declared in
    multiple Python manifests — all flagged as ``license_unknown``
    despite at least one of their representatives having been
    enriched correctly.

    Fix: after the fetch loop, propagate ``declared_license`` by
    ``(ecosystem, name)`` to every Dependency in the input list."""

    from packages.sca.license import enrich_licenses

    # Three duplicates of urllib3 — different declared_in paths.
    d1 = _dep(name="urllib3", version="2.7.0")
    d2 = _dep(name="urllib3", version="2.7.0")
    d3 = _dep(name="urllib3", version=None)  # unpinned in a workflow
    deps = [d1, d2, d3]

    # Stub the http path so only the first urllib3 fetch returns
    # a valid SPDX. We verify all three end up with declared_license.
    class _StubPyPIMeta:
        def __init__(self):
            self.calls = 0

        def __call__(self, url, *a, **kw):
            self.calls += 1
            return {"info": {"license_expression": "MIT"},
                    "releases": {}}

    fetcher = _StubPyPIMeta()

    class _StubHttp:
        def get_json(self, url, *a, **kw):
            return fetcher(url, *a, **kw)

    enriched = enrich_licenses(deps, http=_StubHttp())

    # Three deps enriched (1 via fetch + 2 via propagation).
    assert enriched == 3, f"expected 3 enrichments, got {enriched}"
    assert d1.declared_license == "MIT"
    assert d2.declared_license == "MIT"
    assert d3.declared_license == "MIT"
    # Critically: only ONE registry round-trip — dedup still works.
    assert fetcher.calls == 1, (
        f"expected 1 registry fetch (dedup), got {fetcher.calls}"
    )


# ---------------------------------------------------------------------------
# Cargo enrichment via crates.io
# ---------------------------------------------------------------------------


def test_enrich_cargo_via_crates_api():
    from packages.sca.license import _fetch_crates_license

    class _StubHttp:
        def get_json(self, url):
            assert url == "https://crates.io/api/v1/crates/serde"
            return {
                "crate": {"name": "serde", "license": "MIT OR Apache-2.0"},
            }

    spdx = _fetch_crates_license("serde", http=_StubHttp(), cache=None)
    assert spdx == "MIT OR Apache-2.0"


def test_enrich_cargo_handles_missing_license_field():
    from packages.sca.license import _fetch_crates_license

    class _StubHttp:
        def get_json(self, url):
            return {"crate": {"name": "x"}}

    assert _fetch_crates_license("x", http=_StubHttp(), cache=None) is None


def test_enrich_cargo_caches_result():
    """Second lookup hits cache, not network."""
    from packages.sca.license import _fetch_crates_license

    calls = []

    class _StubHttp:
        def get_json(self, url):
            calls.append(url)
            return {"crate": {"license": "MIT"}}

    class _Cache:
        def __init__(self):
            self._d = {}
        def get(self, key, ttl_seconds=0):
            return self._d.get(key)
        def put(self, key, value, ttl_seconds=0):
            self._d[key] = value

    cache = _Cache()
    _fetch_crates_license("serde", http=_StubHttp(), cache=cache)
    _fetch_crates_license("serde", http=_StubHttp(), cache=cache)
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# Maven enrichment via POM XML
# ---------------------------------------------------------------------------


def test_spdx_from_pom_apache():
    from packages.sca.license import _spdx_from_pom

    pom = b"""<?xml version="1.0"?>
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <licenses>
        <license>
          <name>The Apache Software License, Version 2.0</name>
        </license>
      </licenses>
    </project>"""
    assert _spdx_from_pom(pom) == "Apache-2.0"


def test_spdx_from_pom_mit():
    from packages.sca.license import _spdx_from_pom

    pom = b"""<project>
      <licenses>
        <license><name>MIT License</name></license>
      </licenses>
    </project>"""
    assert _spdx_from_pom(pom) == "MIT"


def test_spdx_from_pom_unknown_name_returns_none():
    from packages.sca.license import _spdx_from_pom

    pom = b"""<project>
      <licenses>
        <license><name>Some weird custom license name</name></license>
      </licenses>
    </project>"""
    # Long unknown free-text isn't accepted as SPDX; returns None.
    assert _spdx_from_pom(pom) is None


def test_spdx_from_pom_no_license_element():
    from packages.sca.license import _spdx_from_pom

    pom = b"<project><groupId>x</groupId></project>"
    assert _spdx_from_pom(pom) is None


def test_spdx_from_pom_malformed_xml():
    from packages.sca.license import _spdx_from_pom

    assert _spdx_from_pom(b"not xml at all") is None


def test_fetch_maven_license_constructs_pom_url():
    from packages.sca.license import _fetch_maven_license

    captured_url = []

    class _StubHttp:
        def get_bytes(self, url, max_bytes):
            captured_url.append(url)
            return b"""<project><licenses><license>
                <name>MIT License</name>
            </license></licenses></project>"""

    spdx = _fetch_maven_license(
        "com.fasterxml.jackson.core:jackson-databind",
        "2.15.0", http=_StubHttp(), cache=None,
    )
    assert spdx == "MIT"
    # URL should follow Maven Central layout: groupId-as-path.
    assert captured_url[0] == (
        "https://repo.maven.apache.org/maven2/com/fasterxml/jackson/core/"
        "jackson-databind/2.15.0/jackson-databind-2.15.0.pom"
    )


def test_fetch_maven_license_malformed_coord_returns_none():
    from packages.sca.license import _fetch_maven_license

    class _StubHttp:
        def get_bytes(self, *a, **kw):
            raise AssertionError("should not be called")

    assert _fetch_maven_license(
        "no-colon-in-name", "1.0", http=_StubHttp(), cache=None,
    ) is None


def test_enrich_licenses_dispatches_to_cargo():
    """Integration: enrich_licenses calls the Cargo path for
    Cargo deps."""
    deps = [_dep(name="serde", version="1.0", ecosystem="Cargo")]

    class _StubHttp:
        def get_json(self, url):
            return {"crate": {"license": "MIT OR Apache-2.0"}}

    n = enrich_licenses(deps, http=_StubHttp())
    assert n == 1
    assert deps[0].declared_license == "MIT OR Apache-2.0"


def test_enrich_licenses_dispatches_to_maven():
    deps = [_dep(
        name="org.springframework:spring-core",
        version="5.3.0", ecosystem="Maven",
    )]

    class _StubHttp:
        def get_bytes(self, url, max_bytes):
            return b"""<project><licenses><license>
                <name>Apache License, Version 2.0</name>
            </license></licenses></project>"""

    n = enrich_licenses(deps, http=_StubHttp())
    assert n == 1
    assert deps[0].declared_license == "Apache-2.0"


# ---------------------------------------------------------------------------
# RubyGems / NuGet / Packagist enrichment
# ---------------------------------------------------------------------------


def test_enrich_rubygems_first_license_in_array():
    from packages.sca.license import _fetch_rubygems_license

    class _StubHttp:
        def get_json(self, url):
            assert url == "https://rubygems.org/api/v1/gems/rails.json"
            return {"licenses": ["MIT"]}

    spdx = _fetch_rubygems_license("rails", http=_StubHttp(), cache=None)
    assert spdx == "MIT"


def test_enrich_rubygems_empty_array_returns_none():
    from packages.sca.license import _fetch_rubygems_license

    class _StubHttp:
        def get_json(self, url):
            return {"licenses": []}

    assert _fetch_rubygems_license("x", http=_StubHttp(), cache=None) is None


def test_enrich_nuget_uses_license_expression():
    from packages.sca.license import _fetch_nuget_license

    class _StubHttp:
        def get_json(self, url):
            assert "newtonsoft.json" in url and "13.0.1" in url
            return {"catalogEntry": {"licenseExpression": "MIT"}}

    spdx = _fetch_nuget_license(
        "Newtonsoft.Json", "13.0.1", http=_StubHttp(), cache=None,
    )
    assert spdx == "MIT"


def test_enrich_nuget_no_license_expression_returns_none():
    from packages.sca.license import _fetch_nuget_license

    class _StubHttp:
        def get_json(self, url):
            return {"catalogEntry": {"licenseUrl": "https://..."}}

    assert _fetch_nuget_license(
        "X", "1.0", http=_StubHttp(), cache=None,
    ) is None


def test_enrich_packagist_per_version_match():
    from packages.sca.license import _fetch_packagist_license

    class _StubHttp:
        def get_json(self, url):
            assert "symfony/http-foundation" in url
            return {
                "packages": {
                    "symfony/http-foundation": [
                        {"version": "v5.4.0", "license": ["MIT"]},
                        {"version": "v6.0.0", "license": ["BSD-3-Clause"]},
                    ],
                },
            }

    spdx = _fetch_packagist_license(
        "symfony/http-foundation", "v6.0.0",
        http=_StubHttp(), cache=None,
    )
    assert spdx == "BSD-3-Clause"


def test_enrich_packagist_falls_back_to_first_when_version_missing():
    from packages.sca.license import _fetch_packagist_license

    class _StubHttp:
        def get_json(self, url):
            return {
                "packages": {
                    "vendor/pkg": [
                        {"version": "1.0", "license": ["MIT"]},
                    ],
                },
            }

    spdx = _fetch_packagist_license(
        "vendor/pkg", None, http=_StubHttp(), cache=None,
    )
    assert spdx == "MIT"


def test_enrich_packagist_invalid_name_returns_none():
    """Packagist names are ``vendor/package``; no slash -> not a
    valid Packagist coord."""
    from packages.sca.license import _fetch_packagist_license

    class _StubHttp:
        def get_json(self, *a, **kw):
            raise AssertionError("should not be called")

    assert _fetch_packagist_license(
        "no-slash", "1.0", http=_StubHttp(), cache=None,
    ) is None


def test_enrich_dispatches_to_rubygems():
    deps = [_dep(name="rails", version="7.1", ecosystem="RubyGems")]

    class _StubHttp:
        def get_json(self, url):
            return {"licenses": ["MIT"]}

    n = enrich_licenses(deps, http=_StubHttp())
    assert n == 1
    assert deps[0].declared_license == "MIT"


def test_enrich_dispatches_to_nuget():
    deps = [_dep(name="X", version="1.0", ecosystem="NuGet")]

    class _StubHttp:
        def get_json(self, url):
            return {"catalogEntry": {"licenseExpression": "Apache-2.0"}}

    n = enrich_licenses(deps, http=_StubHttp())
    assert n == 1
    assert deps[0].declared_license == "Apache-2.0"


def test_enrich_dispatches_to_packagist():
    deps = [_dep(
        name="symfony/console", version="5.4", ecosystem="Packagist",
    )]

    class _StubHttp:
        def get_json(self, url):
            return {
                "packages": {
                    "symfony/console": [
                        {"version": "5.4", "license": ["MIT"]},
                    ],
                },
            }

    n = enrich_licenses(deps, http=_StubHttp())
    assert n == 1
    assert deps[0].declared_license == "MIT"


def test_enrich_licenses_skips_maven_without_version():
    """Maven enrichment requires a concrete version (POM URL
    needs it). Unpinned deps fall through."""
    deps = [_dep(
        name="org.x:y", version=None, ecosystem="Maven",
    )]

    class _StubHttp:
        def get_bytes(self, *a, **kw):
            raise AssertionError("should not be called")

    n = enrich_licenses(deps, http=_StubHttp())
    assert n == 0


# ---------------------------------------------------------------------------
# detect_project_license — the scanned project's OWN license
# ---------------------------------------------------------------------------


def test_detect_project_license_from_package_json(tmp_path: Path):
    import json
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "x", "license": "MIT"}), encoding="utf-8",
    )
    assert detect_project_license(tmp_path) == "MIT"


def test_detect_project_license_from_pyproject(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = "Apache-2.0"\n',
        encoding="utf-8",
    )
    assert detect_project_license(tmp_path) == "Apache-2.0"


def test_detect_project_license_from_pom(tmp_path: Path):
    (tmp_path / "pom.xml").write_text(
        """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <artifactId>demo</artifactId>
  <licenses><license><name>Apache-2.0</name></license></licenses>
</project>
""",
        encoding="utf-8",
    )
    assert detect_project_license(tmp_path) == "Apache-2.0"


def test_detect_project_license_none_when_no_manifest(tmp_path: Path):
    assert detect_project_license(tmp_path) is None


def test_detect_project_license_none_when_undeclared(tmp_path: Path):
    import json
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "x"}), encoding="utf-8",
    )
    assert detect_project_license(tmp_path) is None


def test_detect_project_license_skips_licenseless_manifest(tmp_path: Path):
    # A root manifest without a license declaration must not shadow
    # a sibling manifest that does declare one.
    import json
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "x"}), encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nlicense = "BSD-3-Clause"\n',
        encoding="utf-8",
    )
    assert detect_project_license(tmp_path) == "BSD-3-Clause"


def test_detect_project_license_malformed_manifest_is_skipped(tmp_path: Path):
    (tmp_path / "package.json").write_text("{ not json", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nlicense = "ISC"\n', encoding="utf-8",
    )
    assert detect_project_license(tmp_path) == "ISC"


def test_policy_matching_is_case_insensitive() -> None:
    """SPDX ids are case-insensitive by spec and registries report
    every casing — 'agpl-3.0' must not bypass a deny list that spells
    it 'AGPL-3.0' (it previously fell through to the default)."""
    from packages.sca.license import DEFAULT_POLICY, _classify
    from packages.sca.models import Confidence, Dependency, PinStyle
    from pathlib import Path

    dep = Dependency(
        ecosystem="PyPI", name="x", version="1.0",
        declared_in=Path("/r/req.txt"), scope="main",
        is_lockfile=False, pin_style=PinStyle.EXACT, direct=True,
        purl="pkg:pypi/x@1.0",
        parser_confidence=Confidence("high", reason="t"),
    )
    for spelling in ("agpl-3.0", "AGPL-3.0", "Agpl-3.0"):
        f = _classify(dep, spelling, DEFAULT_POLICY)
        assert f is not None and f.kind == "license_denied", spelling
    # Warn list, both casings.
    f = _classify(dep, "gpl-2.0", DEFAULT_POLICY)
    assert f is not None and f.kind == "license_warned"
    # Allow list respects folding too (no spurious default-verdicts).
    from packages.sca.license import LicensePolicy
    pol = LicensePolicy(allow={"MIT"}, deny=set(), warn=set(),
                        default="deny")
    assert _classify(dep, "mit", pol) is None


# ---------------------------------------------------------------------------
# Negative caching: transient fetch failures must not read as
# authoritative "no license" for a full TTL
# ---------------------------------------------------------------------------

class _RecordingCache:
    def __init__(self) -> None:
        self.store: dict = {}

    def get(self, key, ttl_seconds):
        return self.store.get(key)

    def put(self, key, value, ttl_seconds):
        self.store[key] = value


class _TransientFailureHttp:
    """Timeout shape: exception with NO ``status`` attribute."""

    def get_bytes(self, url, **kw):
        raise RuntimeError("connection timed out")

    def get_json(self, url, **kw):
        raise RuntimeError("connection timed out")


class _NotFoundHttp:
    """Authoritative 404 shape (``status`` attribute set)."""

    def get_bytes(self, url, **kw):
        from core.http import HttpError
        raise HttpError("404", status=404)

    def get_json(self, url, **kw):
        from core.http import HttpError
        raise HttpError("404", status=404)


class _BoomHttp:
    def get_bytes(self, url, **kw):
        raise AssertionError("should not refetch — served from cache")

    def get_json(self, url, **kw):
        raise AssertionError("should not refetch — served from cache")


import pytest as _pytest


@_pytest.mark.parametrize("fetch,args", [
    ("_fetch_maven_license", ("org.example:art", "1.0")),
    ("_fetch_nuget_license", ("Foo.Bar", "1.0")),
    ("_fetch_packagist_license", ("vendor/pkg", "1.0")),
])
def test_transient_failure_is_not_negative_cached(fetch, args):
    """A timeout/5xx says nothing about the package's license: caching
    it as "" serves license_unknown (info under the default policy) for
    24h, so a --fail-on-license high gate passes an AGPL dep on one
    blip. The next call must retry instead."""
    from packages.sca import license as license_mod

    fn = getattr(license_mod, fetch)
    cache = _RecordingCache()
    assert fn(*args, http=_TransientFailureHttp(), cache=cache) is None
    assert cache.store == {}
    # Second call retries (would return None again) rather than being
    # served a poisoned negative entry.
    assert fn(*args, http=_TransientFailureHttp(), cache=cache) is None


@_pytest.mark.parametrize("fetch,args", [
    ("_fetch_maven_license", ("org.example:art", "1.0")),
    ("_fetch_nuget_license", ("Foo.Bar", "1.0")),
    ("_fetch_packagist_license", ("vendor/pkg", "1.0")),
])
def test_authoritative_404_stays_negative_cached(fetch, args):
    """A real 404 IS an authoritative "not in the registry" — keep the
    24h negative entry so re-scans don't hammer the registry."""
    from packages.sca import license as license_mod

    fn = getattr(license_mod, fetch)
    cache = _RecordingCache()
    assert fn(*args, http=_NotFoundHttp(), cache=cache) is None
    assert list(cache.store.values()) == [""]
    # Second call is served from the cached negative — no refetch.
    assert fn(*args, http=_BoomHttp(), cache=cache) is None


@pytest.mark.parametrize("expression", [
    "MIT\nAND\tGPL-3.0-only", "(GPL-3.0-only)OR(GPL-2.0-only)",
])
def test_expression_whitespace_and_parenthesis_spacing_preserve_policy(expression):
    dep = _dep(license=expression)
    findings = evaluate([dep], LicensePolicy(deny={"GPL-3.0-only", "GPL-2.0-only"}))
    assert findings
    assert all(f.kind == "license_denied" for f in findings)
    assert dep.declared_license == expression
