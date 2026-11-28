"""Drift pins for the per-consumer extension→language maps.

The inventory's ``LANGUAGE_MAP`` is the canonical extension→language
table. Many consumers route file extensions for DIFFERENT namespaces —
tree-sitter grammar names, pattern-file keys, CodeQL extractor
languages, semgrep language keys, Joern frontend profiles, CVEfixes
``repo_language`` labels, prompt-facing display names — so they
legitimately diverge from the inventory where consumer semantics
differ. What must NOT happen silently is drift, in any of three forms:

* an extension a map knows and the inventory does not (invisible to
  the checklist but routed by a consumer) — pinned in ``_EXTRA_KEYS``;
* a value divergence nobody adjudicated — pinned in
  ``_VALUE_DIVERGENCES`` (normalised into the inventory's label
  namespace first via ``_CANON`` for maps that speak display names,
  extractor tuples, or dataset vocabularies);
* an inventory extension a map silently lacks — files skipped, not
  errors — pinned in ``_OMITTED_KEYS``, grouped by reason. Adding a
  language or extension to the inventory now fails here for every
  consumer map until the addition is adjudicated per map (route it or
  enumerate the omission).

Every pin carries its reason; changing a map means updating the
corresponding pin deliberately. ``core.audit.discovery`` needs no pin:
its fence-hint map was replaced by a direct ``LANGUAGE_MAP`` import.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from typing import Any

from core.analysis.sanitizer_cut_postpass import (
    _EXT_LANGUAGE as SANITIZER_CUT_EXT_LANG,
)
from core.audit.arithmetic_seeds import _EXT_LANG as ARITHMETIC_EXT_LANG
from core.audit.codeql_dbs import CODEQL_EXT_LANGUAGE
from core.audit.condition_extraction import _EXT_TO_LANG
from core.audit.context import _LANG_PATTERN_EXT_MAP
from core.audit.corpus.rule_eval import _EXT_LANG as RULE_EVAL_EXT_LANG
from core.audit.dark_verify._types import _EXT_TO_LANG as DARK_EXT_LANG
from core.audit.hypothesis_mapping import _SEMGREP_LANG_BY_EXT
from core.audit.prefilter import _LANG_EXTENSIONS
from core.audit.source_view import _C_FAMILY_EXT_LANG, _HASH_COMMENT_EXT_LANG
from core.concepts.compiler import _EXT_LANGUAGE as CONCEPTS_EXT_LANG
from core.dataflow.cvefix_loader import _EXT_LANGUAGE as CVEFIX_EXT_LANG
from core.inventory.call_graph import _EXT_TO_LANGUAGE as CALL_GRAPH_EXT_LANG
from core.inventory.languages import LANGUAGE_MAP
from core.tp_harvest.candidates import _LANG_BY_EXT as TP_HARVEST_EXT_LANG
from cve_diff.diffing.shape_dynamic import (
    _EXT_TO_LANGUAGE as SHAPE_DYNAMIC_EXT_LANG,
)
from packages.joern.lang_config import _EXT_LANGUAGE_MAP as JOERN_EXT_LANG
from packages.llm_analysis.dataflow_validation import (
    _EXT_TO_LANG as DATAFLOW_CODEQL_EXT_LANG,
)

_scanner = importlib.import_module("packages.static-analysis.scanner")
SEMGREP_SCANNER_EXT_LANG = _scanner._EXT_TO_SEMGREP_LANG


# ── value normalisers into the inventory's label namespace ──────────

# Display-name vocabularies (CVEfixes repo_language, prompt-facing
# fixture names) — normalised so only REAL divergences need a pin.
_DISPLAY_CANON = {
    "Python": "python", "Java": "java", "JavaScript": "javascript",
    "TypeScript": "typescript", "Go": "go", "Ruby": "ruby",
    "C": "c", "C++": "cpp", "C#": "csharp", "Kotlin": "kotlin",
    "Scala": "scala", "Swift": "swift", "Lua": "lua", "Rust": "rust",
    "PHP": "php", "Elixir": "elixir",
}

# cve_diff shape-classification labels.
_SHAPE_CANON = {
    "c++": "cpp", "c#": "csharp", "objective-c": "objc",
    "objective-c++": "objc", "assembly": "asm",
}


def _canon_display(value: Any) -> str:
    return _DISPLAY_CANON.get(value, str(value).lower())


def _canon_shape(value: Any) -> str:
    return _SHAPE_CANON.get(value, str(value))


def _canon_extractor_tuple(value: Any) -> str:
    # call_graph values are (extractor, kwargs); the effective language
    # is the kwargs override when present (.ts/.tsx ride the javascript
    # extractor with language=typescript/tsx).
    extractor, kwargs = value
    return kwargs.get("language", extractor)


_CANON: dict[str, Callable[[Any], str]] = {
    "call_graph": _canon_extractor_tuple,
    "cvefix": _canon_display,
    "concepts": _canon_display,
    "shape_dynamic": _canon_shape,
}


# ── extra keys: extensions a map may know beyond the inventory ──────

_EXTRA_KEYS: dict[str, dict[str, str]] = {
    "tree_sitter": {
        ".pyw": "Windows GUI Python — same grammar as .py",
    },
    "pattern_files": {},
    "codeql": {
        ".pyi": "Python stub files — the python extractor reads them",
        ".erb": "Rails templates — the ruby extractor reads them",
        # Extension-routing additions: the js extractor ingests all
        # three (TS module variants; .vue is a declared file type of
        # the extractor). The inventory deliberately does not know
        # them yet — checklist visibility for these suffixes is a
        # separate adjudication (they would land as typescript/vue,
        # not javascript, so a LANGUAGE_MAP addition also needs
        # _VALUE_DIVERGENCES rows here).
        ".mts": "TS module variant — the js extractor ingests it",
        ".cts": "TS module variant — the js extractor ingests it",
        ".vue": "Vue SFC — a declared file type of the js extractor",
    },
    "dark_verify": {
        ".pyw": "Windows GUI Python — same witness lane as .py",
    },
    "prefilter": {
        ".pyw": "Windows GUI Python — same rule bucket as .py",
    },
    "hypothesis_semgrep": {
        ".pyi": "Python stubs — semgrep's python key scans them",
        ".phtml": "semgrep's own php target selection includes .phtml",
    },
    "rule_eval": {},
    "hash_comment": {
        ".pyi": "Python stubs — python interpolation grammar",
        ".toml": "hash-comment config format scanned for receipts",
    },
    "c_family_view": {
        ".phtml": "PHP templating — the php string spec covers it",
    },
    "arithmetic_seeds": {},
    "sanitizer_cut": {},
    "tp_harvest": {},
    "call_graph": {},
    "cvefix": {},
    "concepts": {
        ".c++": "rare C++ suffix — fixture extension passthrough",
        ".pyi": "Python stubs — fixture extension passthrough",
        ".ex": "Elixir checker-synthesis fixtures",
        ".exs": "Elixir checker-synthesis fixtures",
    },
    "joern": {},
    "semgrep_scanner": {
        ".sol": "semgrep has a solidity language; inventory does not",
        ".json": "config-rule applicability (semgrep json language)",
        ".html": "config-rule applicability (semgrep html language)",
        ".htm": "config-rule applicability (semgrep html language)",
    },
    "dataflow_codeql": {
        ".pyi": "Python stubs — the python extractor reads them",
        ".c++": "extra C++ suffix the cpp extractor accepts",
        ".h++": "extra C++ suffix the cpp extractor accepts",
        ".tcc": "template implementation unit — cpp extractor input",
    },
    "shape_dynamic": dict.fromkeys(
        [".clj", ".cljs", ".dart", ".elm", ".erl", ".ex", ".exs",
         ".groovy", ".hs", ".jl", ".ml", ".mli", ".nim", ".ps1",
         ".pyi", ".pyx", ".r", ".sol", ".vue", ".zig", ".zsh"],
        "shape classification is deliberately broader than the "
        "inventory's reviewable-unit scope (any GitHub /languages "
        "label a fix commit can carry)",
    ),
}


# ── value divergences: (ext, canonical-space value) → reason ─────────
# NOTE: keep this table ast.literal_eval-able (names/constants stay
# inlined) — test_pattern_header_extensions parses it mechanically.

_VALUE_DIVERGENCES: dict[str, dict[tuple[str, str], str]] = {
    "tree_sitter": {},
    "pattern_files": {
        (".cpp", "c"): "C family shares tiers/patterns/c.md",
        (".cc", "c"): "C family shares tiers/patterns/c.md",
        (".cxx", "c"): "C family shares tiers/patterns/c.md",
        (".hh", "c"): "C family shares tiers/patterns/c.md",
        (".hpp", "c"): "C family shares tiers/patterns/c.md",
        (".hxx", "c"): "C family shares tiers/patterns/c.md",
        (".ts", "javascript"): "TS shares javascript.md",
        (".tsx", "javascript"): "TSX shares javascript.md",
    },
    "codeql": {
        (".c", "cpp"): "CodeQL's cpp extractor covers C",
        (".h", "cpp"): "CodeQL's cpp extractor covers C",
        (".kt", "java"): "Kotlin analyses under the java extractor",
        (".kts", "java"): "Kotlin analyses under the java extractor",
        (".ts", "javascript"): "TS analyses under the js extractor",
        (".tsx", "javascript"): "TSX analyses under the js extractor",
    },
    "dark_verify": {},
    "prefilter": {
        (".tsx", "typescript"): "TSX shares the typescript rule bucket",
    },
    "hypothesis_semgrep": {
        (".tsx", "typescript"): "semgrep's typescript key scans TSX",
    },
    "rule_eval": {
        (".tsx", "typescript"): "semgrep's typescript key scans TSX",
    },
    "hash_comment": {
        (".bash", "bash"): "bash id selects the bash interpolation "
                           "grammar; plain .sh stays POSIX shell",
    },
    "c_family_view": {
        (".h", "cpp"): "headers scan under the cpp string grammar "
                       "(superset of the C grammar)",
        (".tsx", "typescript"): "the typescript string spec covers TSX",
    },
    "arithmetic_seeds": {},
    "sanitizer_cut": {},
    "tp_harvest": {
        (".tsx", "typescript"): "semgrep's typescript key scans TSX",
    },
    "call_graph": {},
    "cvefix": {
        (".tsx", "typescript"): "CVEfixes labels TSX TypeScript",
    },
    "concepts": {
        (".tsx", "typescript"): "prompt-facing name — TSX reads as "
                                "TypeScript to the model",
    },
    "joern": {
        (".tsx", "typescript"): "TSX rides the typescript (jssrc) "
                                "profile",
    },
    "semgrep_scanner": {
        (".tsx", "typescript"): "semgrep's typescript key scans TSX",
        (".sh", "bash"): "semgrep's shell language key is bash",
        (".bash", "bash"): "semgrep's shell language key is bash",
    },
    "dataflow_codeql": {
        (".c", "cpp"): "CodeQL extractor namespace",
        (".h", "cpp"): "CodeQL extractor namespace",
        (".kt", "java"): "CodeQL extractor namespace",
        (".kts", "java"): "CodeQL extractor namespace",
        (".ts", "javascript"): "CodeQL extractor namespace",
        (".tsx", "javascript"): "CodeQL extractor namespace",
    },
    "shape_dynamic": {
        (".tsx", "typescript"): "shape labels TSX typescript",
    },
}


# ── omitted keys: inventory extensions a map deliberately lacks ──────

# The inventory's regex-fallback / non-grammar file classes: perl,
# shell scripts, Objective-C, assembly, content-routed .inc, workflow
# YAML. Most consumer namespaces (tree-sitter grammars, semgrep keys,
# CodeQL extractors, witness runners) have no lane for them.
_FALLBACK_CLASSES = frozenset({
    ".pl", ".pm", ".sh", ".bash", ".m", ".mm", ".s", ".asm", ".inc",
    ".yml", ".yaml",
})

# _FALLBACK_CLASSES minus perl, for maps that DO route .pl/.pm.
_FALLBACK_SANS_PERL = _FALLBACK_CLASSES - {".pl", ".pm"}

# Inventory extensions the C-family source-view scanner owns — the
# complement of the hash-comment lane.
_C_FAMILY_ROUTED = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
    ".rs", ".java", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts",
    ".tsx", ".php", ".kt", ".kts", ".swift", ".cs",
})

# reason → extensions. Groups must be disjoint and their union must be
# exactly LANGUAGE_MAP's keys minus the map's keys (tested below).
_OMITTED_KEYS: dict[str, dict[str, frozenset[str]]] = {
    "tree_sitter": {
        "no tree-sitter grammar wired (regex-fallback classes)":
            _FALLBACK_CLASSES,
        "no scala grammar wired": frozenset({".scala"}),
    },
    "pattern_files": {
        "no pattern file shipped under tiers/patterns/ for these":
            _FALLBACK_CLASSES | frozenset({
                ".cs", ".kt", ".kts", ".lua", ".php", ".rb", ".scala",
                ".swift",
            }),
    },
    "codeql": {
        "no CodeQL extractor for these classes": _FALLBACK_CLASSES,
        "no CodeQL extractor for lua/php/scala":
            frozenset({".lua", ".php", ".scala"}),
    },
    "dark_verify": {
        "no witness-runner lane for these classes": _FALLBACK_SANS_PERL,
        "no witness lane (language outside _SUPPORTED_LANGS)":
            frozenset({".cs", ".kt", ".kts", ".scala", ".swift"}),
        "JSX syntax — the node/TS witness runners execute plain "
        "JS/TS only, no JSX transform is shipped":
            frozenset({".jsx", ".tsx"}),
    },
    "prefilter": {
        "no prefilter rule bucket for these classes":
            _FALLBACK_SANS_PERL,
        "no prefilter rule bucket for kotlin/scala/swift":
            frozenset({".kt", ".kts", ".scala", ".swift"}),
    },
    "hypothesis_semgrep": {
        "generic fallback already regex-scans these; a language key "
        "would only narrow semgrep's file selection": _FALLBACK_CLASSES,
    },
    "rule_eval": {
        "corpus rule evaluation routes these to no-language (rules in "
        "these languages also need _SEMGREP_LANG_ALIASES rows first)":
            _FALLBACK_CLASSES | frozenset({
                ".cs", ".kt", ".kts", ".lua", ".php", ".scala",
                ".swift",
            }),
    },
    "hash_comment": {
        "routed by the C-family scanner lane, not the hash lane":
            _C_FAMILY_ROUTED,
        "lua comments are --, own _LUA_EXTS lane": frozenset({".lua"}),
        "no comment-scanner lane (interpolation-free denominator)":
            frozenset({".m", ".mm", ".s", ".asm", ".inc", ".scala"}),
    },
    "c_family_view": {
        "routed by the hash-comment scanner lane":
            frozenset({".py", ".rb", ".pl", ".pm", ".sh", ".bash",
                       ".yml", ".yaml"}),
        "lua has its own _LUA_EXTS lane": frozenset({".lua"}),
        "no curated string-grammar spec":
            frozenset({".m", ".mm", ".s", ".asm", ".inc", ".scala"}),
    },
    "arithmetic_seeds": {
        "headers are not seeded — widening to header gaps is an "
        "adjudication, not a drift fix":
            frozenset({".h", ".hh", ".hpp", ".hxx"}),
        "integer-ABI seed model is C-family-specific":
            frozenset(LANGUAGE_MAP) - frozenset(ARITHMETIC_EXT_LANG)
            - frozenset({".h", ".hh", ".hpp", ".hxx"}),
    },
    "sanitizer_cut": {
        "no wired resolver leg (python native, java via "
        "cfg_builder_java, c via the cpp intraproc path)":
            frozenset(LANGUAGE_MAP) - frozenset(SANITIZER_CUT_EXT_LANG),
    },
    "tp_harvest": {
        "no semgrep tag lane for these classes": _FALLBACK_CLASSES,
        "harvest language policy: deliberately small, unmapped "
        "languages skip by name":
            frozenset({".cs", ".kt", ".kts", ".lua", ".scala",
                       ".swift"}),
    },
    "call_graph": {
        "no tree-sitter extractor (regex-fallback classes)":
            _FALLBACK_CLASSES,
    },
    "cvefix": {
        "not in the loader's CODEQL_LANGUAGES-aligned CVEfixes "
        "repo_language vocabulary":
            _FALLBACK_CLASSES | frozenset({
                ".kt", ".kts", ".lua", ".php", ".rs", ".scala",
                ".swift",
            }),
    },
    "concepts": {
        "no checker-synthesis fixture language for these classes":
            _FALLBACK_CLASSES,
    },
    "joern": {
        "no evidence-earned Joern profile (admission is "
        "evidence-earned per the map's doc)":
            frozenset({".lua", ".php", ".rb", ".rs", ".scala"}),
        "no Joern frontend lane for these classes": _FALLBACK_CLASSES,
    },
    "semgrep_scanner": {
        "no semgrep language for perl/objc/asm/inc":
            frozenset({".pl", ".pm", ".m", ".mm", ".s", ".asm",
                       ".inc"}),
    },
    "dataflow_codeql": {
        "no CodeQL extractor for these classes": _FALLBACK_CLASSES,
        "no CodeQL extractor for lua/php/scala":
            frozenset({".lua", ".php", ".scala"}),
    },
    "shape_dynamic": {
        "not source-shaped for fix-commit classification "
        "(content-routed .inc, workflow YAML)":
            frozenset({".inc", ".yml", ".yaml"}),
    },
}


_MAPS: dict[str, Mapping[str, Any]] = {
    "tree_sitter": _EXT_TO_LANG,
    "pattern_files": _LANG_PATTERN_EXT_MAP,
    "codeql": CODEQL_EXT_LANGUAGE,
    "dark_verify": DARK_EXT_LANG,
    "prefilter": _LANG_EXTENSIONS,
    "hypothesis_semgrep": _SEMGREP_LANG_BY_EXT,
    "rule_eval": RULE_EVAL_EXT_LANG,
    "hash_comment": _HASH_COMMENT_EXT_LANG,
    "c_family_view": _C_FAMILY_EXT_LANG,
    "arithmetic_seeds": ARITHMETIC_EXT_LANG,
    "sanitizer_cut": SANITIZER_CUT_EXT_LANG,
    "tp_harvest": TP_HARVEST_EXT_LANG,
    "call_graph": CALL_GRAPH_EXT_LANG,
    "cvefix": CVEFIX_EXT_LANG,
    "concepts": CONCEPTS_EXT_LANG,
    "joern": JOERN_EXT_LANG,
    "semgrep_scanner": SEMGREP_SCANNER_EXT_LANG,
    "dataflow_codeql": DATAFLOW_CODEQL_EXT_LANG,
    "shape_dynamic": SHAPE_DYNAMIC_EXT_LANG,
}


def _canon(name: str, value: Any) -> str:
    return _CANON.get(name, lambda v: v)(value)


class TestRegistryShape:
    def test_every_map_has_all_three_pin_tables(self):
        assert set(_EXTRA_KEYS) == set(_MAPS)
        assert set(_VALUE_DIVERGENCES) == set(_MAPS)
        assert set(_OMITTED_KEYS) == set(_MAPS)


class TestExtensionMapAlignment:
    def test_every_key_is_inventory_known_or_enumerated(self):
        for name, mapping in _MAPS.items():
            extras = _EXTRA_KEYS[name]
            for ext in mapping:
                assert ext in LANGUAGE_MAP or ext in extras, (
                    f"{name} map routes {ext!r} but the inventory's "
                    f"LANGUAGE_MAP does not know it — add it to the "
                    f"inventory (checklist visibility) or enumerate "
                    f"it in _EXTRA_KEYS with a reason"
                )

    def test_value_divergences_are_enumerated(self):
        for name, mapping in _MAPS.items():
            divergences = _VALUE_DIVERGENCES[name]
            for ext, raw in mapping.items():
                canonical = LANGUAGE_MAP.get(ext)
                value = _canon(name, raw)
                if canonical is None or value == canonical:
                    continue
                assert (ext, value) in divergences, (
                    f"{name} map routes {ext!r} -> {value!r} but the "
                    f"inventory says {canonical!r} — adjudicate the "
                    f"divergence into _VALUE_DIVERGENCES with a "
                    f"reason, or fix the map"
                )

    def test_enumerated_pins_are_live(self):
        # Reverse direction: a stale pin (map changed, pin kept) is
        # drift too.
        for name, mapping in _MAPS.items():
            for ext in _EXTRA_KEYS[name]:
                assert ext in mapping, (
                    f"stale extra-key pin {ext!r} for {name}"
                )
            for (ext, value) in _VALUE_DIVERGENCES[name]:
                assert ext in mapping and _canon(
                    name, mapping[ext]) == value, (
                    f"stale divergence pin ({ext!r}, {value!r}) "
                    f"for {name}"
                )


class TestOmittedKeys:
    def test_omission_groups_are_disjoint(self):
        for name, groups in _OMITTED_KEYS.items():
            seen: set[str] = set()
            for reason, exts in groups.items():
                overlap = seen & exts
                assert not overlap, (
                    f"{name}: {sorted(overlap)} adjudicated under "
                    f"more than one reason (last: {reason!r})"
                )
                seen |= exts

    def test_omissions_are_exactly_adjudicated(self):
        # Forward: every inventory extension a map lacks appears in an
        # omission group (adding an inventory language/extension fails
        # here for every map until each consumer adjudicates it).
        # Reverse: a pinned omission the map now routes is stale, and
        # a pinned omission the inventory no longer knows is stale.
        for name, mapping in _MAPS.items():
            adjudicated: set[str] = set()
            for exts in _OMITTED_KEYS[name].values():
                adjudicated |= exts
            actual = set(LANGUAGE_MAP) - set(mapping)
            unadjudicated = actual - adjudicated
            assert not unadjudicated, (
                f"{name} map silently lacks inventory extensions "
                f"{sorted(unadjudicated)} — route them or enumerate "
                f"the omission in _OMITTED_KEYS with a reason"
            )
            stale = adjudicated - actual
            assert not stale, (
                f"stale omission pins {sorted(stale)} for {name} — "
                f"the map routes them now (or the inventory dropped "
                f"them); update _OMITTED_KEYS"
            )


class TestDiscoveryUsesInventoryMap:
    def test_seam_fence_hints_read_language_map(self):
        # discovery._detect_lang consolidated onto the inventory map —
        # a private copy must not quietly return.
        from core.audit import discovery

        assert not hasattr(discovery, "_LANG_MAP")
        assert discovery._detect_lang("x/y.tsx") == LANGUAGE_MAP[".tsx"]
        assert discovery._detect_lang("x/y.unknownext") == ""
