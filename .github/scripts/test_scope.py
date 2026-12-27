"""Import-graph-based test dispatch for PR builds.

Replaces the manually-maintained glob lists in compute_filters.py's
subsystem filters.  Builds the same reverse import graph as
codeql_scope.py, computes the transitive closure from the changed-
file set, then maps affected test files to their CI tier.

Each tier still exists as a separate CI job (for runner selection,
dependency installation, and parallelism), but the gate condition
is now "does the graph show affected test files in this tier?"
instead of "did a glob match?"

Within each tier the job runs only the affected test files, not the
entire directory.  The ``python`` (fast) tier additionally outputs a
``python_matrix`` JSON so the CI job can fan out into dynamically-
sized parallel batches via ``strategy.matrix.include``.

Outputs to GITHUB_OUTPUT:
  - <tier>=true|false              per-tier gate
  - <tier>_files=<paths>           space-separated affected test files
  - python_matrix=<json>           dynamic batch matrix for fast tier
  - scope_mode=scoped|full         for observability
  - scope_summary=<text>           human-readable summary

Usage:
    python3 .github/scripts/test_scope.py \\
        --changed-files /tmp/changed_files.txt \\
        --repo .
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import sys
from collections import defaultdict, deque
from pathlib import Path

_caller_path = sys.path
try:
    sys.path = [str(Path(__file__).resolve().parent), *_caller_path]
    from codeql_scope import (
        SCAN_ROOTS,
        build_graph,
        discover_py_files,
        init_imports,
        missing_graph_covered_py,
        transitive_dependents,
    )
finally:
    sys.path = _caller_path
    del _caller_path


# These cases require their driver's isolated pytest process. They remain
# graph/test inputs, but must never be passed directly to a shared pytest run.
PRIVATE_TEST_DRIVERS = {
    Path("packages/ghidra/tests/worker_server_cases.py"):
        Path("packages/ghidra/tests/test_server.py"),
}


def resolve_test_drivers(files, repo: Path) -> list[Path]:
    """Select each private case file's driver once, retaining ordinary tests."""
    selected = set()
    for path in files:
        driver = PRIVATE_TEST_DRIVERS.get(path, path)
        if driver != path and not (repo / driver).is_file():
            raise ValueError(f"private test cases {path} require driver {driver}")
        selected.add(driver)
    return sorted(selected)


def with_private_test_drivers(reverse_graph, repo: Path):
    """Add execution dependencies without mutating a cached import graph."""
    graph = dict(reverse_graph)
    for cases, driver in PRIVATE_TEST_DRIVERS.items():
        if (repo / cases).is_file():
            resolve_test_drivers([cases], repo)  # refuse a missing owner
            graph[cases] = set(reverse_graph.get(cases, ())) | {driver}
    return graph


TIERS: dict[str, dict] = {
    "sandbox": {
        "test_dirs": ["core/sandbox/tests"],
        "extra_triggers": [
            ".github/scripts/pytest_workers.py",
            ".github/scripts/macos_test_scope.py",
        ],
        "env": "sandbox",
        "env_reason": "needs Linux namespaces / macOS sandbox-exec",
    },
    "exploit_feasibility": {
        "test_dirs": ["packages/exploit_feasibility/tests"],
        "extra_triggers": [".github/scripts/pytest_workers.py"],
        "env": "exploit_feasibility",
        "env_reason": "needs radare2, gcc, real binaries",
    },
    "codeql": {
        "test_dirs": ["packages/codeql/tests"],
    },
    "llm_analysis": {
        "test_dirs": ["packages/llm_analysis/tests"],
    },
    "cve_diff": {
        "test_dirs": ["packages/cve_diff/tests"],
    },
    "fuzzing": {
        "test_dirs": ["packages/fuzzing/tests"],
    },
    "sage": {
        "test_dirs": ["core/sage/tests"],
    },
    "orchestration": {
        "test_dirs": ["core/orchestration/tests"],
    },
    "sca": {
        "test_dirs": ["packages/sca"],
        # The offline preparation tool calls SCA validators. Its tests live
        # in the dependency-equipped SCA tier, not the minimal CI tooling tier.
        "extra_triggers": [
            ".github/scripts/sca_test_matrix.py",
            ".github/scripts/prepare_sbom.py",
            ".github/sbom-provenance.json",
        ],
    },
    "source_intel": {
        "test_dirs": ["packages/source_intel/tests"],
        "env": "source_intel",
        "env_reason": "needs coccinelle (spatch)",
    },
    # The whole engine/ root: rule-precision suites (semgrep ReDoS
    # gate, per-rule coccinelle tests, vocab/api-pack renderers) that
    # previously ran in NO CI lane — engine/ was outside SCAN_ROOTS,
    # every tier's test_dirs, and the fast tier's core|packages bound,
    # so an engine-only PR dispatched zero tiers and a rule regression
    # merged green forever. Claimed as a directory (like sca's
    # packages/sca) so future engine/<subsystem>/tests dirs are
    # covered without a registry edit. The spatch-driven rule tests
    # run for real on the container path (the CI deps image bakes in
    # coccinelle — the source_intel precedent); the runner fallback
    # and toolless hosts skip them via their shutil.which guards.
    "engine": {
        "test_dirs": ["engine"],
        "env": "engine",
        "env_reason": "needs coccinelle (spatch) + semgrep for the "
                      "rule-precision gates",
    },
    "prompt_audit": {
        "test_files": ["core/security/tests/test_prompt_envelope_audit.py"],
        "trigger_files": [
            "core/security/prompt_envelope_audit.py",
            "core/security/tests/test_prompt_envelope_audit.py",
            "packages/llm_analysis/agent.py",
            "packages/llm_analysis/dataflow_validation.py",
            "packages/llm_analysis/orchestrator.py",
            "packages/llm_analysis/prefilter.py",
            "packages/llm_analysis/tasks.py",
            "packages/llm_analysis/crash_agent.py",
            "packages/llm_analysis/prompts/analysis.py",
            "packages/llm_analysis/prompts/exploit.py",
            "packages/llm_analysis/prompts/patch.py",
            "packages/hypothesis_validation/runner.py",
            "packages/codeql/autonomous_analyzer.py",
            "packages/codeql/dataflow_validator.py",
            "core/build/build_detector.py",
            "packages/web/fuzzer.py",
            "packages/autonomous/dialogue.py",
            "core/llm/multi_model/prompt_helpers.py",
            "packages/cve_diff/cve_diff/agent/loop.py",
            "packages/cve_diff/cve_diff/agent/prompt.py",
            "packages/cve_diff/cve_diff/analysis/analyzer.py",
            "packages/cve_env/cve_env/agent/loop.py",
            "packages/cve_env/cve_env/agent/prompts.py",
            "core/audit/llm_summaries.py",
            "core/audit/context.py",
            "core/audit/batch_glance.py",
            "core/audit/spec_inference.py",
            "core/audit/chain_detector.py",
            "core/audit/refinement.py",
            "core/audit/validate.py",
            "core/audit/sibling_analysis.py",
            "core/audit/checker_synthesis.py",
            "core/audit/adversarial_refute.py",
            "core/audit/dark_verify/_prompts.py",
            "packages/checker_synthesis/prompts.py",
            "packages/checker_synthesis/synthesise.py",
            "core/concepts/compiler.py",
            "packages/fuzzing/harness_generator.py",
            "packages/binary_analysis/radare2_understand.py",
        ],
        "outside_graph": True,
    },
    "redos_census": {
        # The ReDoS idiom census (.github/tests) asserts an invariant
        # OVER runtime source: no blank-run-quadratic regex member
        # under core/, packages/, engine/, libexec/. The change class
        # that can ADD a member is therefore a runtime-source change —
        # which never touches .github and so never fired ci_lint: a PR
        # introducing a member merged green and the census fired at
        # the next force_full event or unrelated .github change,
        # misattributed and late. This tier routes the census's OWN
        # universe to it (one test file, a few seconds) WITHOUT
        # widening ci_lint to core/ — dragging the whole .github suite
        # in for every runtime edit is exactly the scope erosion the
        # ci_lint comment below forbids.
        #
        # Two-direction pin: the census itself asserts this trigger
        # set covers every file its universe walk yields and carries
        # no dead entry (test_dispatch_triggers_cover_the_universe),
        # so a widened census universe fails CI until the triggers
        # follow — the trigger set stays derived from the universe
        # definition, never hand-drifted.
        "test_files": [".github/tests/test_redos_idiom_census.py"],
        "extra_triggers": [
            "core", "packages", "engine", "libexec",
            # The census universe also walks the coverage plugin's
            # launcher and the repo-root entry scripts.
            "plugins",
            "raptor.py", "raptor_agentic.py", "raptor_codeql.py",
            "raptor_fuzzing.py", "raptor_openant.py",
        ],
        "outside_graph": True,
    },
    "ci_lint": {
        "test_dirs": [".github/tests", ".github/scripts/tests"],
        # .github/tests asserts workflow CONTENT (lint.yml step shapes,
        # workflow paths), pins CLAUDE.md / .claude/commands prose,
        # ruff config in pyproject.toml, README's self-check section,
        # and the libexec//bin launcher-preamble identity templates —
        # so edits to any of those must fire this tier too, not only
        # .github/scripts changes; otherwise a breaking edit merges
        # green and reddens the next scheduled full run, misattributed.
        #
        # Both directions: every entry here must be content-pinned by
        # a test this tier runs (TestCiLintTriggerClosure derives the
        # _read() targets mechanically; the instruction-shell census
        # pins its own universe via
        # test_dispatch_triggers_cover_the_universe); conversely,
        # unpinned files (LICENSE, ...) must NOT be added — dragging
        # the tier in for unrelated edits erodes the scoping this
        # dispatch exists to provide.
        "extra_triggers": [
            ".github/scripts",
            ".github/workflows",
            # CodeQL source admission reads this config; config-only edits must
            # run the selector's workflow and fallback contract tests.
            ".github/codeql/codeql-config.yml",
            ".devcontainer",
            "CLAUDE.md",
            ".claude",
            "README.md",
            "pyproject.toml",
            "libexec",
            "bin",
            # Instruction-file surfaces the model executes: the
            # instruction-shell census pins every shell fence in these
            # trees (and the ci-controls doc-coverage gate pins
            # docs/ci-controls.md, subsumed by the docs row). Without
            # these rows an instruction-only PR dispatched ZERO test
            # tiers and a shell-injection regression merged green.
            "tiers",
            "docs",
            # Runtime-tree instruction files (PROGRESSIVE LOADING):
            # named narrowly — widening ci_lint to all of core/ would
            # drag the whole .github suite in for every runtime edit,
            # exactly the scope erosion forbidden above. A NEW core
            # instructions dir fails the census's trigger-coverage
            # test until its row is added here.
            "core/sage/CLAUDE.md",
            "core/sandbox/instructions",
            # The SCA PR gate's path-trigger pin
            # (test_sca_pr_gate_paths.py) derives its manifest
            # universe from discovery's static dicts; a discovery
            # edit that learns a manifest shape must run the pin in
            # the same PR, not redden a later unrelated one. Named
            # file, not packages/sca/ — same narrowness doctrine as
            # the core rows above.
            "packages/sca/discovery.py",
        ],
        "outside_graph": True,
    },
}

#: Top-level data trees with no importable code of their own. Their
#: consumers reference them by repo-relative path (packages/sca,
#: llm_analysis, core/startup and core/inventory suites all read
#: test/data/...), so neither the import graph nor any tier's
#: test_dirs can claim their files — a corpus-label or fixture-
#: manifest edit under test/ dispatched ZERO tiers and broke the
#: consuming suite on the next unrelated run, misattributed. Every
#: changed path under these roots (.py fixture files included — they
#: carry no import-graph key) routes through the resource arms; since
#: no mapping claims a repo-root data path, that is fail-toward-full
#: dispatch, matching the design's unmappable rule.
DATA_ROOTS = ("test",)

#: Runtime trees that carry NO Python modules of their own (today:
#: the coverage plugin — a bash hook launcher, its python-shebang JSON
#: helper and JSON wiring). They sit outside SCAN_ROOTS and the
#: import graph cannot own them, so before this route existed the
#: resource prefilter dropped their paths entirely and a plugin-only
#: PR dispatched ZERO test tiers — the hook suites never ran. Files
#: under a PLUGIN_CONSUMER_TESTS key dispatch the named consumer
#: tests; anything else under these roots fails toward FULL dispatch
#: (the unmappable rule) — never toward zero.
PLUGIN_ROOTS = ("plugins",)

#: plugins/coverage is executed by the core/coverage hook suites: the
#: tests spawn the launchers by path, so no import edge exists to
#: derive this mapping from. Hand-rooted by necessity; kept honest in
#: both directions by TestPluginRouting — keys and test files must
#: exist on disk, each mapped test's source must reference the plugin
#: tree it claims, and the plugin tree must stay .py-free (a first
#: Python module under plugins/ forces a SCAN_ROOTS / consumer-map
#: adjudication instead of riding the unmapped-full arm forever).
PLUGIN_CONSUMER_TESTS: dict[str, tuple[str, ...]] = {
    "plugins/coverage": (
        "core/coverage/tests/test_hook_read_symlink.py",
        "core/coverage/tests/test_hook_json_helper.py",
        "core/coverage/tests/test_track_read_session.py",
    ),
}


def in_data_root(path: str) -> bool:
    return any(
        path == r or path.startswith(r + "/") for r in DATA_ROOTS
    )


def in_plugin_root(path: str) -> bool:
    return any(
        path == r or path.startswith(r + "/") for r in PLUGIN_ROOTS
    )


FAST_TIER_IGNORES = {
    path
    for tier in TIERS.values()
    for path in tier.get("test_files", tier.get("test_dirs", []))
    if path.split("/", 1)[0] in ("core", "packages")
}


#: Repo-relative paths of files that ARE the test harness — every
#: tier's execution flows through them, so a change to any one must
#: dispatch the FULL tier set.
#:
#: Root pytest harness (conftest.py, pytest.ini): every tier runs
#: under their configuration (fixtures, emulation/egress guards,
#: marker filters, addopts). The directory-tree conftest expansion
#: cannot express that blast radius (the root's prefix "./" matches
#: no relative path), pytest.ini is neither a .py file nor a
#: requirements/pyproject infra trigger, and the preflight
#: deliberately excludes conftest.py — so without this gate a PR
#: touching only these files dispatched ZERO tiers and merged green
#: with no tests run.
#:
#: CI dispatch harness (tests.yml / _tier.yml / preflight.yml and the
#: scope scripts they run): these define every tier's pytest
#: invocation, env guards, and gating. A PR touching only them fired
#: ci_lint at most — but GHA only executes the jobs that gate ON,
#: which was none, so a tier-command regression (wrong pytest args,
#: dropped env guard, an under-dispatching scope bug) merged green
#: and surfaced on the next real PR or the cron, misattributed —
#: the same delayed-failure shape as the root pytest case above.
ROOT_HARNESS_FILES = frozenset({
    "conftest.py",
    "pytest.ini",
    ".github/workflows/tests.yml",
    ".github/workflows/_tier.yml",
    ".github/workflows/preflight.yml",
    ".github/scripts/test_scope.py",
    ".github/scripts/codeql_scope.py",
    ".github/scripts/preflight_scope.py",
    ".github/scripts/ci_cache_key.py",
    ".github/scripts/ci_push_base.py",
    ".github/scripts/ci_changed_files.py",
    ".github/actions/setup-venv/action.yml",
})


def is_dependency_manifest(path: str) -> bool:
    """Root-level dependency manifests: requirements*.txt, pyproject.toml,
    uv.lock and uv.toml.

    Every heavy tier installs from these files (the venv jobs and
    native venv keys include project, lock and config inputs), so a
    manifest-only PR must dispatch the FULL tier set: scoping it to the
    fast tier let a pin bump that broke a carved-out tier merge green and
    redden that tier's next unrelated run, misattributed — the same
    delayed-failure shape as the root-harness case. Root-level
    only: manifests inside test fixture trees are test data, not the CI
    install surface.

    Trade-off of the root-level restriction: if the install surface
    ever moves into a directory (e.g. a ``requirements/base.txt``
    layout), this pattern dispatches NOTHING for it — widen the
    pattern together with the workflows' hashFiles() keys when that
    happens. The tie is oracle-tested: every root-level file the
    workflows' hashFiles() expressions key caches on must be claimed
    here (test_hashfiles_manifests_are_claimed), so moving the venv
    cache keys without widening this pattern fails the suite.
    """
    return path in {"pyproject.toml", "uv.lock", "uv.toml"} or (
        "/" not in path and path.startswith("requirements")
    )


def expand_conftest(changed_py: set[Path], all_py: list[Path]) -> set[Path]:
    """Files affected by changed conftest.py files.

    A conftest applies to every test in its directory tree; the
    repo-root conftest's tree is the whole repo. Tier-dispatch callers
    additionally treat root-harness changes as full dispatch (see
    ``ROOT_HARNESS_FILES``); this expansion still covers the root case
    so import-graph consumers that skip that gate stay sound.
    """
    extra: set[Path] = set()
    for f in changed_py:
        if f.name != "conftest.py":
            continue
        pkg_dir = f.parent
        if pkg_dir == Path("."):
            extra.update(af for af in all_py if af != f)
            continue
        prefix = str(pkg_dir) + "/"
        for af in all_py:
            if af != f and str(af).startswith(prefix):
                extra.add(af)
    return extra


def is_test_file(path: Path) -> bool:
    """Match pytest's default module names, plus registered private cases.

    Directory membership alone does not make a Python module collectible:
    helpers may parse command-line arguments or install process-local guards.
    They remain import-graph inputs; registered private cases execute through
    ``resolve_test_drivers``. Fixture trees remain data, even with test names.
    """
    if path.suffix != ".py" or "fixtures" in path.parts:
        return False
    return (path.stem.startswith("test_") or path.stem.endswith("_test")
            or path in PRIVATE_TEST_DRIVERS)


def file_in_dir(path: Path, directory: str) -> bool:
    """Check if path is under directory (string prefix match)."""
    s = str(path)
    return s == directory or s.startswith(directory + "/")


def file_matches_tier(path: Path, tier: dict) -> bool:
    """Check if a file belongs to a tier."""
    if "test_files" in tier:
        return str(path) in tier["test_files"]
    for d in tier.get("test_dirs", []):
        if file_in_dir(path, d):
            return True
    return False


def file_in_fast_tier(path: Path) -> bool:
    """Check if a test file belongs to the fast tier (not carved out)."""
    if not is_test_file(path):
        return False
    s = str(path)
    for ignored in FAST_TIER_IGNORES:
        if s == ignored or s.startswith(ignored + "/"):
            return False
    return file_in_dir(path, "core") or file_in_dir(path, "packages")


# ---------------------------------------------------------------------------
# Non-Python resource files (runtime data, fixtures, templates)
# ---------------------------------------------------------------------------

_FIXTURE_DIR_NAMES = frozenset({"fixtures", "data", "testdata"})

_FIXTURE_PATTERNS = (
    "fixtures",
    "data",
    "testdata",
    "FIXTURE",
    "DATA_DIR",
    "fixture_dir",
    "data_dir",
    "test_data",
)


def _resolve_path_div_chain(node: ast.expr) -> list[str]:
    """Walk a ``Path(...) / "a" / "b"`` chain and return the string parts."""
    parts: list[str] = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        rhs = node.right
        if isinstance(rhs, ast.Constant) and isinstance(rhs.value, str):
            parts.append(rhs.value)
        else:
            break
        node = node.left
    parts.reverse()
    return parts


def _extract_fixture_dirs(
    path: Path, repo: Path, *, source: str | None = None,
    source_tree: ast.Module | None = None,
    division_nodes: list[ast.BinOp] | None = None,
) -> list[Path]:
    """Find fixture/data directories referenced by a test file.

    Parses the AST for ``Path(__file__).parent / "fixtures" / "sub"``
    chains, resolving the deepest directory that exists on disk.
    Falls back to scanning for sibling fixture directories when the
    AST doesn't yield results. A graph consumer can supply the matching
    source and read-only tree to avoid another file read and parse, or its
    division inventory to avoid repeating the tree walk too.
    """
    if source is None:
        try:
            source = (repo / path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
    if not any(p in source for p in _FIXTURE_PATTERNS):
        return []

    dirs: set[Path] = set()
    test_dir = (repo / path).parent

    # Collect BinOp / nodes that are NOT the left child of another /.
    # This gives us only the outermost (longest) chain, not sub-chains.
    if division_nodes is None:
        if source_tree is None:
            try:
                source_tree = ast.parse(source, filename=str(path))
            except (SyntaxError, ValueError):
                return []
        divisions: list[ast.BinOp] = []
        pending: deque[ast.AST] = deque([source_tree])
        while pending:
            node = pending.popleft()
            # Parsed names and constants cannot contain path divisions.
            if isinstance(node, (ast.Name, ast.Constant)):
                continue
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                divisions.append(node)
            pending.extend(ast.iter_child_nodes(node))
    else:
        divisions = division_nodes
    inner_lefts = {id(node.left) for node in divisions}

    for division in divisions:
        if id(division) in inner_lefts:
            continue
        parts = _resolve_path_div_chain(division)
        if not parts or parts[0] not in _FIXTURE_DIR_NAMES:
            continue
        candidate = test_dir
        for part in parts:
            candidate = candidate / part
        if candidate.is_dir():
            dirs.add(candidate)

    if not dirs:
        for name in _FIXTURE_DIR_NAMES:
            candidate = test_dir / name
            if candidate.is_dir() and name in source:
                dirs.add(candidate)

    return list(dirs)


def _discover_data_files(dirs: list[Path], repo: Path) -> set[Path]:
    """Collect all non-Python files under fixture directories."""
    files: set[Path] = set()
    for d in dirs:
        if not d.is_dir():
            continue
        for p in d.rglob("*"):
            if p.is_file() and p.suffix != ".py" and p.suffix != ".pyc":
                try:
                    files.add(p.relative_to(repo))
                except ValueError:
                    pass
    return files


def build_data_file_map(
    test_files: list[Path], repo: Path,
    *, fixture_dirs_by_test: dict[Path, list[Path]] | None = None,
) -> dict[Path, set[Path]]:
    """Map data files → tests, optionally reusing per-dispatch AST results."""
    data_to_tests: dict[Path, set[Path]] = defaultdict(set)
    # Many tests share the same fixtures tree. Inventory it once per dispatch;
    # retain every consumer, and refresh listings on the next invocation.
    directory_files: dict[Path, set[Path]] = {}
    for tf in test_files:
        fixture_dirs = (fixture_dirs_by_test[tf]
                        if fixture_dirs_by_test is not None and tf in fixture_dirs_by_test
                        else _extract_fixture_dirs(tf, repo))
        if not fixture_dirs:
            continue
        for directory in fixture_dirs:
            if directory not in directory_files:
                directory_files[directory] = _discover_data_files([directory], repo)
            for df in directory_files[directory]:
                data_to_tests[df].add(tf)
    return dict(data_to_tests)


def script_reference_seeds(
    changed_files: list[str], all_py: list[Path], repo: Path,
    *, references: dict[str, set[Path]] | None = None,
) -> tuple[set[Path], list[str]]:
    """Map bin/libexec changes to Python consumers using literal script paths.

    These entry points are executed/read rather than imported, so the import
    graph cannot seed their CLI tests. Match both a complete relative path
    and a basename in Path division chains. If a script has no references,
    callers must fall back to a full dispatch rather than assume no impact.
    """
    scripts = {f for f in changed_files if f.startswith(("bin/", "libexec/"))}
    if not scripts:
        return set(), []
    if references is None:
        references = {literal: set() for script in scripts
                      for literal in (script, Path(script).name)}
        for path in all_py:
            try:
                tree = ast.parse((repo / path).read_text(encoding="utf-8"))
            except (OSError, UnicodeError, SyntaxError, ValueError):
                continue
            for node in ast.walk(tree):
                if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and node.value in references):
                    references[node.value].add(path)
    seeds: set[Path] = set()
    missing = []
    for script in sorted(scripts):
        consumers = references.get(script, set()) | references.get(Path(script).name, set())
        if consumers:
            seeds.update(consumers)
        else:
            missing.append(script)
    return seeds, missing


def _owning_package_seeds(path: Path, all_py: list[Path]) -> set[Path]:
    """The .py files of the package that owns a resource file.

    Walks up from the resource's directory to (but not including) its
    scan root, returning every known .py file under the nearest
    ancestor that has any: the code reading a bundled resource lives
    beside it (``core/x/data/foo.json`` → ``core/x``'s modules), and
    the import graph then finds that code's tests. Membership is
    checked against the discovered file list, not the disk, so a
    deleted resource whose directory went with it still resolves.

    Empty result = no owning package below the scan root; the caller
    must treat the file as unmappable.
    """
    for parent in path.parents:
        s = str(parent)
        if s == "." or s in SCAN_ROOTS:
            break
        prefix = s + "/"
        seeds = {af for af in all_py if str(af).startswith(prefix)}
        if seeds:
            return seeds
    return set()


# ---------------------------------------------------------------------------
# Dynamic batching
# ---------------------------------------------------------------------------

#: Env var naming a JSON file that maps test-file path (repo-relative,
#: as emitted in the matrix) → total seconds. Produced by
#: junit_durations.py from a full-run junit XML. Optional: when unset
#: or unusable, batching stays count-based.
DURATIONS_ENV = "RAPTOR_TEST_DURATIONS"


def _validate_duration_map(raw, source: str) -> dict[str, float] | None:
    """Normalize optional hints; every defect preserves count-based batching."""
    if not isinstance(raw, dict):
        print(
            f"::warning::{source} is not a JSON object "
            "— falling back to count-based round-robin batching"
        )
        return None
    out: dict[str, float] = {}
    for key, val in raw.items():
        if (
            not isinstance(key, str)
            or isinstance(val, bool)
            or not isinstance(val, (int, float))
            or val < 0
            or val > sys.float_info.max
            or not math.isfinite(val)
        ):
            print(
                f"::warning::{source} has a malformed "
                f"entry ({key!r}: {val!r}) — falling back to count-based "
                "round-robin batching"
            )
            return None
        out[key] = float(val)
    if not math.isfinite(sum(out.values())):
        print(f"::warning::{source} has an overflowing total "
              "— falling back to count-based round-robin batching")
        return None
    return out



def _load_duration_map() -> dict[str, float] | None:
    """The ``RAPTOR_TEST_DURATIONS`` file→seconds map, or None.

    Fail-open contract: this feeds a CI-critical path (an empty or
    skewed matrix silently under-runs tests), so ANY defect — env
    unset, file missing/unreadable, JSON malformed, wrong shape, a
    non-numeric / negative / non-finite value — yields None and the
    caller keeps the pre-existing count-based behavior EXACTLY. Every
    fallback is logged loudly so a wiring regression is visible in the
    job log instead of silently degrading batch balance.
    """
    env_val = os.environ.get(DURATIONS_ENV)
    if not env_val:
        return None
    try:
        with open(env_val, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        print(
            f"::warning::{DURATIONS_ENV}={env_val} unusable ({exc}) — "
            "falling back to count-based round-robin batching"
        )
        return None
    return _validate_duration_map(raw, f"{DURATIONS_ENV}={env_val}")



def _round_robin(sorted_files: list[str], n_batches: int) -> list[list[str]]:
    """Count-based partition: batch sizes differ by at most 1
    (26 files → 13+13, not 25+1)."""
    batches: list[list[str]] = [[] for _ in range(n_batches)]
    for i, f in enumerate(sorted_files):
        batches[i % n_batches].append(f)
    return batches


def _lpt_partition(
    sorted_files: list[str],
    durations: dict[str, float],
    n_batches: int,
) -> list[list[str]]:
    """Duration-aware partition: greedy LPT (longest processing time
    first) — place each file, heaviest first, on the currently
    lightest batch, so max-batch wallclock approaches total/n instead
    of tracking whichever batch round-robin dealt the heavy files to.

    Files absent from the duration map get the median of the mapped
    files' durations: a neutral weight that neither hides a new heavy
    file at zero cost nor lets one unknown dominate placement.

    Tie-breaking is (load, count, index): with many zero/equal
    durations a load-only minimum would keep feeding one batch and
    could emit an EMPTY batch — an empty ``files`` matrix entry runs
    pytest with no path args, i.e. the whole repo. The count term
    spreads ties, and because an untouched batch always compares
    lowest, the first ``n_batches`` placements land in distinct
    batches — no batch is ever empty while ``len(files) >= n_batches``
    (callers guarantee this via the ``n_batches`` formula; the
    invariant is regression-pinned in the test suite).
    """
    import heapq

    known = [durations[f] for f in sorted_files if f in durations]
    if known:
        default = sorted(known)[len(known) // 2]
    else:
        default = 1.0  # no overlap at all: uniform weights ≈ count-based
    weighted = sorted(
        ((durations.get(f, default), f) for f in sorted_files),
        key=lambda pair: (-pair[0], pair[1]),
    )
    heap: list[tuple[float, int, int]] = [
        (0.0, 0, i) for i in range(n_batches)
    ]
    heapq.heapify(heap)
    batches: list[list[str]] = [[] for _ in range(n_batches)]
    for dur, f in weighted:
        load, count, idx = heapq.heappop(heap)
        batches[idx].append(f)
        heapq.heappush(heap, (load + dur, count + 1, idx))
    print(
        f"batch_matrix: duration-aware LPT over {n_batches} batches "
        f"({len(known)}/{len(sorted_files)} files in duration map, "
        f"default {default:.2f}s for the rest)"
    )
    return [sorted(b) for b in batches]


def batch_matrix(
    files: list[Path],
    *,
    max_batches: int = 8,
    target_per_batch: int = 25,
    durations: dict[str, float] | None = None,
) -> list[dict]:
    """Partition test files into balanced batches for GHA matrix.

    Returns a list of ``{"batch": N, "files": "a.py b.py ..."}`` dicts
    suitable for ``strategy.matrix.include: ${{ fromJSON(...) }}``.

    An explicit ``durations`` map takes precedence over the environment
    and uses the same validation/fallback rules. Otherwise the existing
    ``RAPTOR_TEST_DURATIONS`` file interface remains available.

    Balance strategy: when timing input supplies a usable
    per-file duration map, batches are bin-packed by measured seconds (greedy LPT); otherwise — including
    on ANY defect in either timing input — distribution is count-based
    round-robin, byte-identical to the historical behavior.
    """
    if not files:
        return []
    validate_pytest_file_list(files)
    sorted_files = sorted(str(f) for f in files)
    n = len(sorted_files)
    n_batches = min(max_batches, max(1, math.ceil(n / target_per_batch)))
    durations = (_load_duration_map() if durations is None
                 else _validate_duration_map(durations, "explicit duration map"))
    if durations is None:
        batches = _round_robin(sorted_files, n_batches)
    else:
        batches = _lpt_partition(sorted_files, durations, n_batches)
    return [
        {"batch": i + 1, "files": " ".join(pytest_file_argument(f) for f in b)}
        for i, b in enumerate(batches)
    ]



def _discover_tier_files(tier_config: dict, repo: Path) -> list[Path]:
    """Discover all test files belonging to a tier from disk."""
    files = []
    for d in tier_config.get("test_dirs", []):
        dir_path = repo / d
        if dir_path.is_dir():
            for p in dir_path.rglob("*.py"):
                rp = p.relative_to(repo)
                if is_test_file(rp):
                    files.append(rp)
    for f in tier_config.get("test_files", []):
        fp = Path(f)
        if (repo / fp).is_file() and is_test_file(fp):
            files.append(fp)
    return resolve_test_drivers(files, repo)


def _discover_fast_tier_files(repo: Path) -> list[Path]:
    """Discover all fast-tier test files from disk."""
    all_py = discover_py_files(repo)
    return resolve_test_drivers([f for f in all_py if file_in_fast_tier(f)], repo)


def compute_tier_dispatch(
    changed_files: list[str],
    repo: Path,
) -> dict[str, dict]:
    """Compute per-tier dispatch from the changed-file list.

    Returns {tier_name: {"run": bool, "files": [Path, ...]}}.
    The ``python`` (fast) tier additionally includes a ``"matrix"``
    key with the ``batch_matrix()`` result.
    """
    # Root harness files reconfigure every tier's run — full dispatch.
    harness_hits = sorted(
        f for f in changed_files if f in ROOT_HARNESS_FILES
    )
    if harness_hits:
        print(
            f"Root harness change ({', '.join(harness_hits)}) — "
            "full tier dispatch (see ROOT_HARNESS_FILES)"
        )
        result = _force_all_dispatch(repo)
        n_all = len(discover_py_files(repo))
        result["_stats"] = {
            "closure": n_all,
            "total": n_all,
            "changed": len(changed_files),
            "dependents": 0,
        }
        return result

    # Dependency manifests reconfigure what every tier installs —
    # full dispatch, same rationale as the harness gate above (see
    # ``is_dependency_manifest``).
    manifest_hits = sorted(
        f for f in changed_files if is_dependency_manifest(f)
    )
    if manifest_hits:
        print(
            f"Dependency manifest change ({', '.join(manifest_hits)}) — "
            "every tier installs from these files; full tier dispatch"
        )
        result = _force_all_dispatch(repo)
        n_all = len(discover_py_files(repo))
        result["_stats"] = {
            "closure": n_all,
            "total": n_all,
            "changed": len(changed_files),
            "dependents": 0,
        }
        return result

    # Deleted / renamed graph-covered modules: the reverse graph is
    # keyed by on-disk files, so a changed .py that no longer exists
    # (a deletion, or the OLD path of a rename) has no key — every
    # importer the change broke drops out of the closure and the
    # ``(repo / f).is_file()`` tier filter then discards the path
    # itself, dispatching ZERO tiers for a PR that breaks its
    # importers. Cannot map → full dispatch, mirroring the harness
    # gate above.
    missing_py = missing_graph_covered_py(
        {Path(f) for f in changed_files if f.endswith(".py")}, repo
    )
    if missing_py:
        print(
            f"Changed Python file(s) missing from disk "
            f"({', '.join(missing_py)}) — deleted or renamed modules "
            "have no import-graph key, so their broken importers "
            "cannot be resolved; failing toward full tier dispatch"
        )
        result = _force_all_dispatch(repo)
        n_all = len(discover_py_files(repo))
        result["_stats"] = {
            "closure": n_all,
            "total": n_all,
            "changed": len(changed_files),
            "dependents": 0,
        }
        return result

    all_py = discover_py_files(repo)
    total = len(all_py)

    # Data-root and plugin-root paths never enter the .py/graph lane —
    # a .py under test/ is fixture data and a .py under plugins/ sits
    # outside the graph universe; neither has an import-graph key
    # (seeding it would prove nothing and dispatch nothing), so all of
    # them join the resource routing below instead.
    changed_py = {
        Path(f) for f in changed_files
        if f.endswith(".py") and not in_data_root(f)
        and not in_plugin_root(f)
    }
    changed_non_py = [f for f in changed_files if not f.endswith(".py")]

    # conftest.py changes affect all tests in their directory tree.
    changed_py |= expand_conftest(changed_py, all_py)

    # __init__.py expansion.
    changed_py |= init_imports(changed_py, all_py)

    resource_files = [
        f for f in changed_non_py
        if any(f.startswith(r + "/") for r in SCAN_ROOTS)
    ] + [f for f in changed_files if in_data_root(f)] + [
        # Plugin-root paths (ALL of them — launchers, JSON wiring and
        # any .py, see PLUGIN_ROOTS) ride the resource lane: the
        # explicit consumer map claims the known trees, everything
        # else fails toward full dispatch rather than toward zero.
        f for f in changed_files if in_plugin_root(f)
    ]
    # (1) Directory ownership needs no import edges. Resolve it before building
    # the graph so a tier-owned data refresh does not parse the whole tree.
    # Mixed changes still build the graph for code, scripts and resources
    # whose fixture/package consumers must be discovered.
    forced_tiers: set[str] = set()
    unowned_resources: list[str] = []
    for rf in resource_files:
        tier_hits = {
            name for name, cfg in TIERS.items()
            if any(file_in_dir(Path(rf), d) for d in cfg.get("test_dirs", []))
        }
        if tier_hits:
            forced_tiers |= tier_hits
        else:
            unowned_resources.append(rf)
    resource_files = unowned_resources
    script_literals: dict[str, set[Path]] = {
        literal: set() for path in changed_files
        if path.startswith(("bin/", "libexec/"))
        for literal in (path, Path(path).name)
    }
    # Standalone test helpers are often launched by a literal filename rather
    # than imported. Keep those execution dependencies in the same AST graph,
    # without ever importing or directly collecting the helper. Basename
    # collisions conservatively select every possible owning driver.
    helper_paths = [path for path in all_py if "tests" in path.parts
                    and not is_test_file(path)
                    and path.name not in {"__init__.py", "conftest.py"}]
    helper_literals: dict[str, set[Path]] = {literal: set() for path in helper_paths
                       for literal in (str(path), path.name)}
    references = {**script_literals, **helper_literals}
    graph_seeds = changed_py.intersection(all_py)
    if graph_seeds or resource_files or script_literals:
        print(f"Building import graph for {total} Python files...")
    fixture_dirs_by_test: dict[Path, list[Path]] | None = None
    if resource_files:
        # Resources need fixture consumers even when the same change also
        # edits a script. Reuse each graph tree for both consumers.
        fixture_dirs_by_test = {f: [] for f in all_py if is_test_file(f)}

        def collect_fixture_dirs(path, source, divisions):
            if path in fixture_dirs_by_test:
                fixture_dirs_by_test[path] = _extract_fixture_dirs(
                    path, repo, source=source, division_nodes=divisions,
                )

        reverse_graph, parse_failures = build_graph(
            all_py, repo, on_divisions=collect_fixture_dirs,
            literal_references=references or None,
        )
    elif references and (graph_seeds or script_literals):
        # Collect references during the existing AST walk: reparsing the tree
        # here costs tens of seconds on this repository's complete source set.
        reverse_graph, parse_failures = build_graph(
            all_py, repo, literal_references=references,
        )
    elif graph_seeds:
        reverse_graph, parse_failures = build_graph(all_py, repo)
    else:
        # Metadata, tier-owned data and Python paths outside this graph have
        # no graph seeds. Tier-specific extra triggers below still run.
        reverse_graph, parse_failures = {}, 0
    for helper in helper_paths:
        consumers = references.get(str(helper), set()) | references.get(helper.name, set())
        if consumers:
            reverse_graph[helper] = set(reverse_graph.get(helper, ())) | consumers
    for literal in script_literals:
        script_literals[literal] = references[literal]
    reverse_graph = with_private_test_drivers(reverse_graph, repo)
    if parse_failures:
        print(f"Import graph incomplete ({parse_failures} parse failures) — full tier dispatch")
        result = _force_all_dispatch(repo)
        result["_stats"] = {
            "closure": total, "total": total,
            "changed": len(changed_files), "dependents": 0,
        }
        return result

    script_seeds, unmapped_scripts = script_reference_seeds(
        changed_files, all_py, repo, references=script_literals,
    )
    if unmapped_scripts:
        print(
            f"Changed entry scripts with no Python consumers "
            f"({', '.join(unmapped_scripts)}) — full tier dispatch"
        )
        result = _force_all_dispatch(repo)
        result["_stats"] = {
            "closure": total, "total": total,
            "changed": len(changed_files), "dependents": 0,
        }
        return result
    changed_py |= script_seeds

    # Non-Python resource files under the scan roots are runtime
    # inputs (detector data lists, parser packs, templates, fixtures)
    # — a change to them must run the tests of the code that consumes
    # them, not zero tiers. Top-level data roots (test/) join the same
    # routing wholesale (see DATA_ROOTS). Route each one through the
    # first mapping that claims it; a file NO mapping claims cannot be
    # scoped, so fail toward full dispatch rather than toward zero.
    resource_seeds: set[Path] = set()
    data_map: dict[Path, set[Path]] | None = None
    unmapped: list[str] = []
    for rf in resource_files:
        rp = Path(rf)
        # (1.5) Plugin trees: no import edge can exist (no Python
        # modules of their own), so the explicit consumer map names
        # the tests that execute these files. An unmapped plugin path
        # or a moved/renamed consumer test cannot be scoped — fall
        # through to the unmapped arm (full dispatch), never to zero.
        if in_plugin_root(rf):
            owner = next(
                (d for d in PLUGIN_CONSUMER_TESTS
                 if rf == d or rf.startswith(d + "/")), None,
            )
            tests = ([Path(t) for t in PLUGIN_CONSUMER_TESTS[owner]]
                     if owner is not None else [])
            if tests and all((repo / t).is_file() for t in tests):
                resource_seeds |= set(tests)
                continue
            unmapped.append(rf)
            continue
        # (2) Fixture data: tests that reference the file's fixture
        # directory (built lazily — it parses every test file).
        if data_map is None:
            data_map = build_data_file_map(
                [f for f in all_py if is_test_file(f)], repo,
                fixture_dirs_by_test=fixture_dirs_by_test,
            )
        mapped_tests = data_map.get(rp)
        if mapped_tests:
            resource_seeds |= mapped_tests
            continue
        # (3) Owning package: seed the .py files beside the resource
        # and let the import graph find their tests — but only when
        # it actually reaches a test, otherwise the seed proves
        # nothing and the file stays unmapped.
        seeds = _owning_package_seeds(rp, all_py)
        if seeds and any(
            is_test_file(t)
            for t in transitive_dependents(seeds, reverse_graph)
        ):
            resource_seeds |= seeds
            continue
        unmapped.append(rf)
    if unmapped:
        print(
            f"Changed resource file(s) with no owning tests "
            f"({', '.join(sorted(unmapped))}) — cannot scope a runtime "
            "data change to a tier; failing toward full tier dispatch"
        )
        result = _force_all_dispatch(repo)
        result["_stats"] = {
            "closure": total,
            "total": total,
            "changed": len(changed_files),
            "dependents": 0,
        }
        return result
    changed_py |= resource_seeds

    # These producers execute through run-matrix.sh, not Python imports.
    # Keep the existing self-test in the graph-selected union for their edits.
    matrix_producers = {
        "core/sandbox/scripts/feature-matrix/bin/probe.py",
        "core/sandbox/scripts/feature-matrix/bin/report.py",
        "core/sandbox/scripts/feature-matrix/profiles/make_profiles.py",
    }
    matrix_drivers: set[Path] = set()
    if matrix_producers.intersection(changed_files):
        matrix_driver = Path("core/sandbox/tests/test_feature_matrix_selftest.py")
        if not (repo / matrix_driver).is_file():
            print("Feature-matrix self-test driver missing — full tier dispatch")
            result = _force_all_dispatch(repo)
            result["_stats"] = {
                "closure": total, "total": total,
                "changed": len(changed_files), "dependents": 0,
            }
            return result
        matrix_drivers.add(matrix_driver)

    closure = transitive_dependents(changed_py | matrix_drivers, reverse_graph)
    # A fixture's imported helper affects the same tests as an edit to the
    # conftest itself. Conftests are graph nodes, never executable targets.
    closure |= expand_conftest(closure, all_py)

    pct = f"{len(closure) / total * 100:.0f}%" if total else "?"
    print(f"Closure: {len(closure)}/{total} files ({pct})")

    result = {}

    # Per-tier dispatch.
    for tier_name, tier_config in TIERS.items():
        # Check extra_triggers (non-graph paths like .github/scripts).
        extra_triggered = False
        for trigger_dir in tier_config.get("extra_triggers", []):
            if any(f.startswith(trigger_dir + "/") or f == trigger_dir
                   for f in changed_files):
                extra_triggered = True
                break

        if extra_triggered or tier_config.get("outside_graph"):
            # Tier's tests live outside the import graph (e.g. .github/tests).
            # Discover directly from disk and run all of them when triggered.
            triggered = extra_triggered
            tier_files = _discover_tier_files(tier_config, repo)
            # Check trigger_files (explicit file list, e.g. prompt_audit).
            if not triggered:
                trigger_set = set(tier_config.get("trigger_files", []))
                if trigger_set:
                    triggered = any(f in trigger_set for f in changed_files)
            # Directory ownership also covers deleted tests and fixture inputs;
            # neither can be identified from the surviving test census alone.
            if not triggered:
                tier_file_strs = {str(tf) for tf in tier_files}
                triggered = any(
                    f in tier_file_strs or any(
                        file_in_dir(Path(f), directory)
                        for directory in tier_config.get("test_dirs", [])
                    ) for f in changed_files
                )
            result[tier_name] = {"run": triggered, "files": tier_files if triggered else []}
        else:
            affected = [f for f in closure
                        if file_matches_tier(f, tier_config)
                        and is_test_file(f)
                        and (repo / f).is_file()]
            if tier_name in forced_tiers:
                # A changed resource file lives in this tier's tree —
                # the data could drive any of the tier's tests, so run
                # them all (same shape as a full dispatch of the tier).
                affected = sorted(
                    set(affected) | set(_discover_tier_files(tier_config, repo))
                )
            affected = resolve_test_drivers(affected, repo)
            result[tier_name] = {"run": bool(affected), "files": affected}

    # Fast tier: tests in core/ and packages/ that aren't carved out.
    # (Dependency manifests never reach this point — the
    # is_dependency_manifest gate above already forced full dispatch;
    # a fast-tier-only fallback here under-dispatched the carved-out
    # tiers that install from the same files.)
    fast_files = [f for f in closure
                  if file_in_fast_tier(f) and (repo / f).is_file()]
    # Root dependency manifests already returned full dispatch above.
    # Keep only the legacy requirements-directory fast-tier fallback here.
    infra_changed = any(f.startswith("requirements") for f in changed_non_py)
    if infra_changed and not fast_files:
        fast_files = _discover_fast_tier_files(repo)
    fast_files = resolve_test_drivers(fast_files, repo)
    result["python"] = {
        "run": bool(fast_files),
        "files": fast_files,
        "matrix": batch_matrix(fast_files),
    }

    # NOTE: deps-job gating lives in .github/workflows/tests.yml — it
    # ORs the python/sandbox/exploit_feasibility/sca tier outputs
    # directly. A "_deps" gate computed here was never emitted
    # (_emit_outputs skips underscore-prefixed keys) and read as if
    # this script drove the deps job; the workflow list is the single
    # live one, so no gate is computed here. When adding a venv tier,
    # extend the workflow's OR.
    n_changed = len(changed_py)
    n_dependents = len(closure) - n_changed
    result["_stats"] = {
        "closure": len(closure),
        "total": total,
        "changed": n_changed,
        "dependents": n_dependents,
    }

    return result


def _force_all_dispatch(repo: Path) -> dict[str, dict]:
    """Full dispatch: discover all test files from disk, produce
    complete file lists and matrices for every tier."""
    result: dict[str, dict] = {"_scope": {"full": True}}

    for tier_name, tier_config in TIERS.items():
        tier_files = _discover_tier_files(tier_config, repo)
        result[tier_name] = {"run": True, "files": tier_files}

    fast_files = _discover_fast_tier_files(repo)
    result["python"] = {
        "run": True,
        "files": fast_files,
        "matrix": batch_matrix(fast_files),
    }
    return result


def _emit_outputs(
    result: dict[str, dict],
    set_output,
    *, python_matrix_out: Path | None = None,
) -> None:
    """Write tier gates, file lists, and matrices to GITHUB_OUTPUT."""
    for tier_name, info in result.items():
        if not tier_name.startswith("_"):
            validate_pytest_file_list(info["files"])
    summary_parts = []
    for tier_name in sorted(result):
        if tier_name.startswith("_"):
            continue
        info = result[tier_name]
        gate = "true" if info["run"] else "false"
        set_output(tier_name, gate)
        files = info["files"]
        if files:
            file_list = " ".join(pytest_file_argument(f) for f in sorted(files))
            set_output(f"{tier_name}_files", file_list)
            summary_parts.append(f"  {tier_name}: {len(files)} test files")
        else:
            summary_parts.append(f"  {tier_name}: skip")
        # Fast tier: emit the batch matrix as JSON.
        if "matrix" in info:
            matrix_json = json.dumps(info["matrix"])
            set_output(f"{tier_name}_matrix", matrix_json)
            if tier_name == "python" and python_matrix_out is not None:
                set_output("python_matrix_file", "")
                try:
                    python_matrix_out.write_text(matrix_json + "\n", encoding="utf-8")
                    set_output("python_matrix_file", str(python_matrix_out))
                except OSError as error:
                    # Timing-based rebalancing is optional; retain the normal
                    # outputs so a scratch-file failure cannot block dispatch.
                    print(f"::warning::Cannot write optional Python matrix file: {error}")

    print("Tier dispatch:")
    for line in summary_parts:
        print(line)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--changed-files",
        help="File listing changed paths, one per line",
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Repository root",
    )
    parser.add_argument("--python-matrix-out", type=Path,
                        help="Best-effort JSON file for downstream fast-tier rebalancing")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    gh_output = os.environ.get("GITHUB_OUTPUT")

    def set_output(key: str, val: str) -> None:
        if gh_output:
            with open(gh_output, "a", encoding="utf-8") as fh:
                fh.write(f"{key}={val}\n")

    # Full dispatch when no changed-file list is available.
    full_dispatch = False
    changed: list[str] = []

    if not args.changed_files:
        print("::notice::Test scope: full dispatch (no changed-file list)")
        full_dispatch = True
    else:
        cf_path = Path(args.changed_files)
        if not cf_path.is_file():
            print(f"::notice::Test scope: full dispatch (file not found: {cf_path})")
            full_dispatch = True
        else:
            changed = [
                line.strip()
                for line in cf_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            if not changed:
                print("::notice::Test scope: full dispatch (empty changed-file list)")
                full_dispatch = True

    if full_dispatch:
        set_output("scope_mode", "full")
        result = _force_all_dispatch(repo)
        _emit_outputs(result, set_output, python_matrix_out=args.python_matrix_out)
        return 0

    result = compute_tier_dispatch(changed, repo)
    scope_mode = "full" if result.get("_scope", {}).get("full") else "scoped"
    set_output("scope_mode", scope_mode)
    _emit_outputs(result, set_output, python_matrix_out=args.python_matrix_out)

    active = sum(1 for t, i in result.items()
                 if not t.startswith("_") and i["run"])
    total_tiers = len([t for t in result if not t.startswith("_")])
    stats = result.get("_stats", {})
    closure_n = stats.get("closure", 0)
    total_files = stats.get("total", 0)
    n_changed = stats.get("changed", 0)
    n_deps = stats.get("dependents", 0)
    pct = f"{closure_n / total_files * 100:.0f}%" if total_files else "?"
    notice = ("full dispatch" if scope_mode == "full" else
              f"scoped to {closure_n}/{total_files} files ({pct})"
              f" — {n_changed} changed, {n_deps} dependents")
    notice += f"; {active}/{total_tiers} tiers active"
    print(f"::notice::Test scope: {notice}")
    set_output("scope_summary", notice)

    return 0




def validate_pytest_file_list(files, *, whitespace_separated: bool = True) -> None:
    """Validate literal filenames, with a stricter whitespace-list transport.

    This is a handoff check, not an inventory/ownership rule or a restriction
    on intentional pytest node selectors supplied directly by callers.
    """
    for path in files:
        value = str(path)
        if "::" in value or "[" in value:
            raise ValueError(
                f"selected test path contains reserved pytest selection syntax "
                f"and cannot be passed as a literal file: {value!r}"
            )
        if whitespace_separated and any(char.isspace() for char in value):
            raise ValueError(
                f"selected test path contains whitespace and cannot be represented "
                f"by the CI file-list interface: {str(path)!r}"
            )


def pytest_file_argument(path) -> str:
    """Format a literal file argument without changing inventory identity."""
    validate_pytest_file_list([path], whitespace_separated=False)
    value = str(path)
    return "./" + value if value.startswith(("-", "@")) else value




def helper_reference_inputs(all_py):
    """Derive standalone test-helper references for the existing AST walk."""
    helpers = [path for path in all_py if "tests" in path.parts
               and not is_test_file(path)
               and path.name not in {"__init__.py", "conftest.py"}]
    references = {literal: set() for path in helpers
                  for literal in (str(path), path.name)}
    return helpers, references


def with_helper_references(reverse_graph, helpers, references):
    """Keep filename-launched dependencies alongside ordinary import edges."""
    graph = dict(reverse_graph)
    for helper in helpers:
        consumers = references.get(str(helper), set()) | references.get(helper.name, set())
        if consumers:
            graph[helper] = set(reverse_graph.get(helper, ())) | consumers
    return graph



# Shared fixture inventory contract used by impact and tier dispatch.
FIXTURE_SOURCE_SUFFIXES = frozenset({".py", ".pyc"})


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as exc:
        print(f"test_scope: {exc}", file=sys.stderr)
        sys.exit(2)
