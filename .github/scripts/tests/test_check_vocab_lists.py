"""Detector-correctness tests for the vocabulary-list guardrail."""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "check_vocab_lists.py"


@pytest.fixture(scope="module")
def det():
    spec = importlib.util.spec_from_file_location("check_vocab_lists", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(mod)
    return mod


def _tree(tmp_path: Path, rel: str, body: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return tmp_path


BIG_LIST = (
    "_SINKS = frozenset({\n"
    + "".join(f'    "api_fn_{i}",\n' for i in range(12))
    + "})\n"
)

SEED_LIST = (
    "_SEEDS = frozenset({\n"
    + "".join(f'    "api_fn_{i}",\n' for i in range(9))
    + "})\n"
)


class TestDetection:
    def test_big_literal_list_flagged(self, det, tmp_path):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        findings = det.scan_tree(root)
        assert [f.key for f in findings] == ["core/foo.py::_SINKS"]
        assert findings[0].kind == "literal"
        assert findings[0].count == 12

    def test_seed_sized_list_ignored(self, det, tmp_path):
        root = _tree(tmp_path, "core/foo.py", SEED_LIST)
        assert det.scan_tree(root) == []

    def test_alternation_string_flagged(self, det, tmp_path):
        alts = "|".join(f"kapi_{i}" for i in range(11))
        body = f'_RE = re.compile(r"\\b({alts})\\s*\\(")\n'
        root = _tree(tmp_path, "core/foo.py", "import re\n" + body)
        findings = det.scan_tree(root)
        assert [f.kind for f in findings] == ["alternation"]

    def test_prose_with_pipes_not_flagged(self, det, tmp_path):
        segs = " | ".join(f"choice number {i}" for i in range(12))
        root = _tree(tmp_path, "core/foo.py", f'MSG = "{segs}"\n')
        assert det.scan_tree(root) == []

    def test_non_name_lists_ignored(self, det, tmp_path):
        body = (
            "PATHS = [\n"
            + "".join(f'    "/etc/thing-{i}.conf",\n' for i in range(12))
            + "]\n"
        )
        root = _tree(tmp_path, "core/foo.py", body)
        assert det.scan_tree(root) == []

    def test_dunder_all_ignored(self, det, tmp_path):
        body = (
            "__all__ = [\n"
            + "".join(f'    "sym_{i}",\n' for i in range(15))
            + "]\n"
        )
        root = _tree(tmp_path, "core/foo.py", body)
        assert det.scan_tree(root) == []

    def test_qualified_names_count(self, det, tmp_path):
        body = (
            "_SINKS = {\n"
            + "".join(f'    "os.mod_{i}.fn": 1,\n' for i in range(12))
            + "}\n"
        )
        root = _tree(tmp_path, "core/foo.py", body)
        findings = det.scan_tree(root)
        assert len(findings) == 1


class TestAllowedPaths:
    def test_taxonomy_exempt(self, det, tmp_path):
        root = _tree(
            tmp_path, "core/function_taxonomy/__init__.py", BIG_LIST,
        )
        assert det.scan_tree(root) == []

    def test_data_dirs_exempt(self, det, tmp_path):
        root = _tree(tmp_path, "core/audit/data/gen.py", BIG_LIST)
        assert det.scan_tree(root) == []

    def test_tests_and_fixtures_exempt(self, det, tmp_path):
        _tree(tmp_path, "core/audit/tests/test_x.py", BIG_LIST)
        root = _tree(tmp_path, "packages/x/fixtures/f.py", BIG_LIST)
        assert det.scan_tree(root) == []

    def test_outside_py_roots_not_scanned(self, det, tmp_path):
        root = _tree(tmp_path, "docs/example.py", BIG_LIST)
        assert det.scan_tree(root) == []


class TestFailClosedParsing:
    def test_unparseable_runtime_file_raises(self, det, tmp_path):
        root = _tree(tmp_path, "core/broken.py", "def broken(:\n")
        with pytest.raises(ValueError, match="cannot parse runtime file"):
            det.scan_tree(root)

    def test_unparseable_runtime_file_exits_infrastructure(
            self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/broken.py", "def broken(:\n")
        baseline = tmp_path / "baseline.json"
        baseline.write_text("{}", encoding="utf-8")
        argv = sys.argv
        sys.argv = [
            "check_vocab_lists.py", "--root", str(root),
            "--baseline", str(baseline),
        ]
        try:
            rc = det.main()
        finally:
            sys.argv = argv
        assert rc == 2
        assert "cannot parse runtime file core/broken.py" in \
            capsys.readouterr().err


class TestBaselineSemantics:
    def _run(self, det, root, baseline, capsys):
        import sys
        argv = sys.argv
        sys.argv = [
            "check_vocab_lists.py", "--root", str(root),
            "--baseline", str(baseline),
        ]
        try:
            rc = det.main()
        finally:
            sys.argv = argv
        return rc, capsys.readouterr().out

    def test_new_finding_fails(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text("{}", encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 1
        assert "core/foo.py::_SINKS" in out

    def test_baselined_finding_passes(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": 12},
        }), encoding="utf-8")
        rc, _out = self._run(det, root, baseline, capsys)
        assert rc == 0

    def test_growth_warns_but_passes(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": 10},
        }), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 0
        assert "WARN grown" in out

    def test_shrink_warns_but_passes(self, det, tmp_path, capsys):
        """A baseline count above the measured count is silent growth
        headroom (the list can grow back to the recorded count with no
        tripwire) — the shrunk lane makes it warn, exit 0."""
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": 35},
        }), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 0
        assert "WARN shrunk" in out
        assert "35 -> 12" in out

    def test_exact_count_is_silent(self, det, tmp_path, capsys):
        """The other direction of the shrunk lane: a count-accurate
        baseline row emits neither grown nor shrunk warnings."""
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": 12},
        }), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 0
        assert "WARN shrunk" not in out
        assert "WARN grown" not in out
        assert "0 grown, 0 shrunk" in out

    def test_stale_entry_warns_but_passes(self, det, tmp_path, capsys):
        root = _tree(tmp_path, "core/foo.py", SEED_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/gone.py::_OLD": {"kind": "literal", "count": 20},
        }), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 0
        assert "WARN stale" in out

    @staticmethod
    def _many_lists(n: int) -> str:
        """n distinct 12-name lists (each over MAX_SEED_NAMES)."""
        return "".join(
            f"_S{i} = ["
            + ", ".join(f'"api_fn_{j}"' for j in range(12))
            + "]\n"
            for i in range(n)
        )

    def test_grown_within_budget_warns_but_passes(self, det, tmp_path,
                                                  capsys):
        """Exactly AT the drift budget (floor 10): warn-only, exit 0 —
        the lower direction of the threshold (see the trade-off comment
        at the check site: a tighter budget re-arms refresh churn)."""
        root = _tree(tmp_path, "core/foo.py", self._many_lists(11))
        entries = {f"core/foo.py::_S{i}": {"kind": "literal", "count": 10}
                   for i in range(10)}
        entries["core/foo.py::_S10"] = {"kind": "literal", "count": 12}
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps(entries), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 0
        assert out.count("WARN grown") == 10
        assert "drift budget" not in out

    def test_grown_over_budget_fails(self, det, tmp_path, capsys):
        """One past the budget: fail, pointing at the note-preserving
        refresh — the upper direction of the threshold (unreviewed
        additions must not pool under baselined keys indefinitely)."""
        root = _tree(tmp_path, "core/foo.py", self._many_lists(11))
        entries = {f"core/foo.py::_S{i}": {"kind": "literal", "count": 10}
                   for i in range(11)}
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps(entries), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 1
        assert "drift budget" in out

    @staticmethod
    def _sized_list(n: int) -> str:
        return (
            "_SINKS = [\n"
            + "".join(f'    "api_fn_{i}",\n' for i in range(n))
            + "]\n"
        )

    def test_factor_runaway_growth_fails(self, det, tmp_path, capsys):
        """A list more than doubling its recorded count fails even as
        a single grown key (the accumulated-drift budget alone never
        fires on one key) — the proportional direction of the per-key
        magnitude budget."""
        root = _tree(tmp_path, "core/foo.py", self._sized_list(12))
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": 5},
        }), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 1
        assert "magnitude budget" in out
        assert "5 -> 12" in out

    def test_absolute_runaway_growth_fails(self, det, tmp_path, capsys):
        """A large list gaining a block bigger than GROWTH_FAIL_ABSOLUTE
        fails even while under the factor bound — the absolute bound
        caps what the factor alone would allow on big lists."""
        root = _tree(tmp_path, "core/foo.py", self._sized_list(56))
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": 30},
        }), encoding="utf-8")
        # 56 is within the factor bound for a recorded 30, so a fail
        # here can only come from the absolute bound.
        assert det.GROWTH_FAIL_FACTOR == 2
        assert det.GROWTH_FAIL_ABSOLUTE == 25
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 1
        assert "magnitude budget" in out

    @pytest.mark.parametrize("observed,recorded", [
        (12, 6),    # exactly GROWTH_FAIL_FACTOR x: within budget
        (55, 30),   # exactly +GROWTH_FAIL_ABSOLUTE: within budget
    ])
    def test_growth_at_magnitude_budget_warns_only(
            self, det, tmp_path, capsys, observed, recorded):
        """The lower direction of both bounds: growth exactly AT the
        budget stays warn-only — failing routine increments would
        re-arm the refresh-churn treadmill the warn lane avoids."""
        root = _tree(tmp_path, "core/foo.py", self._sized_list(observed))
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {"kind": "literal", "count": recorded},
        }), encoding="utf-8")
        rc, out = self._run(det, root, baseline, capsys)
        assert rc == 0
        assert "WARN grown" in out
        assert "magnitude budget" not in out


class TestWriteBaselineRoundTrip:
    def test_notes_survive_regeneration(self, det, tmp_path):
        """A count refresh must round-trip review provenance: the
        surviving key keeps its note (and any unrecognized field),
        only kind/count regenerate, and rows that no longer fire
        drop. The grown-count case IS the refresh invitation, so it
        is the case pinned here."""
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({
            "core/foo.py::_SINKS": {
                "kind": "literal",
                "count": 10,
                "note": "reviewed: closed API manifest",
                "reviewed_by": "ops",
            },
            "core/gone.py::_OLD": {
                "kind": "literal", "count": 4, "note": "stale, drops",
            },
        }), encoding="utf-8")
        det.write_baseline(baseline, det.scan_tree(root))
        data = json.loads(baseline.read_text(encoding="utf-8"))
        row = data["core/foo.py::_SINKS"]
        assert row["note"] == "reviewed: closed API manifest"
        assert row["reviewed_by"] == "ops"   # unrecognized fields ride
        assert row["count"] == 12            # the count itself refreshes
        assert row["kind"] == "literal"
        assert "core/gone.py::_OLD" not in data

    def test_missing_baseline_writes_bare_rows(self, det, tmp_path):
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        det.write_baseline(baseline, det.scan_tree(root))
        data = json.loads(baseline.read_text(encoding="utf-8"))
        assert data == {
            "core/foo.py::_SINKS": {"kind": "literal", "count": 12},
        }

    def test_unparseable_baseline_refuses(self, det, tmp_path, capsys):
        """A corrupt existing baseline must refuse the rewrite, not be
        treated as empty — that would be the same note erasure through
        a different door."""
        root = _tree(tmp_path, "core/foo.py", BIG_LIST)
        baseline = tmp_path / "baseline.json"
        baseline.write_text('{"broken":', encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            det.write_baseline(baseline, det.scan_tree(root))
        assert exc.value.code == 2
        assert baseline.read_text(encoding="utf-8") == '{"broken":'
        assert "refusing" in capsys.readouterr().err


class TestRepoBaseline:
    @pytest.mark.slow
    def test_checked_in_baseline_is_current(self, det):
        """The committed baseline matches the tree (fails on regressions
        AND on unrecorded cleanups — regenerate with --write-baseline).

        Full-tree scan — genuine I/O over the whole checkout that only
        grows with the repo, so it rides the nightly tier alongside the
        env-docs repo-tree test. The default-tier signal is the detector
        script itself, which the miswiring-scan workflow runs directly
        against the repo.
        """
        root = Path(_SCRIPT).resolve().parents[2]
        findings = {f.key for f in det.scan_tree(root)}
        baseline = set(det.load_baseline(det.DEFAULT_BASELINE))
        assert findings - baseline == set(), "new vocabulary lists"
        assert baseline - findings == set(), "stale baseline entries"


@pytest.mark.parametrize("container", ["list", "tuple", "set", "dict"])
def test_reported_container_suppresses_descendants(det, tmp_path, container):
    names = [f"api_{i!s}" for i in range(12)]
    nested = repr("|".join(f"nested_{i}" for i in range(12)))
    if container == "dict":
        expression = "{" + ",".join(f"{name!r}: {nested}" for name in names) + "}"
    else:
        left, right = {"list": ("[", "]"), "tuple": ("(", ")"), "set": ("{", "}")}[container]
        expression = left + ",".join([*(repr(name) for name in names), nested]) + right
    findings = det.scan_tree(_tree(tmp_path, "core/foo.py", f"OUTER = {expression}\n"))
    assert [(f.key, f.kind, f.count) for f in findings] == [("core/foo.py::OUTER", "literal", 12)]


@pytest.mark.parametrize("expression", [
    "[NAMES]", "(NAMES,)", "{NAMES}", "{'description with spaces': NAMES}",
    "[NAMES for item in items]", "(lambda: NAMES)()",
    "[NAMES, *other]", "dict(key=NAMES)",
])
def test_unreported_expression_retains_nested_findings(det, tmp_path, expression):
    names = repr([f"api_{i}" for i in range(12)])
    expression = expression.replace("NAMES", names)
    findings = det.scan_tree(_tree(tmp_path, "core/foo.py", f"OUTER = {expression}\n"))
    assert [(f.key, f.kind, f.count) for f in findings] == [("core/foo.py::OUTER", "literal", 12)]


def test_pruning_preserves_following_scope_order_and_borrowed_ast(det):
    names = repr([f"api_{i}" for i in range(12)])
    alts = repr("|".join(f"call_{i}" for i in range(11)))
    tree = ast.parse(f"class Owner:\n    FIRST = {names}\n    def second(self):\n        return {alts}\nLAST = {names}\n")
    original = ast.dump(tree, include_attributes=True)
    scanner = det._Scanner("core/foo.py")
    scanner.visit(tree)
    assert [(f.key, f.kind, f.count) for f in scanner.findings] == [
        ("core/foo.py::FIRST", "literal", 12),
        ("core/foo.py::second", "alternation", 11),
        ("core/foo.py::LAST", "literal", 12),
    ]
    assert ast.dump(tree, include_attributes=True) == original
