"""Detector-correctness tests for the transcript-seam census."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPT = Path(__file__).resolve().parents[1] / "check_transcript_seam.py"
REPO = Path(__file__).resolve().parents[3]

_PROVIDERS_STUB = (
    "class LLMProvider:\n    pass\n"
    "class AlphaProvider(LLMProvider):\n    pass\n"
    "class BetaProvider(LLMProvider):\n    pass\n"
)

_FACTORY_STUB = (
    "from core.llm.client import LLMClient\n"
    "def get_client():\n"
    "    return LLMClient()\n"
)


@pytest.fixture(scope="module")
def det():
    with patch.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        with module_registry_scope("check_transcript_seam", "ast_census", "runtime_universe"):
            import check_transcript_seam as mod
    if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT.resolve():
        raise ImportError("check_transcript_seam belongs to a different checkout")
    return mod


def _plant(root: Path, rel: str, body: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")


def _seeded_tree(tmp_path: Path) -> Path:
    """Minimal synthetic repo carrying the census's two derivation
    anchors (providers module + factory pin)."""
    root = tmp_path / "repo"
    _plant(root, "core/llm/providers.py", _PROVIDERS_STUB)
    _plant(root, "core/llm/factory.py", _FACTORY_STUB)
    return root


class TestDetection:
    def test_clean_seeded_tree_has_no_findings(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        assert det.census(root) == {}

    def test_plain_client_construction_flagged(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "def run():\n    client = LLMClient()\n",
        )
        assert det.census(root) == {
            "llm_client:packages/thing/stage.py::run": 1,
        }

    def test_attribute_construction_flagged(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "core/thing.py",
            "import core.llm.client as c\n"
            "client = c.LLMClient()\n",
        )
        assert det.census(root) == {
            "llm_client:core/thing.py::<module>": 1,
        }

    def test_fenced_scope_passes(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "from core.llm.transcript import fence_unadopted_dispatch\n"
            "def run():\n"
            "    fence_unadopted_dispatch('thing stage')\n"
            "    client = LLMClient()\n",
        )
        assert det.census(root) == {}

    def test_fence_in_sibling_function_does_not_exempt(self, det, tmp_path):
        """A fence in one function never covers a construction in
        another — the fence only refuses replay on the path that
        actually executes it."""
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "from core.llm.transcript import fence_unadopted_dispatch\n"
            "def guarded():\n"
            "    fence_unadopted_dispatch('thing stage')\n"
            "def unguarded():\n"
            "    client = LLMClient()\n",
        )
        assert det.census(root) == {
            "llm_client:packages/thing/stage.py::unguarded": 1,
        }

    def test_fence_covers_nested_scopes(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "def run():\n"
            "    fence_unadopted_dispatch('thing stage')\n"
            "    def inner():\n"
            "        return LLMClient()\n"
            "    return inner\n",
        )
        assert det.census(root) == {}

    def test_module_level_fence_exempts_module(self, det, tmp_path):
        """A module-level fence executes at import time, so under
        replay the module is unusable before any construction runs."""
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "fence_unadopted_dispatch('thing module')\n"
            "def run():\n"
            "    return LLMClient()\n",
        )
        assert det.census(root) == {}

    def test_client_subclass_definition_flagged(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "from core.llm.client import LLMClient\n"
            "class MyClient(LLMClient):\n"
            "    pass\n",
        )
        assert det.census(root) == {
            "llm_client:packages/thing/stage.py::MyClient": 1,
        }

    def test_transcript_client_subclass_definition_flagged(
        self, det, tmp_path,
    ):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "class Sneaky(TranscriptLLMClient):\n"
            "    pass\n",
        )
        assert det.census(root) == {
            "llm_client:packages/thing/stage.py::Sneaky": 1,
        }

    def test_provider_subclass_outside_core_llm_flagged(
        self, det, tmp_path,
    ):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/transport.py",
            "class MyProvider(AlphaProvider):\n"
            "    pass\n",
        )
        assert det.census(root) == {
            "provider:packages/thing/transport.py::MyProvider": 1,
        }

    def test_provider_subclass_inside_core_llm_allowed(
        self, det, tmp_path,
    ):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "core/llm/extra.py",
            "class InSeamProvider(AlphaProvider):\n"
            "    pass\n",
        )
        assert det.census(root) == {}

    def test_import_as_alias_construction_flagged(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/stage.py",
            "from core.llm.client import LLMClient as LC\n"
            "def run():\n"
            "    return LC()\n",
        )
        assert det.census(root) == {
            "llm_client:packages/thing/stage.py::run": 1,
        }

    def test_provider_factory_alias_flagged(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/transport.py",
            "from core.llm.providers import create_provider as mk\n"
            "def build(cfg):\n"
            "    return mk(cfg)\n",
        )
        assert det.census(root) == {
            "provider:packages/thing/transport.py::build": 1,
        }

    def test_provider_factory_call_outside_core_llm_flagged(
        self, det, tmp_path,
    ):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/transport.py",
            "def build():\n    return create_provider(cfg)\n",
        )
        assert det.census(root) == {
            "provider:packages/thing/transport.py::build": 1,
        }

    def test_direct_provider_class_outside_core_llm_flagged(
        self, det, tmp_path,
    ):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "packages/thing/transport.py",
            "def build():\n    return AlphaProvider()\n",
        )
        assert det.census(root) == {
            "provider:packages/thing/transport.py::build": 1,
        }

    def test_provider_construction_inside_core_llm_allowed(
        self, det, tmp_path,
    ):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "core/llm/cc_adapter.py",
            "def build():\n    return create_provider(cfg)\n",
        )
        assert det.census(root) == {}

    def test_same_site_counts_accumulate(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "core/thing.py",
            "def run(model):\n"
            "    return LLMClient(pinned_model=model) if model "
            "else LLMClient()\n",
        )
        assert det.census(root) == {"llm_client:core/thing.py::run": 2}

    def test_local_replay_case_content_outside_the_universe(
        self, det, tmp_path,
    ):
        """A maintainer's local case corpus may carry target-source
        snapshots; eval CONTENT never joins the census."""
        root = _seeded_tree(tmp_path)
        _plant(
            root,
            "core/audit/corpus/replay-cases/case-a/repo/src/x.py",
            "client = LLMClient()\n",
        )
        assert det.census(root) == {}

    def test_replay_cases_name_elsewhere_still_censused(
        self, det, tmp_path,
    ):
        """The corpus exclusion is a rel-path PREFIX, never a bare
        directory name — a runtime dir sharing the name must not
        shrink the census universe."""
        root = _seeded_tree(tmp_path)
        _plant(
            root,
            "packages/llm_analysis/replay-cases/helper.py",
            "client = LLMClient()\n",
        )
        assert det.census(root) == {
            "llm_client:packages/llm_analysis/replay-cases/helper.py"
            "::<module>": 1,
        }

    def test_test_files_outside_the_universe(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(
            root, "core/thing/tests/test_x.py",
            "client = LLMClient()\n",
        )
        assert det.census(root) == {}


class TestVacuousnessPins:
    def test_missing_factory_pin_refused(self, det, tmp_path):
        root = tmp_path / "repo"
        _plant(root, "core/llm/providers.py", _PROVIDERS_STUB)
        _plant(root, "core/llm/factory.py", "def get_client():\n    pass\n")
        with pytest.raises(ValueError, match="vacuous"):
            det.census(root)

    def test_provider_derivation_floor_refused(self, det, tmp_path):
        root = tmp_path / "repo"
        _plant(root, "core/llm/providers.py", "class OnlyProvider:\n    pass\n")
        _plant(root, "core/llm/factory.py", _FACTORY_STUB)
        with pytest.raises(ValueError, match="vacuous"):
            det.census(root)

    def test_unparseable_runtime_file_refused(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        _plant(root, "core/broken.py", "def (:\n")
        with pytest.raises(ValueError, match="cannot parse"):
            det.census(root)


class TestBaselineSemantics:
    def _baseline(self, tmp_path: Path, entries: dict) -> Path:
        p = tmp_path / "baseline.json"
        p.write_text(json.dumps({"entries": entries}), encoding="utf-8")
        return p

    def test_unbaselined_site_fails(self, det, tmp_path, capsys):
        root = _seeded_tree(tmp_path)
        _plant(root, "core/thing.py", "client = LLMClient()\n")
        baseline = self._baseline(tmp_path, {})
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 1
        assert "NEW dispatch site" in capsys.readouterr().out

    def test_baselined_site_passes_and_growth_fails(
        self, det, tmp_path, capsys,
    ):
        root = _seeded_tree(tmp_path)
        _plant(root, "core/thing.py", "client = LLMClient()\n")
        baseline = self._baseline(
            tmp_path,
            {"llm_client:core/thing.py::<module>":
                {"count": 1, "note": "accepted"}},
        )
        assert det.main(
            ["--root", str(root), "--baseline", str(baseline)],
        ) == 0
        _plant(
            root, "core/thing.py",
            "client = LLMClient()\nother = LLMClient()\n",
        )
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 1
        assert "grew" in capsys.readouterr().out

    def test_stale_entry_warns_but_passes(self, det, tmp_path, capsys):
        root = _seeded_tree(tmp_path)
        baseline = self._baseline(
            tmp_path,
            {"llm_client:core/gone.py::<module>":
                {"count": 1, "note": "accepted"}},
        )
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 0
        assert "stale" in capsys.readouterr().out

    def test_noteless_baseline_entry_refused(self, det, tmp_path, capsys):
        root = _seeded_tree(tmp_path)
        baseline = self._baseline(
            tmp_path,
            {"llm_client:core/x.py::<module>": {"count": 1}},
        )
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 2
        assert "note" in capsys.readouterr().err

    def test_countless_baseline_entry_refused(self, det, tmp_path, capsys):
        root = _seeded_tree(tmp_path)
        baseline = self._baseline(
            tmp_path,
            {"llm_client:core/x.py::<module>": {"note": "accepted"}},
        )
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 2
        assert "count" in capsys.readouterr().err

    def test_bool_count_refused(self, det, tmp_path, capsys):
        """bool is an int subclass; a `true` count must not read as
        headroom 1."""
        root = _seeded_tree(tmp_path)
        baseline = self._baseline(
            tmp_path,
            {"llm_client:core/x.py::<module>":
                {"count": True, "note": "accepted"}},
        )
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 2
        assert "count" in capsys.readouterr().err

    def test_headroom_warns_distinctly_but_passes(
        self, det, tmp_path, capsys,
    ):
        """A recorded count above the observed one is unused headroom
        (a new construction would pass silently inside it) — its own
        warning, distinct from a stale row."""
        root = _seeded_tree(tmp_path)
        _plant(root, "core/thing.py", "client = LLMClient()\n")
        baseline = self._baseline(
            tmp_path,
            {"llm_client:core/thing.py::<module>":
                {"count": 3, "note": "accepted"}},
        )
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "unused headroom" in out
        assert "stale" not in out

    def test_corrupt_baseline_refused(self, det, tmp_path, capsys):
        root = _seeded_tree(tmp_path)
        baseline = tmp_path / "baseline.json"
        baseline.write_text("[1, 2", encoding="utf-8")
        rc = det.main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 2
        assert "baseline" in capsys.readouterr().err

    def test_absent_baseline_is_preadoption_empty(self, det, tmp_path):
        root = _seeded_tree(tmp_path)
        rc = det.main(
            ["--root", str(root),
             "--baseline", str(tmp_path / "missing.json")],
        )
        assert rc == 0

    def test_list_mode_prints_census(self, det, tmp_path, capsys):
        root = _seeded_tree(tmp_path)
        _plant(root, "core/thing.py", "client = LLMClient()\n")
        rc = det.main(["--root", str(root), "--list"])
        assert rc == 0
        assert json.loads(capsys.readouterr().out) == {
            "llm_client:core/thing.py::<module>": 1,
        }


@pytest.mark.slow
class TestRealTree:
    """Whole-tree censuses — genuine multi-second AST walks that
    breach the default-tier budget under loaded-runner variance, so
    nightly tier. Per-PR coverage does not thin: the
    replay-determinism workflow runs check_transcript_seam.py itself
    as a gate step on seam-relevant paths; this pair re-checks the
    same walk through the pytest surface."""

    @pytest.fixture(scope="class")
    @classmethod
    def live_check(cls, det):
        """Capture the census made by the real CLI validation once."""
        observed = []
        real_census = det.census

        def capture(root):
            assert root == REPO
            result = real_census(root)
            observed.append(result)
            return result

        with patch.object(det, "census", side_effect=capture):
            status = det.main([])
        assert len(observed) == 1
        return status, observed[0]

    def test_shipped_baseline_matches_the_tree(self, live_check):
        """The committed baseline and the real tree agree: the gate
        exits 0 with no NEW/grown sites (stale warns allowed)."""
        assert live_check[0] == 0

    def test_real_tree_census_sees_known_seam_consumers(self, live_check):
        """Non-vacuousness against the live tree: the census keys
        include at least one llm_client and one provider arm entry."""
        observed = live_check[1]
        arms = {key.split(":", 1)[0] for key in observed}
        assert {"llm_client", "provider"} <= arms


@pytest.mark.parametrize("imports", [
    "from module import LLMClient as Client, AlphaProvider as Provider, create_provider as factory",
    "import module.LLMClient as Client\n"
    "import module.AlphaProvider as Provider\n"
    "import module.create_provider as factory",
])
def test_client_and_provider_aliases_keep_separate_counts(det, tmp_path, imports):
    root = _seeded_tree(tmp_path)
    _plant(root, "packages/thing/stage.py", imports + (
        "\ndef run():\n"
        "    Client()\n"
        "    Provider()\n"
        "    factory(cfg)\n"
    ))
    assert det.census(root) == {
        "llm_client:packages/thing/stage.py::run": 1,
        "provider:packages/thing/stage.py::run": 2,
    }


def test_reused_import_alias_preserves_call_priority_and_subclass_arms(det, tmp_path):
    root = _seeded_tree(tmp_path)
    _plant(root, "packages/thing/stage.py", (
        "from module import LLMClient as Shared\n"
        "from module import AlphaProvider as Shared\n"
        "def run():\n"
        "    Shared()\n"
        "class Mixed(Shared):\n"
        "    pass\n"
    ))
    # Calls retain client priority; subclass definitions witness both groups.
    assert det.census(root) == {
        "llm_client:packages/thing/stage.py::run": 1,
        "llm_client:packages/thing/stage.py::Mixed": 1,
        "provider:packages/thing/stage.py::Mixed": 1,
    }


def test_import_discovery_keeps_statement_containers_without_walking_expressions(
    det, monkeypatch,
):
    import ast

    tree = ast.parse("""
def outer():
    try:
        from example import LLMClient as Client
    except RuntimeError:
        from example import create_provider as factory
    match subject:
        case _ if predicate():
            from example import AlphaProvider as Provider
value = factory([Client() for item in items])
""")
    iter_children = ast.iter_child_nodes

    def statement_children(node):
        assert not isinstance(node, ast.expr), "import discovery entered an expression"
        return iter_children(node)

    with monkeypatch.context() as patcher:
        patcher.setattr(ast, "iter_child_nodes", statement_children)
        aliases = det._symbol_aliases_by_target(
            tree, frozenset({"LLMClient", "create_provider", "AlphaProvider"}),
        )
    assert aliases == {
        "LLMClient": {"Client"}, "create_provider": {"factory"},
        "AlphaProvider": {"Provider"},
    }



def test_irrelevant_module_skips_alias_discovery(det, tmp_path, monkeypatch):
    root = _seeded_tree(tmp_path)
    _plant(root, "core/unrelated.py", "unrelated_sentinel = make_value()\n")
    original = det._symbol_aliases_by_target

    def observed_aliases(tree, targets):
        first = tree.body[0]
        if isinstance(first, det.ast.Assign):
            assert first.targets[0].id != "unrelated_sentinel", "unrelated module reached alias discovery"
        return original(tree, targets)

    monkeypatch.setattr(det, "_symbol_aliases_by_target", observed_aliases)
    assert det.census(root) == {}


def test_irrelevant_module_still_fails_on_invalid_syntax(det, tmp_path):
    root = _seeded_tree(tmp_path)
    _plant(root, "core/unrelated.py", "def broken(\n")
    with pytest.raises(ValueError, match="cannot parse runtime file core/unrelated.py"):
        det.census(root)


@pytest.mark.parametrize("source,key", [
    ("def run(): return ＬＬＭＣｌｉｅｎｔ()\n", "llm_client:core/example.py::run"),
    ("from somewhere import ＬＬＭＣｌｉｅｎｔ as Client\ndef run(): return Client()\n",
     "llm_client:core/example.py::run"),
    ("class Wrapped(ＴｒａｎｓｃｒｉｐｔＬＬＭＣｌｉｅｎｔ): pass\n",
     "llm_client:core/example.py::Wrapped"),
    ("from somewhere import ＡｌｐｈａＰｒｏｖｉｄｅｒ as Provider\nclass Wrapped(Provider): pass\n",
     "provider:core/example.py::Wrapped"),
    ("def run(): return ｃｒｅａｔｅ＿ｐｒｏｖｉｄｅｒ()\n", "provider:core/example.py::run"),
])
def test_source_screen_preserves_normalized_constructions(det, tmp_path, source, key):
    root = _seeded_tree(tmp_path)
    _plant(root, "core/example.py", source)
    assert det.census(root) == {key: 1}
