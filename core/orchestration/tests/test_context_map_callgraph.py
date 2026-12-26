"""Tests for ``core.orchestration.context_map_callgraph`` —
forward-reachable closure enrichment for /understand --map's
context-map.json output."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.orchestration.context_map_callgraph import (
    enrich_with_call_edges,
    enrich_with_forward_reachable,
)


@pytest.fixture
def _owned_forward_key_metadata(tmp_path, _isolated_mac_keys):
    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(tmp_path / "xdg-data"):
        yield


@pytest.fixture
def _owned_graph_key_metadata(tmp_path, _hermetic_ambient_state):
    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(tmp_path / "xdg"):
        yield


def _project(tmp_path: Path, files: dict) -> Path:
    for rel, contents in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(contents)
    return tmp_path


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_simple_entry_point(tmp_path):
    """Entry point reaches an internal function and an external
    dep — both surface in the forward_reachable field."""
    target = _project(tmp_path, {
        "src/routes/query.py": (
            "import sqlite3\n"
            "from src.db import run_query\n"
            "def handle_query():\n"             # line 3
            "    sqlite3.connect('x')\n"
            "    return run_query('SELECT 1')\n"
        ),
        "src/db.py": (
            "def run_query(sql):\n"
            "    pass\n"
        ),
    })
    cmap = {
        "entry_points": [{
            "id": "EP-001",
            "file": "src/routes/query.py",
            "line": 3,
        }],
    }
    enriched = enrich_with_forward_reachable(cmap, target)
    assert enriched == 1
    fr = cmap["entry_points"][0]["forward_reachable"]
    assert fr["host"] == "src/routes/query.py:handle_query@3"
    assert fr["internal_count"] >= 1
    assert any(
        "run_query" in n for n in fr["internal_names"]
    )
    assert fr["external_count"] >= 1
    assert any(
        "sqlite3" in n for n in fr["external_names"]
    )
    assert fr["truncated"] is False


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_skips_entry_without_file_or_line(tmp_path):
    target = _project(tmp_path, {"src/v.py": "def f(): pass\n"})
    cmap = {
        "entry_points": [
            {"id": "EP-1", "file": "src/v.py"},          # no line
            {"id": "EP-2", "line": 1},                     # no file
            {"id": "EP-3", "file": "", "line": 5},         # empty file
            {"id": "EP-4", "file": "src/v.py", "line": 0}, # invalid line
        ],
    }
    enriched = enrich_with_forward_reachable(cmap, target)
    assert enriched == 0
    for ep in cmap["entry_points"]:
        assert "forward_reachable" not in ep


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_skips_unresolvable_host(tmp_path):
    """File not in the inventory → no host → skip silently."""
    target = _project(tmp_path, {"src/real.py": "def f(): pass\n"})
    cmap = {
        "entry_points": [{
            "id": "EP-1", "file": "src/missing.py", "line": 1,
        }],
    }
    enriched = enrich_with_forward_reachable(cmap, target)
    assert enriched == 0
    assert "forward_reachable" not in cmap["entry_points"][0]


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_handles_module_level_lines(tmp_path):
    """Line outside any function (module scope) → no host → skip."""
    target = _project(tmp_path, {
        "src/v.py": (
            "import os\n"               # line 1, module scope
            "def f():\n"
            "    pass\n"
        ),
    })
    cmap = {
        "entry_points": [{
            "id": "EP-1", "file": "src/v.py", "line": 1,
        }],
    }
    enriched = enrich_with_forward_reachable(cmap, target)
    assert enriched == 0


# ---------------------------------------------------------------------------
# Caps and bounds
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_caps_internal_names(tmp_path):
    """When internal_count exceeds max_names_per_list, the names
    list is capped but the count reflects the full closure."""
    # entry → 12 internal helpers, each calling its own pass()
    src = ["def entry():"]
    for i in range(12):
        src.append(f"    h{i}()")
    for i in range(12):
        src.append(f"def h{i}():")
        src.append("    pass")
    target = _project(tmp_path, {
        "src/v.py": "\n".join(src) + "\n",
    })
    cmap = {
        "entry_points": [{
            "id": "EP-1", "file": "src/v.py", "line": 1,
        }],
    }
    enriched = enrich_with_forward_reachable(
        cmap, target, max_names_per_list=5,
    )
    assert enriched == 1
    fr = cmap["entry_points"][0]["forward_reachable"]
    assert fr["internal_count"] == 12
    assert len(fr["internal_names"]) == 5


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_truncates_at_max_depth(tmp_path):
    """A deep chain hits max_depth → truncated flag set."""
    # f0 → f1 → f2 → f3 → ... → f9
    src = ["def f0():", "    f1()"]
    for i in range(1, 10):
        src.append(f"def f{i}():")
        if i == 9:
            src.append("    pass")
        else:
            src.append(f"    f{i + 1}()")
    target = _project(tmp_path, {
        "src/v.py": "\n".join(src) + "\n",
    })
    cmap = {
        "entry_points": [{
            "id": "EP-1", "file": "src/v.py", "line": 1,
        }],
    }
    enriched = enrich_with_forward_reachable(cmap, target, max_depth=3)
    assert enriched == 1
    fr = cmap["entry_points"][0]["forward_reachable"]
    assert fr["truncated"] is True


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_idempotent(tmp_path):
    """Running twice produces the same enrichment — second run
    overwrites with fresh data."""
    target = _project(tmp_path, {
        "src/v.py": (
            "def helper():\n"
            "    pass\n"
            "def entry():\n"
            "    helper()\n"
        ),
    })
    cmap = {
        "entry_points": [{
            "id": "EP-1", "file": "src/v.py", "line": 3,
        }],
    }
    enrich_with_forward_reachable(cmap, target)
    fr1 = dict(cmap["entry_points"][0]["forward_reachable"])
    enrich_with_forward_reachable(cmap, target)
    fr2 = cmap["entry_points"][0]["forward_reachable"]
    assert fr1 == fr2


# ---------------------------------------------------------------------------
# Defensive
# ---------------------------------------------------------------------------


def test_enrich_handles_empty_entry_points(tmp_path):
    target = _project(tmp_path, {"src/v.py": "def f(): pass\n"})
    assert enrich_with_forward_reachable({"entry_points": []}, target) == 0
    assert enrich_with_forward_reachable({}, target) == 0
    assert enrich_with_forward_reachable(
        {"entry_points": "not-a-list"}, target,
    ) == 0


@pytest.mark.usefixtures("_owned_forward_key_metadata")
def test_enrich_handles_non_dict_entries(tmp_path):
    target = _project(tmp_path, {"src/v.py": "def f(): pass\n"})
    cmap = {
        "entry_points": [
            "string-not-dict",
            42,
            None,
            {"id": "EP-1", "file": "src/v.py", "line": 1},
        ],
    }
    # Should process the dict and skip the non-dicts without raising.
    enrich_with_forward_reachable(cmap, target)
    # The valid entry should be processed (even if no enrichment lands).
    assert isinstance(cmap["entry_points"][3], dict)


# ---------------------------------------------------------------------------
# enrich_with_call_edges
# ---------------------------------------------------------------------------


def test_call_edges_from_checklist():
    """call_edges populated from checklist call_graph data."""
    checklist = {
        "files": [
            {
                "path": "src/main.c",
                "items": [
                    {"name": "main"},
                    {"name": "parse_input"},
                ],
                "call_graph": {
                    "calls": [
                        {"caller": "main", "chain": ["parse_input", "validate"]},
                        {"caller": "parse_input", "chain": ["strcpy"]},
                    ],
                },
            },
        ],
    }
    cmap: dict = {}
    n = enrich_with_call_edges(cmap, checklist=checklist)
    assert n == 3
    edges = cmap["call_edges"]
    assert edges[0]["caller_file"] == "src/main.c"
    assert edges[0]["caller"] == "main"
    assert edges[0]["callee"] == "parse_input"
    assert edges[0]["callee_file"] == "src/main.c"
    assert edges[2]["callee"] == "strcpy"
    assert edges[2]["callee_file"] == ""  # not in items → unknown


def test_call_edges_empty_checklist():
    """No call_graph → zero edges, no crash."""
    cmap: dict = {}
    n = enrich_with_call_edges(cmap, checklist={"files": []})
    assert n == 0
    assert cmap["call_edges"] == []


def test_call_edges_idempotent():
    """Running twice overwrites prior edges."""
    checklist = {
        "files": [{
            "path": "a.c",
            "call_graph": {"calls": [{"caller": "f", "chain": ["g"]}]},
        }],
    }
    cmap: dict = {}
    enrich_with_call_edges(cmap, checklist=checklist)
    enrich_with_call_edges(cmap, checklist=checklist)
    assert len(cmap["call_edges"]) == 1


def test_call_edges_no_checklist():
    """None checklist path and no dict → zero edges."""
    cmap: dict = {}
    n = enrich_with_call_edges(cmap)
    assert n == 0
    assert "call_edges" not in cmap


class TestCallEdgeCap:
    """Emission is bounded and truncation is marked on the map, so
    negative reachability consumers can degrade instead of reading a
    capped list as unreachability."""

    @staticmethod
    def _big_checklist(n_calls: int) -> dict:
        return {"files": [{
            "path": "src/a.c",
            "items": [{"name": "f0"}],
            "call_graph": {"calls": [
                {"caller": f"f{i}", "chain": [f"g{i}", f"h{i}"]}
                for i in range(n_calls)
            ]},
        }]}

    def test_cap_truncates_and_marks(self, monkeypatch):
        from core.orchestration import context_map_callgraph as cmc
        monkeypatch.setattr(cmc, "_MAX_CALL_EDGES", 10)
        cm: dict = {}
        n = cmc.enrich_with_call_edges(
            cm, checklist=self._big_checklist(20))
        assert n == 10
        assert len(cm["call_edges"]) == 10
        assert cm["call_edges_truncated"] is True

    def test_under_cap_unmarked_and_rebuild_clears_stale_marker(self):
        from core.orchestration import context_map_callgraph as cmc
        cm: dict = {"call_edges_truncated": True}
        n = cmc.enrich_with_call_edges(
            cm, checklist=self._big_checklist(3))
        assert n == 6
        assert "call_edges_truncated" not in cm

    def test_rebuild_clears_stale_shed_marker(self):
        # A map whose call_edges were shed by the size budget carries
        # `[]` + `call_edges_shed`; a rebuild replaces the payload, so
        # the shed marker must not outlive it (mirror of the
        # truncated-flag clear above).
        from core.orchestration import context_map_callgraph as cmc
        cm: dict = {
            "call_edges": [],
            "call_edges_shed": "shed by the context-map size budget",
        }
        n = cmc.enrich_with_call_edges(
            cm, checklist=self._big_checklist(3))
        assert n == 6
        assert "call_edges_shed" not in cm


class TestStoreRouting:
    """Project-mode routing: the full mechanical edge set lands in the
    graph store while the map keeps the capped in-artifact list (the
    storeless compatibility path) plus a small ``call_edges_store``
    marker store-capable consumers resolve."""

    @pytest.fixture(autouse=True)
    def _hermetic_ambient_state(self, tmp_path, monkeypatch):
        # The store's MAC key lives under the real XDG data dir; pin
        # ambient state to the test's tmp dir.
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))

    @staticmethod
    def _checklist(n_calls: int) -> dict:
        return {"files": [{
            "path": "src/a.c",
            "items": [{"name": "f0"}],
            "call_graph": {"calls": [
                {"caller": f"f{i}", "chain": [f"g{i}", f"h{i}"]}
                for i in range(n_calls)
            ]},
        }]}

    def _route(self, tmp_path, monkeypatch, *, n_calls=10, cap=None):
        from core.orchestration import context_map_callgraph as cmc
        if cap is not None:
            monkeypatch.setattr(cmc, "_MAX_CALL_EDGES", cap)
        run_dir = tmp_path / "run"
        run_dir.mkdir(exist_ok=True)
        store = tmp_path / "project" / "graph" / "raptor.graph.sqlite"
        cm: dict = {}
        # These routing tests build their checklist in memory, which
        # the real callers only do after a frame-authenticated load —
        # declare that provenance so the verified lane assertions
        # exercise the stamped path (frame trust itself is pinned in
        # TestChecklistFrameTrust).
        n = cmc.enrich_with_call_edges(
            cm, checklist=self._checklist(n_calls),
            graph_store=store, run_dir=run_dir, target_path="/target",
            checklist_frame_verified=True,
        )
        return cm, n, store

    @pytest.mark.usefixtures("_owned_graph_key_metadata")
    def test_full_set_routed_while_map_stays_capped(
            self, tmp_path, monkeypatch):
        from core.understand_graph.queries import (
            verified_mechanical_call_edges,
        )
        cm, n, store = self._route(tmp_path, monkeypatch, n_calls=10, cap=4)
        assert n == 4
        assert len(cm["call_edges"]) == 4
        assert cm["call_edges_truncated"] is True
        marker = cm["call_edges_store"]
        assert marker["edges"] == 20  # the UNCAPPED set
        lane = verified_mechanical_call_edges(
            store, marker["snapshot"], "/target")
        assert lane is not None
        assert lane["complete"] is True
        assert len(lane["edges"]) == 20

    @pytest.mark.usefixtures("_owned_graph_key_metadata")
    def test_cap_warning_names_the_store(
            self, tmp_path, monkeypatch, caplog):
        import logging
        with caplog.at_level(
                logging.WARNING,
                logger="core.orchestration.context_map_callgraph"):
            self._route(tmp_path, monkeypatch, n_calls=10, cap=4)
        assert any("graph store" in r.message for r in caplog.records)

    def test_storeless_cap_warning_names_the_remedy(
            self, monkeypatch, caplog):
        import logging
        from core.orchestration import context_map_callgraph as cmc
        monkeypatch.setattr(cmc, "_MAX_CALL_EDGES", 4)
        cm: dict = {}
        with caplog.at_level(
                logging.WARNING,
                logger="core.orchestration.context_map_callgraph"):
            cmc.enrich_with_call_edges(cm, checklist=self._checklist(10))
        assert "call_edges_store" not in cm
        assert any("graph store" in r.message for r in caplog.records)

    def test_storeless_call_leaves_no_marker(self):
        from core.orchestration import context_map_callgraph as cmc
        cm: dict = {}
        cmc.enrich_with_call_edges(cm, checklist=self._checklist(3))
        assert "call_edges_store" not in cm

    def test_rebuild_clears_stale_store_marker(self):
        from core.orchestration import context_map_callgraph as cmc
        cm: dict = {
            "call_edges": [],
            "call_edges_store": {"snapshot": "stale", "edges": 1},
        }
        cmc.enrich_with_call_edges(cm, checklist=self._checklist(3))
        assert "call_edges_store" not in cm

    def test_broken_store_degrades_to_artifact_path(
            self, tmp_path, monkeypatch):
        from core.orchestration import context_map_callgraph as cmc

        def _boom(*_a, **_k):
            raise RuntimeError("store down")

        import core.understand_graph.ingest as ig
        monkeypatch.setattr(ig, "ingest_call_edges", _boom)
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        cm: dict = {}
        n = cmc.enrich_with_call_edges(
            cm, checklist=self._checklist(3),
            graph_store=tmp_path / "g.sqlite", run_dir=run_dir,
            target_path="/target",
        )
        assert n == 6
        assert len(cm["call_edges"]) == 6
        assert "call_edges_store" not in cm

    def test_partial_routing_args_skip_store(self, tmp_path):
        """graph_store without run_dir/target: storeless behavior."""
        from core.orchestration import context_map_callgraph as cmc
        cm: dict = {}
        n = cmc.enrich_with_call_edges(
            cm, checklist=self._checklist(3),
            graph_store=tmp_path / "g.sqlite",
        )
        assert n == 6
        assert "call_edges_store" not in cm
        assert not (tmp_path / "g.sqlite").exists()


@pytest.mark.usefixtures("_owned_graph_key_metadata")
class TestChecklistFrameTrust:
    """Checklist-relayed edges may only mint VERIFIED mechanical store
    rows when the checklist's own frame authenticated. The checklist
    is a mutable run artifact whose frame gate demotes-but-returns
    unstamped/relocated documents — re-minting a demoted document's
    edges with fresh run-bound tokens would launder a forged edge set
    into the verdict-feeding lane (negative reachability reads a
    COMPLETE verified set as proof of unreachability)."""

    @pytest.fixture(autouse=True)
    def _hermetic_ambient_state(self, tmp_path, monkeypatch):
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))

    @staticmethod
    def _checklist() -> dict:
        return {"files": [{
            "path": "src/a.c",
            "items": [{"name": "f0"}],
            "call_graph": {"calls": [
                {"caller": f"f{i}", "chain": [f"g{i}"]} for i in range(3)
            ]},
        }]}

    def _route(self, tmp_path, **kwargs):
        from core.orchestration import context_map_callgraph as cmc
        run_dir = tmp_path / "run"
        run_dir.mkdir(exist_ok=True)
        store = tmp_path / "project" / "graph" / "raptor.graph.sqlite"
        cm: dict = {}
        cmc.enrich_with_call_edges(
            cm, graph_store=store, run_dir=run_dir,
            target_path="/target", **kwargs,
        )
        return cm, store

    @staticmethod
    def _store_rows(store: Path):
        from core.understand_graph.store import open_graph
        conn = open_graph(store)
        try:
            return conn.execute(
                "SELECT integrity FROM edges WHERE kind='CALLS'"
            ).fetchall()
        finally:
            conn.close()

    def test_undeclared_frame_mints_hint_tier(self, tmp_path):
        """Default (no declaration): rows persist UNSTAMPED and the
        verdict-feeding view refuses the lane."""
        from core.understand_graph.queries import (
            verified_mechanical_call_edges,
        )
        cm, store = self._route(tmp_path, checklist=self._checklist())
        marker = cm["call_edges_store"]
        assert marker["edges"] == 3
        rows = self._store_rows(store)
        assert len(rows) == 3
        assert all(row["integrity"] == "" for row in rows)
        assert verified_mechanical_call_edges(
            store, marker["snapshot"], "/target") is None

    def test_declared_verified_frame_keeps_stamped_lane(self, tmp_path):
        from core.understand_graph.queries import (
            verified_mechanical_call_edges,
        )
        cm, store = self._route(
            tmp_path, checklist=self._checklist(),
            checklist_frame_verified=True,
        )
        lane = verified_mechanical_call_edges(
            store, cm["call_edges_store"]["snapshot"], "/target")
        assert lane is not None
        assert lane["complete"] is True
        assert len(lane["edges"]) == 3

    def test_path_lane_unstamped_file_demotes_to_hint_tier(self, tmp_path):
        """The checklist_path lane loads the raw document (no accessor
        gate), so it derives frame provenance itself: an unstamped
        file — exactly what a run-dir writer forging the checklist
        would leave — must not reach the verified lane."""
        from core.json import save_json
        from core.understand_graph.queries import (
            verified_mechanical_call_edges,
        )
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        checklist_path = out_dir / "checklist.json"
        save_json(checklist_path, self._checklist())
        cm, store = self._route(tmp_path, checklist_path=checklist_path)
        marker = cm["call_edges_store"]
        assert all(
            row["integrity"] == "" for row in self._store_rows(store))
        assert verified_mechanical_call_edges(
            store, marker["snapshot"], "/target") is None

    def test_path_lane_stamped_file_keeps_verified_lane(self, tmp_path):
        """A writer-stamped checklist read through the path lane keeps
        the stamped store lane — the demotion is earned by the frame,
        not applied blanket to the lane."""
        from core.inventory import save_checklist
        from core.understand_graph.queries import (
            verified_mechanical_call_edges,
        )
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        save_checklist(out_dir, self._checklist())
        cm, store = self._route(
            tmp_path, checklist_path=out_dir / "checklist.json")
        lane = verified_mechanical_call_edges(
            store, cm["call_edges_store"]["snapshot"], "/target")
        assert lane is not None
        assert lane["complete"] is True

    def test_path_lane_relocated_file_demotes(self, tmp_path):
        """A validly-stamped frame copied to a different slot is the
        legacy-demoted tier for reading — and therefore the hint tier
        for minting."""
        import shutil

        from core.inventory import save_checklist
        from core.understand_graph.queries import (
            verified_mechanical_call_edges,
        )
        born_dir = tmp_path / "born"
        born_dir.mkdir()
        save_checklist(born_dir, self._checklist())
        moved_dir = tmp_path / "moved"
        moved_dir.mkdir()
        shutil.copy2(born_dir / "checklist.json",
                     moved_dir / "checklist.json")
        cm, store = self._route(
            tmp_path, checklist_path=moved_dir / "checklist.json")
        marker = cm["call_edges_store"]
        assert verified_mechanical_call_edges(
            store, marker["snapshot"], "/target") is None
