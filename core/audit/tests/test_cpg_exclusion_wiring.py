"""The caller-declared CPG exclusion channel must be WIRED, not dormant.

An in-target run output dir (self-analysis with ``out/`` under the
analysed repo) changes at every segment: left in the CPG content key it
flaps the key and re-buys a full CPG rebuild per resume. The audit
callers know the run dir — these tests pin that knowledge flowing into
``build_cpg_cached(exclude_dirs=...)`` through every production path.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest

import core.audit.joern_backend as jb


class TestRunExcludeDirs:
    def test_in_target_out_dir_is_declared(self, tmp_path):
        out_dir = tmp_path / "out" / "audit_1"
        out_dir.mkdir(parents=True)
        assert jb.run_exclude_dirs(out_dir, tmp_path) == (
            str(out_dir.resolve()),
        )

    def test_external_out_dir_is_not_declared(self, tmp_path):
        target = tmp_path / "src"
        target.mkdir()
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        assert jb.run_exclude_dirs(out_dir, target) == ()


class TestPreSweepExclusionWiring:
    def _fake_cpg_build(self, captured):
        def fake_build_cached(target, cache_dir, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(exists=lambda: False)
        return fake_build_cached

    def test_pre_sweep_forwards_exclusions_to_cpg_build(
        self, tmp_path, monkeypatch,
    ):
        import packages.joern.prereqs as prereqs
        import packages.joern.runner as runner

        from core.audit.sweep import run_joern_pre_sweep

        (tmp_path / "a.c").write_text(
            "int main(void) { return 0; }\n", encoding="utf-8",
        )
        monkeypatch.setattr(prereqs, "is_available", lambda: True)
        captured: dict = {}
        monkeypatch.setattr(
            runner, "build_cpg_cached", self._fake_cpg_build(captured),
        )

        flows = run_joern_pre_sweep(
            tmp_path, {},
            cache_dir=tmp_path / "cache",
            exclude_dirs=("/declared/run-dir",),
        )
        assert flows == {}
        assert captured.get("exclude_dirs") == ("/declared/run-dir",)

    def test_build_joern_evidence_declares_in_target_out_dir(
        self, tmp_path, monkeypatch,
    ):
        import core.audit.sweep as sweep_mod

        target = tmp_path / "repo"
        target.mkdir()
        (target / "a.c").write_text(
            "int main(void) { return 0; }\n", encoding="utf-8",
        )
        out_dir = target / "out" / "audit_1"
        out_dir.mkdir(parents=True)

        captured: dict = {}

        def fake_pre_sweep(target_path, checklist, **kwargs):
            captured.update(kwargs)
            return {}

        monkeypatch.setattr(sweep_mod, "run_joern_pre_sweep", fake_pre_sweep)
        monkeypatch.setattr(
            jb, "joern_tunables",
            lambda overrides=None: SimpleNamespace(
                cpg_timeout_s=1, query_timeout_s=1, heap_mb=None,
            ),
        )

        jb.build_joern_evidence(target, out_dir)
        assert captured.get("exclude_dirs") == (str(out_dir.resolve()),)


class TestPreSweepWithoutAGraph:
    """A language Joern could not parse was not swept; it is not clean."""

    @pytest.mark.parametrize("exists", [False, True])
    def test_failed_build_reaches_the_report(self, tmp_path, monkeypatch, exists):
        import packages.joern.prereqs as prereqs
        import packages.joern.runner as runner
        from core.audit.report import format_summary, generate_report

        target = tmp_path / "src"
        target.mkdir()
        (target / "a.cs").write_text("class A {}\n", encoding="utf-8")
        out_dir = tmp_path / "out" / "audit_1"
        out_dir.mkdir(parents=True)
        monkeypatch.setattr(prereqs, "is_available", lambda: True)
        monkeypatch.setattr(
            runner, "build_cpg_cached",
            lambda *a, **k: SimpleNamespace(exists=lambda: exists, build_failed=True))
        monkeypatch.setattr(
            runner, "run_query", lambda *a, **k: pytest.fail("queried a failed graph"))

        assert jb.build_joern_evidence(target, out_dir) is None
        status = jb.load_presweep_status(out_dir)
        assert status["reason"] == "cpg_build_failed"
        text = format_summary(generate_report(out_dir))
        assert "Joern pre-sweep errored" in text
        assert "no usable graph" in text


class TestPreSweepWhenJoernCannotStart:
    """The server step and the pre-sweep each build; both must agree."""

    def _run(self, tmp_path, monkeypatch, category):
        from concurrent.futures import ThreadPoolExecutor

        import packages.joern.prereqs as prereqs
        import packages.joern.runner as runner
        from core.sandbox.errors import SandboxSetupError

        target = tmp_path / "src"
        target.mkdir()
        (target / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
        out_dir = tmp_path / "out" / "audit_1"
        out_dir.mkdir(parents=True)
        builds = []

        def refused(*args, **kwargs):
            builds.append(args)
            raise SandboxSetupError("refused here", setup_category=category)

        monkeypatch.setattr(prereqs, "is_available", lambda: True)
        monkeypatch.setattr(runner, "build_cpg_cached", refused)

        def server_step():
            return jb._ensure_cpg_loaded(
                SimpleNamespace(_cpg_loaded=False), target, out_dir=out_dir)

        def drain():
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(jb.build_joern_evidence, target, out_dir)
            return jb.drain_joern_future(future, {"kept": 1}, {}, None)

        return out_dir, builds, server_step, drain, SandboxSetupError

    def test_only_the_channel_is_lost(self, tmp_path, monkeypatch, caplog):
        from core.audit.report import (
            format_summary,
            generate_report,
            write_markdown_report,
        )

        out_dir, builds, server_step, drain, _ = self._run(
            tmp_path, monkeypatch, "X")
        assert server_step() is False
        assert drain() == {"kept": 1}
        assert len(builds) == 2
        assert "pre-sweep skipped" in caplog.text
        status = jb.load_presweep_status(out_dir)
        assert status["reason"] == "launch_failed"
        assert status["completed"] is False
        # A resumed run must sweep again, not reload "no flows".
        drain()
        assert len(builds) == 3
        text = format_summary(generate_report(out_dir))
        assert "Joern pre-sweep errored" in text
        assert "so no taint flow was looked for" in text
        written = write_markdown_report(generate_report(out_dir), out_dir).read_text(
            encoding="utf-8")
        assert "Joern pre-sweep errored" in written
        assert "so no taint flow was looked for" in written
        assert "Joern channel lost" in written

    def test_a_healthy_channel_adds_nothing_to_the_written_report(self, tmp_path):
        from core.audit.report import generate_report, write_markdown_report

        written = write_markdown_report(generate_report(tmp_path), tmp_path).read_text(
            encoding="utf-8")
        assert "Joern channel" not in written

    @pytest.mark.parametrize("category", ["X", "M"])
    def test_refused_local_query_follows_the_same_split(
        self, tmp_path, monkeypatch, category,
    ):
        import packages.joern.runner as runner
        from packages.joern.models import JoernCPG

        out_dir, _, _, drain, error = self._run(tmp_path, monkeypatch, category)
        graph = tmp_path / "cpg.bin"
        graph.write_bytes(b"graph")
        monkeypatch.setattr(
            runner, "build_cpg_cached",
            lambda *a, **k: JoernCPG(path=graph, target=tmp_path))
        queries = []

        def refused(*args, **kwargs):
            queries.append(args)
            raise error("query refused", setup_category=category)

        monkeypatch.setattr(runner, "run_query", refused)
        if category == "X":
            assert drain() == {"kept": 1}
            assert jb.load_presweep_status(out_dir)["reason"] == "launch_failed"
            assert not (out_dir / jb.PRESWEEP_FLOWS_CACHE_RELPATH).exists()
        else:
            with pytest.raises(error, match="query refused"):
                drain()
            assert jb.load_presweep_status(out_dir) is None
        assert queries

    @pytest.mark.parametrize("completed", [True, False])
    def test_only_a_full_sweep_clears_an_earlier_loss(
        self, tmp_path, monkeypatch, completed,
    ):
        import core.audit.sweep as sweep_mod

        out_dir, _, _, drain, _ = self._run(tmp_path, monkeypatch, "X")
        drain()
        assert jb.load_presweep_status(out_dir) is not None

        def later_segment(*args, status_out, **kwargs):
            if completed:
                status_out["completed"] = True
            return {}

        monkeypatch.setattr(sweep_mod, "run_joern_pre_sweep", later_segment)
        drain()
        assert (jb.load_presweep_status(out_dir) is None) is completed

    @pytest.mark.parametrize("category", [None, "M", "!"])
    def test_failed_isolation_still_stops_the_run(
        self, tmp_path, monkeypatch, category,
    ):
        out_dir, _, server_step, drain, error = self._run(
            tmp_path, monkeypatch, category)
        with pytest.raises(error, match="refused here"):
            server_step()
        with pytest.raises(error, match="refused here"):
            drain()
        assert jb.load_presweep_status(out_dir) is None


class TestServerCpgExclusionWiring:
    def test_ensure_cpg_loaded_forwards_exclusions(
        self, tmp_path, monkeypatch,
    ):
        import packages.joern.runner as runner

        captured: dict = {}

        def fake_build_cached(target, cache_dir, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(
                exists=lambda: True, path=Path(tmp_path) / "cpg.bin",
            )

        monkeypatch.setattr(runner, "build_cpg_cached", fake_build_cached)
        srv = SimpleNamespace(
            _cpg_loaded=False,
            # Truthful-success stub: import_cpg has a checked boolean
            # contract (None reads as a handled import failure).
            import_cpg=lambda path, timeout=0: True,
        )
        assert jb._ensure_cpg_loaded(
            srv, tmp_path, None, exclude_dirs=("/declared/run-dir",),
        ) is True
        assert captured.get("exclude_dirs") == ("/declared/run-dir",)
