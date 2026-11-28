"""Run-scoped Joern client reuse.

``GraphClient.ensure_graph`` must skip the lease churn (worker
admission + graph import) when the requested graph is the one already
bound and the lease is live — and must delegate to ``bind_graph`` in
every other case (unbound, different graph, dead lease).

``joern_session(server=...)`` (borrowed mode) must bind through
``ensure_graph`` and leave the caller's lease OPEN on exit; the owned
path must keep stopping its own client.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import packages.joern as joern_pkg
from packages.joern.client import GraphClient
from packages.joern.models import JoernCPG
from packages.joern.tunables import JoernTunables


def _cpg(tmp_path: Path, name: str = "cpg.bin") -> JoernCPG:
    path = tmp_path / name
    path.write_bytes(b"graph")
    return JoernCPG(path=path, target=tmp_path)


def _client() -> GraphClient:
    return GraphClient(tunables=JoernTunables(heap_mb=64), heap_mb=64)


class TestEnsureGraph:

    def test_same_live_graph_skips_rebind(self, tmp_path, monkeypatch):
        cpg = _cpg(tmp_path)
        worker = _client()
        worker._cpg_loaded = True
        worker._cpg_path = cpg.path.resolve()
        monkeypatch.setattr(GraphClient, "is_alive", lambda self: True)

        def _no_rebind(*args, **kwargs):
            raise AssertionError("same-graph rebind must be skipped")

        monkeypatch.setattr(GraphClient, "bind_graph", _no_rebind)
        assert worker.ensure_graph(cpg) is True

    @pytest.mark.parametrize("case", ["unbound", "dead-lease", "other-graph"])
    def test_delegates_to_bind_graph_otherwise(self, tmp_path, monkeypatch,
                                               case):
        cpg = _cpg(tmp_path)
        worker = _client()
        alive = True
        if case == "unbound":
            pass  # fresh client: _cpg_loaded is False
        elif case == "dead-lease":
            worker._cpg_loaded = True
            worker._cpg_path = cpg.path.resolve()
            alive = False
        else:  # other-graph: live lease on a DIFFERENT graph
            worker._cpg_loaded = True
            worker._cpg_path = (tmp_path / "other.bin").resolve()
        monkeypatch.setattr(GraphClient, "is_alive",
                            lambda self: alive)
        calls: list[dict] = []
        monkeypatch.setattr(
            GraphClient, "bind_graph",
            lambda self, graph, *, timeout=None: calls.append(
                {"graph": graph, "timeout": timeout}) or True)
        assert worker.ensure_graph(cpg, timeout=77) is True
        assert len(calls) == 1
        assert calls[0]["graph"] is cpg
        assert calls[0]["timeout"] == 77

    def test_bind_failure_propagates(self, tmp_path, monkeypatch):
        cpg = _cpg(tmp_path)
        worker = _client()
        monkeypatch.setattr(GraphClient, "bind_graph",
                            lambda self, graph, *, timeout=None: False)
        assert worker.ensure_graph(cpg) is False


class TestBorrowedSession:

    def _run(self, tmp_path, monkeypatch, *, server, ensure_ok=True,
             tunables=None):
        """Drive joern_session to the bind step with build stubbed out."""
        cpg = _cpg(tmp_path)
        monkeypatch.setattr(joern_pkg, "is_available", lambda: True)
        monkeypatch.setattr(joern_pkg, "build_cpg_cached",
                            lambda *args, **kwargs: cpg)
        binds: list[dict] = []
        stops: list[GraphClient] = []
        monkeypatch.setattr(
            GraphClient, "ensure_graph",
            lambda self, graph, *, timeout=None: binds.append(
                {"client": self, "graph": graph, "timeout": timeout})
            or ensure_ok)
        monkeypatch.setattr(GraphClient, "stop",
                            lambda self: stops.append(self))
        yielded: list = []
        with joern_pkg.joern_session(
            tmp_path, cache_dir=tmp_path,
            tunables=tunables or JoernTunables(heap_mb=64),
            register_reach_audit=False, server=server,
        ) as srv:
            yielded.append(srv)
        return yielded[0], binds, stops

    def test_borrowed_server_is_reused_and_left_open(self, tmp_path,
                                                     monkeypatch):
        shared = _client()
        srv, binds, stops = self._run(
            tmp_path, monkeypatch, server=shared,
            tunables=JoernTunables(heap_mb=64, import_timeout_s=123))
        assert srv is shared
        # Bound through ensure_graph (same-graph rebind skip) with the
        # session's import timeout.
        assert len(binds) == 1
        assert binds[0]["client"] is shared
        assert binds[0]["timeout"] == 123
        # The lease stays OPEN: the caller owns teardown.
        assert stops == []

    def test_borrowed_bind_failure_yields_none_without_stop(self, tmp_path,
                                                            monkeypatch):
        shared = _client()
        srv, _binds, stops = self._run(tmp_path, monkeypatch, server=shared,
                                       ensure_ok=False)
        assert srv is None
        # Even on a failed bind the borrowed client is not torn down —
        # a later phase may still bind it successfully.
        assert stops == []

    def test_owned_session_still_stops_its_client(self, tmp_path,
                                                  monkeypatch):
        srv, binds, stops = self._run(tmp_path, monkeypatch, server=None)
        assert srv is not None
        assert len(binds) == 1
        # Owned path: the session created the client, so it stops it.
        assert stops == [srv]
