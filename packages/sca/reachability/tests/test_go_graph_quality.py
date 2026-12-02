"""Lost graph owners cannot prove that a private host is dead."""
from __future__ import annotations

import pytest

from core.analysis.reachability import CallersResult, ClosureResult, InternalFunction, callers_of
from core.inventory import build_inventory
from core.inventory.extractors import _ts_parser_for
from core.testing.reachability_state import isolated_reachability_caches
from packages.sca.reachability import _host_reachability as hosts


@pytest.fixture(autouse=True)
def owned_indexes():
    with isolated_reachability_caches():
        yield


def test_unrepresented_caller_file_prevents_dead_host(monkeypatch):
    observed = []

    def lookup(*args, **kwargs):
        observed.append('one-hop')
        return CallersResult(unresolved_files=('lost.go',))

    monkeypatch.setattr(hosts, 'callers_of', lookup)
    monkeypatch.setattr(hosts, 'reverse_closure', lambda *args, **kwargs: observed.append('reverse'))
    assert not hosts.is_host_dead({}, InternalFunction('owned.go', '_host', 2))
    assert observed == ['one-hop']


@pytest.mark.parametrize('closure', [
    pytest.param(lambda: ClosureResult(unresolved_files=('lost.go',)), id='lost-source'),
    pytest.param(lambda: ClosureResult(truncated=True), id='depth-cap'),
])
def test_incomplete_reverse_graph_cannot_establish_dead_host(monkeypatch, closure):
    observed = []
    monkeypatch.setattr(hosts, 'callers_of', lambda *args, **kwargs: CallersResult())

    def reverse(*args, **kwargs):
        observed.append('reverse')
        return closure()

    monkeypatch.setattr(hosts, 'reverse_closure', reverse)
    assert not hosts.is_host_dead({}, InternalFunction('owned.go', '_host', 2))
    assert observed == ['reverse']


def test_clean_empty_graph_retains_dead_host_control(monkeypatch):
    monkeypatch.setattr(hosts, 'callers_of', lambda *args, **kwargs: CallersResult())
    monkeypatch.setattr(hosts, 'reverse_closure', lambda *args, **kwargs: ClosureResult())
    assert hosts.is_host_dead({}, InternalFunction('owned.py', '_host', 2))


def test_real_go_recovered_owner_is_unknown_without_fabricated_callers(tmp_path):
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar required')
    target = tmp_path / 'target'
    target.mkdir()
    (target / 'owned.go').write_text('package owned\nfunc _host() {}\nfunc ͺCaller() { _host() }\n')
    inventory = build_inventory(str(target), str(tmp_path / 'inventory'), parallel=False)
    host = InternalFunction('owned.go', '_host', 2)
    result = callers_of(inventory, host)
    assert not result.all_callers
    assert result.unresolved_files == ('owned.go',)
    assert not hosts.is_host_dead(inventory, host)
