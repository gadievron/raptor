"""Exercise real summary fan-out with bounded in-flight admission capacity."""
import threading
import time
from types import SimpleNamespace

import pytest
from core.audit.llm_summaries import run_llm_summary_pass
from core.llm.client import LLMBudgetExceededError
from core.llm import concurrency


class CapacityClient:
    def __init__(self, recommended, capacity=None):
        self.recommended_max_workers = recommended
        self.capacity = capacity
        self.lock = threading.Lock()
        self.active = self.peak = self.calls = self.refusals = 0

    def generate(self, prompt, **kwargs):
        assert kwargs['call_class'] == 'summary'
        with self.lock:
            if self.capacity is not None and self.active >= self.capacity:
                self.refusals += 1
                raise LLMBudgetExceededError('in-flight admission capacity occupied')
            self.active += 1
            self.calls += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(0.02)
            return SimpleNamespace(content=(
                '{"preconditions":[{"parameter":"len","assumption":"must be nonnegative"}],'
                '"taint_flows":[],"callees":[],"callers":[],"error_paths":[],"state_transitions":[]}'
            ))
        finally:
            with self.lock:
                self.active -= 1


def _invoke_actual_pool(tmp_path, monkeypatch, client, workers):
    candidates = []
    for i in range(4):
        (tmp_path / f'f{i}.c').write_text(f'int fn{i}(int len) {{\n  return len;\n}}\n')
        candidates.append(dict(file=f'f{i}.c', name=f'fn{i}', line_start=1, line_end=3))
    observed = []
    original = concurrency.run_parallel
    def observe(items, fn, **kwargs):
        observed.append(kwargs['max_workers'])
        return original(items, fn, **kwargs)
    monkeypatch.setattr(concurrency, 'run_parallel', observe)
    config = SimpleNamespace(llm_budget_client=client, max_workers=workers)
    results = run_llm_summary_pass(candidates, tmp_path, config)
    assert client.calls == 4
    assert client.active == 0
    assert set(results) == {f'f{i}.c:fn{i}' for i in range(4)}
    return observed


def test_explicit_serial_summary_does_not_exhaust_inflight_capacity(tmp_path, monkeypatch):
    client = CapacityClient(recommended=8, capacity=1)
    observed = _invoke_actual_pool(tmp_path, monkeypatch, client, 1)
    assert observed == [1]
    assert client.peak == 1
    assert client.refusals == 0


@pytest.mark.parametrize('requested,recommended,expected', [(0, 3, 3), (2, 3, 2), (4, 2, 4)])
def test_summary_auto_and_explicit_override_keep_original_policy(
        tmp_path, monkeypatch, requested, recommended, expected):
    client = CapacityClient(recommended)
    observed = _invoke_actual_pool(tmp_path, monkeypatch, client, requested)
    assert observed == [expected]
    assert client.refusals == 0
