"""Offline two-caller prompt transport; no prediction of model improvement."""
from dataclasses import dataclass

from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig


@dataclass
class Reply:
    result: dict
    raw: str = ''
    cost: float = 0.0
    model: str = 'offline-replay'
    tokens_used: int = 0


class Replay:
    def __init__(self):
        self.calls = []

    def generate_structured(self, prompt, schema, **kwargs):
        self.calls.append({'prompt': prompt, **kwargs})
        return Reply({'status': 'clean', 'body': 'Caller checks protect the observed use.',
                      'hypothesis': 'Return value conversion',
                      'verdict_rationale': 'The checking caller rejects unexpected results.',
                      'counter_hypothesis': 'The checking caller rejects unexpected results.',
                      'counter_direction': 'refutes_vulnerability'})


def context(incomplete=False):
    return {'file': 'api.c', 'function': 'operation', 'line_start': 1, 'line_end': 1,
            'source': 'unsigned long operation(unsigned long count) { return count; }',
            'caller_contract': {'function': 'operation', 'total_sites': 2,
                'enumeration': 'call-graph',
                'unresolved_graph_files': ['api.c'] if incomplete else [],
                'sites': [
                    {'file': 'api.c', 'caller': 'checked', 'line': 10,
                     'excerpt': 'if (operation(1) != expected) return failure;'},
                    {'file': 'api.c', 'caller': 'forwarded', 'line': 20,
                     'excerpt': 'return operation(count);'}]}}


def run_review(tmp_path, incomplete):
    target, out = tmp_path / 'target', tmp_path / 'out'
    target.mkdir(); out.mkdir()
    client = Replay()
    outcome = make_review_fn(client)(context(incomplete), OrchestratorConfig(target_path=target,out_dir=out))
    assert len(client.calls) == 1
    return outcome, client.calls[0]


def test_two_caller_semantics_survive_and_response_is_not_coerced(tmp_path):
    outcome, call = run_review(tmp_path, False)
    assert 'operation(1) != expected' in call['prompt']
    assert 'return operation(count)' in call['prompt']
    system = call['system_prompt']
    assert "protection only at that call site" in system
    assert "Do not generalize one caller's constant arguments" in system
    assert 'including wrappers that forward' in system
    assert outcome.status == 'clean'  # Prompt change must not rewrite a verdict.
    assert outcome.review_result['status'] == 'clean'


def test_incomplete_graph_and_indirect_coverage_stay_explicit(tmp_path):
    outcome, call = run_review(tmp_path, True)
    assert 'Graph extraction is incomplete' in call['prompt']
    assert 'not an exhaustive caller set' in call['prompt']
    assert 'Static enumeration misses indirect calls' in call['prompt']
    assert 'leaves an all-callers premise unverified' in call['system_prompt']
    assert outcome.status == 'clean'
