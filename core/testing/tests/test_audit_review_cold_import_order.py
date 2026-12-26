"""Both public audit import orders finish the original cold seal."""
from pathlib import Path
import sys
import subprocess

import pytest

from core.testing.processes import run_in_process_group

ROOT = Path(__file__).resolve().parents[3]

SCRIPT = r"""
import importlib
import sys
from types import MappingProxyType
sys.path.insert(0, sys.argv[1])
first = sys.argv[2]
assert 'core.audit.orchestrator' not in sys.modules
assert 'core.audit.llm_review' not in sys.modules
importlib.import_module('core.audit.' + first)
orch = importlib.import_module('core.audit.orchestrator')
review = importlib.import_module('core.audit.llm_review')
scalar = importlib.import_module('core.audit.original_source_continuation')
assert review.OrchestratorConfig is orch.OrchestratorConfig
assert review.ReviewOutcome is orch.ReviewOutcome
assert review._ContentFilterError is orch._ContentFilterError
assert callable(review.make_review_fn)
seal = scalar.original_reference_seal()
assert type(seal) is MappingProxyType
assert seal['review_namespace'] is vars(review)
assert seal['review_code'] in review.make_review_fn.__code__.co_consts
assert scalar._reference_definition_current() is True
assert importlib.import_module('core.audit.' + first) is sys.modules['core.audit.' + first]
assert scalar.original_reference_seal() is seal
print('cold-import-ok')
"""


@pytest.mark.slow
@pytest.mark.parametrize('first', ['llm_review', 'orchestrator'])
def test_original_audit_factory_cold_import_orders(first):
    result = run_in_process_group(
        [sys.executable, '-I', '-c', SCRIPT, str(ROOT), first],
        timeout=30, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines() == ['cold-import-ok']
