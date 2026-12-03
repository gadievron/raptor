"""Actual owned finding -> G2 demotion -> original final resolver, no provider.

This is a regression proposal, not a diagnosed production fix. The passive
trace records original boolean returns without invoking validators again.
"""

import pytest
import json
import sys

from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as g
from core.audit import ordinary_primary_native as native
from core.audit import ordinary_generation_transition as generation
from core.audit import primary_review_input as primary
from .test_original_source_claim_ACK import _run, owned_shutdown  # noqa: F401
from .test_ordinary_primary_durable_G import actual_row, closed_optional_metadata  # noqa: F401
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients  # noqa: F401


@pytest.mark.slow
def test_actual_owned_G2_demoted_publication_survives_final_resolver(
        tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    endpoints = (g._native_pure, g._native_physical, g._processed_pure,
                 g._processed_physical, generation.postprocessing_current,
                 native._original_primary_outcome_identity_current,
                 primary.original_published_input_identity_current)
    codes = {fn.__code__: fn.__name__ for fn in endpoints}
    reachability_code = orch._apply_reachability_gate.__code__
    reachability = []
    demote_code = orch._demote_outcome.__code__
    rows = []
    return_count = 0
    demoted = []
    published = []
    previous = sys.getprofile()

    def observe(frame, event, value):
        nonlocal return_count
        if event == 'return':
            if frame.f_code in codes and type(value) is bool:
                return_count += 1
                rows.append({'code': codes[frame.f_code], 'line': frame.f_lineno, 'value': value})
                if len(rows) > 512:
                    del rows[0]
            elif frame.f_code is reachability_code:
                reachability.append((frame.f_locals['outcome'].status, value.status,
                                     bool(frame.f_locals['ctx'].get('callers'))))
            elif frame.f_code is demote_code:
                original = frame.f_locals['outcome']
                demoted.append((original.status, value.status, frame.f_locals['reason']))
        if previous is not None:
            previous(frame, event, value)

    try:
        sys.setprofile(observe)
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: published.append(value), finding_response=True)
    finally:
        sys.setprofile(previous)
        # Owned test output only. No provider text, URLs or authority state.
        (tmp_path / 'original-G2-currentness-returns.json').write_text(json.dumps({
            'rows': rows, 'total_boolean_returns': return_count, 'truncated': return_count > 512}))
    assert reachability == [('finding', 'finding', True)]
    assert demoted and demoted[0][0:2] == ('finding', 'suspicious')
    assert 'gate violation' in demoted[0][2]
    assert any('G2' in reason for _before, _after, reason in demoted)
    assert error is None, (type(error).__name__, str(error), rows)
    assert result is not None and len(published) == 1
    assert len(config.prepared_claim_pipeline._source_claim_publications) == 1
    served = actual_row(config)
    assert served.body == published[0].outcome.body
    assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
