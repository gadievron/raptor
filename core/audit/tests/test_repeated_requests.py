"""A follow-up request that the model states twice is no lost request."""
from dataclasses import replace

import pytest

from core.audit.gaps import _reuse_ineligibility
from core.audit.knowledge_requests import _record_request_rejections
from core.audit.source_review_only import limited
from core.audit.tests.test_left_out_functions import _row

_ASKED = {"subject": "inspect_value", "resolution": "identifier", "context": "What it returns.",
          "priority": "normal"}


@pytest.mark.parametrize("requests, lost", [
    ([_ASKED, _ASKED], []),
    ([_ASKED, {**_ASKED, "priority": "critical"}], ["duplicate_request_priority"]),
    ([_ASKED, _ASKED, {**_ASKED, "subject": "why?"}], ["study_requires_subject_not_question"]),
    ([{**_ASKED, "subject": "why?"}] * 2, ["study_requires_subject_not_question"] * 2),
    ([_ASKED] * 20, ["request_limit"]),
])
def test_only_a_full_repeat_of_an_accepted_request_is_no_loss(requests, lost):
    result = {"status": "clean", "body": "Checked.", "reading_list": requests}
    _record_request_rejections({"file": "a.py", "function": "f", "line_start": 1, "line_end": 2}, result)
    entry = replace(_row("f", model="m", body="Checked."), review_claims=result.get("review_claims"))
    reason = _reuse_ineligibility(entry, "a.py:f", current_strategies_fn=lambda *_: [], current_model="m")
    assert [row["reason"] for row in result.get("knowledge_request_loss", {}).get("rejected", [])] == lost
    assert limited(result) is bool(lost)
    assert (reason == "knowledge_request_loss") is bool(lost)
