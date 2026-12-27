"""After a sandboxed tool ran, spending is still recorded and work goes on.

The real client reserves and settles two model calls with a scripted transport.
Settling signs the spend floor; when that was refused, the client allowed no
further call and the audit ended as if its budget were spent.
"""

import sys

import pytest

import core.sandbox
from core.audit import resume
from core.audit.record import load_verified_audit_log
from core.audit.tests.test_attempt_resume import _make
from core.audit.tests.test_attempt_resume import setup_run as setup_run  # noqa: F401 — fixture

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")


@pytest.mark.fresh_process  # A launch lasts for the life of its process.
def test_a_further_call_is_allowed_after_a_launch(setup_run, tmp_path):  # noqa: F811
    folder = tmp_path / "tool"
    folder.mkdir()

    def tool():
        return core.sandbox.run(
            ["/bin/echo", "ran"], target=str(folder), output=str(folder),
            block_network=True, restrict_reads=True, capture_output=True, text=True).stdout

    (tmp_path / "private" / "raptor").mkdir(mode=0o700, parents=True, exist_ok=True)
    resume.persist_spend_floor(setup_run, 0.0, segment=1)  # The audit does this first.
    client = _make(setup_run)
    floors = []
    for number in (1, 2):
        assert tool() == "ran\n"
        client.generate(f"captured {number}", call_class="review")
        assert client._attempt_recovery_gap is None
        assert resume.spend_floor_trusted(setup_run)
        floors.append(resume.spend_floor_usd(setup_run))
    assert len(client._captured_wire["requests"]) == 2
    assert 0 < floors[0] < floors[1]
    stages = [row.get("stage") for row in load_verified_audit_log(setup_run)]
    assert stages == ["start", "admitted", "reported", "admitted", "reported"]
