"""After a sandboxed tool ran, spending is still recorded and work goes on.

The real client reserves and settles two model calls with a scripted transport.
Settling signs the spend floor; when that was refused, the client allowed no
further call and the audit ended as if its budget were spent.
"""

import sys
import threading
import time

import pytest

import core.sandbox
from core.audit import resume
from core.audit.record import load_verified_audit_log
from core.audit.tests.test_attempt_resume import _make
from core.audit.tests.test_attempt_resume import setup_run as setup_run  # noqa: F401 — fixture
from core.security import mac_key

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


@pytest.mark.fresh_process
def test_a_call_that_settles_beside_a_live_tool_is_recorded(setup_run, tmp_path):  # noqa: F811
    folder = tmp_path / "tool"
    folder.mkdir()
    (tmp_path / "private" / "raptor").mkdir(mode=0o700, parents=True, exist_ok=True)
    resume.persist_spend_floor(setup_run, 0.0, segment=1)
    client = _make(setup_run)
    ended = []

    def tool():
        core.sandbox.run(["/bin/sleep", "3"], target=str(folder), output=str(folder),
                         block_network=True, restrict_reads=True)
        ended.append(True)
    thread = threading.Thread(target=tool)

    def answer(_request):  # The tool starts while the model is answering.
        thread.start()
        while mac_key._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
        assert not ended
    client._captured_wire["handler"] = answer
    client.generate("captured beside", call_class="review")
    client._captured_wire["handler"] = None
    thread.join(60)
    assert ended and client._attempt_recovery_gap is None
    client.generate("captured later", call_class="review")
    stages = [row.get("stage") for row in load_verified_audit_log(setup_run)]
    assert stages == ["start", "admitted", "reported", "admitted", "reported"]
    assert resume.spend_floor_trusted(setup_run)


@pytest.mark.fresh_process
def test_a_row_is_signed_at_once_beside_a_server_that_stays_up(setup_run, tmp_path):  # noqa: F811
    from core.coverage import journal_mac
    from core.sandbox.host import SandboxHost
    folder = tmp_path / "tool"
    folder.mkdir()
    (tmp_path / "private" / "raptor").mkdir(mode=0o700, parents=True, exist_ok=True)
    binding = journal_mac.audit_log_run_binding(setup_run)
    assert journal_mac.mint_audit_log_row({"action": "check"}, binding)
    host = SandboxHost.start(target=folder)
    try:
        begun = time.monotonic()
        assert journal_mac.mint_audit_log_row({"action": "check"}, binding)
        assert time.monotonic() - begun < 3 and mac_key._NORMAL_DENIAL_ACTIVE is not None
    finally:
        host.close()


@pytest.mark.fresh_process
def test_a_tool_may_start_within_an_accounting_step(setup_run, tmp_path, monkeypatch):  # noqa: F811
    """A tool starts after the row is signed, and before the floor is."""
    from core.audit import attempt_reservations
    folder = tmp_path / "tool"
    folder.mkdir()
    (tmp_path / "private" / "raptor").mkdir(mode=0o700, parents=True, exist_ok=True)
    resume.persist_spend_floor(setup_run, 0.0, segment=1)
    store = attempt_reservations.AttemptReservations(setup_run, resume=False)
    append, threads, beside = attempt_reservations._append_jsonl_bytes, [], []

    def then_a_tool_starts(*args, **kwargs):
        append(*args, **kwargs)
        thread = threading.Thread(target=lambda: core.sandbox.run(
            ["/bin/sleep", "1"], target=str(folder), output=str(folder),
            block_network=True, restrict_reads=True))
        thread.start()
        threads.append(thread)
        until = time.monotonic() + 3
        while mac_key._NORMAL_DENIAL_ACTIVE is None and time.monotonic() < until:
            time.sleep(0.01)
        beside.append(mac_key._NORMAL_DENIAL_ACTIVE is not None)
    monkeypatch.setattr(attempt_reservations, "_append_jsonl_bytes", then_a_tool_starts)
    assert store.admit({"attempt_id": "a", "call_id": "c", "work_id": "w", "call_class": "review",
                        "provider": "openai", "model": "gpt-4o", "reservation_usd": 0.01,
                        "reservation_tokens": 10, "reservation_kind": "prepared"})
    assert store.finish("a", cost_usd=0.002, tokens_in=1, tokens_out=1, outcome_event="call")
    for thread in threads:
        thread.join(60)
    assert beside == [True, True] and store.gap is None
    assert resume.spend_floor_usd(setup_run) == 0.002 and resume.spend_floor_trusted(setup_run)
