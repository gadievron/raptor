"""The launch mutex is taken after the journal's lock, never before it.

Every signature takes the launch mutex. Checkpoint writers sign while they hold
the journal's lock, so a writer that takes the mutex first can block another one
for ever. These tests run the original study flow, which signs at several call
sites, beside a second thread that compacts the same journal.
"""

import ast
import faulthandler
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

import core.sandbox
from core.audit import knowledge_resume_journal as journal
from core.audit import resume
from core.audit.tests import test_original_ordinary_shared_return as flow
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients  # noqa: F401
from core.security import mac_key

linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
AUDIT = Path(journal.__file__).parent


#: Real call sites of the study flow that sign beside the compacting thread.
SITES = {"OriginalJournal.compact", "OriginalJournal._append", "_append_response",
         "record_original_requests", "_OriginalSourcePreparation.__call__"}


class CheckedLock:
    """The journal's own lock; notes who takes it while holding the launch mutex."""

    def __init__(self, lock, wrong, users):
        self.lock, self.wrong, self.users = lock, wrong, users

    def __enter__(self):
        frames, frame = [], sys._getframe(1)
        while frame is not None and len(frames) < 12:
            frames.append(frame.f_code.co_qualname)
            frame = frame.f_back
        self.users.update(frames)
        if mac_key._NORMAL_DENIAL_LOCK._is_owned() and not self.lock._is_owned():
            self.wrong.append(frames)
        return self.lock.__enter__()

    def __exit__(self, *error):
        return self.lock.__exit__(*error)

    def _is_owned(self):
        return self.lock._is_owned()


@linux
@pytest.mark.fresh_process
@pytest.mark.wall_budget(90)  # The whole study flow, beside a thread that keeps compacting.
@pytest.mark.parametrize("tool", [False, True], ids=["no tool", "tool running"])
def test_writers_of_one_journal_do_not_block_each_other(sdk_clients, tmp_path, monkeypatch, tool):  # noqa: F811
    faulthandler.dump_traceback_later(400, exit=True)  # Two blocked threads never end.
    wrong, users, faults, tools = [], set(), [], []
    created, done = threading.Event(), threading.Event()
    controllers = []
    original = journal.OriginalJournal.__init__

    def start(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self._lock = CheckedLock(self._lock, wrong, users)
        controllers.append(self)

    monkeypatch.setattr(journal.OriginalJournal, "__init__", start)
    case = flow.original_native_case

    @contextmanager
    def set_up(*args, **kwargs):
        with case(*args, **kwargs) as value:  # Its start reads the journal once.
            resume.persist_spend_floor(Path(value[1].out_dir), 0.0, segment=1)  # The audit does this first.
            created.set()
            try:
                yield value
            finally:
                done.set()

    monkeypatch.setattr(flow, "original_native_case", set_up)
    folder = tmp_path / "tool"
    folder.mkdir()

    def compact():
        created.wait(100)
        rounds = 0
        try:
            while not done.is_set():
                if tool and rounds % 10 == 0:
                    thread = threading.Thread(target=lambda: core.sandbox.run(
                        ["/bin/sleep", "1"], target=str(folder), output=str(folder),
                        block_network=True, restrict_reads=True))
                    thread.start()
                    tools.append(thread)
                try:
                    controllers[0].compact(deadline_monotonic=time.monotonic() + 30, force=True)
                except ValueError as error:
                    if not done.is_set() and str(error) != "resume_original_writer_lifetime_changed":
                        raise
                rounds += 1
        except BaseException as error:  # Shown by the assertion below.
            faults.append(error)

    beside = threading.Thread(target=compact)
    beside.start()
    try:
        flow.test_actual_shared_sdk_return_settlement_and_all_beneficiary_lineage_floors(
            sdk_clients, tmp_path, monkeypatch, False, 2, False)
    finally:
        done.set()
        created.set()
        beside.join(60)
        for thread in tools:
            thread.join(60)
        faulthandler.cancel_dump_traceback_later()
    assert not beside.is_alive() and faults == []
    assert wrong == []
    assert SITES <= users, SITES - users
    assert bool(tools) is tool


def test_one_deadline_is_kept_over_several_waits():
    """Several rows may share a deadline; no wait for the mutex is counted."""
    owner = object.__new__(journal.OriginalJournal)
    owner._lock, owner._turns = threading.RLock(), threading.local()
    deadline = time.monotonic() + 1.0
    for _ in range(3):
        taken = threading.Event()

        def alone(taken=taken):  # As a launch that must run alone.
            with mac_key._NORMAL_DENIAL_LOCK:
                taken.set()
                time.sleep(1)
        thread = threading.Thread(target=alone)
        thread.start()
        taken.wait(10)
        with owner.write_turn(deadline) as adjusted:
            assert time.monotonic() < adjusted
            with owner.write_turn(adjusted) as nested:
                assert nested == adjusted
        thread.join(60)
    assert time.monotonic() > deadline + 1


def test_every_signed_checkpoint_row_is_written_in_a_write_turn():
    """No caller signs under the bare lock."""
    signed = set()
    for path in sorted(AUDIT.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "_append_anchor" not in text:
            continue  # Unparsing every other module takes most of the time.
        tree = ast.parse(text)

        def visit(node, name, turn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name, turn = node.name, False
            if isinstance(node, ast.With):
                turn = turn or any(".write_turn(" in ast.unparse(item) for item in node.items)
            if isinstance(node, ast.Call):
                called = ast.unparse(node.func)
                if called.split(".")[-1] == "_append_anchor":
                    signed.add((path.name, name, turn))
            for child in ast.iter_child_nodes(node):
                visit(child, name, turn)

        visit(tree, "", False)
    outside = {(file, name) for file, name, turn in signed if not turn}
    # Called by _append inside its turn; and a function that nothing calls.
    assert outside == {("knowledge_resume_journal.py", "_commit_frontier"),
                       ("knowledge_resume_journal.py", "_commit_archive_custody")}
    assert {name for file, name, turn in signed if turn} == {
        "compact", "__call__", "_append_response"}
