"""Which unconfirmed review rows a resume may set aside, and which it refuses.

The first row and its commit file come from the real writer. The other rows
are copies for other functions, signed again with the dummy key of the test.
"""
import json
import os
import shlex
import shutil

import pytest

from core.audit import unfinished_reviews
from core.audit.attempt_reservations import AttemptReservations
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import (  # noqa: F401 -- autouse fixture
    closed_optional_metadata, invoke_actual_processor)
from core.audit import ordinary_primary_publication as publication
from core.audit.unfinished_reviews import UnfinishedReviewRefused, set_aside_unfinished_reviews
from core.coverage import journal, journal_mac, ordinary_commit
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

KEY = ordinary_commit.KEY


class Run:
    def __init__(self, out):
        self.out = out
        self.path = out / journal.JOURNAL_FILENAME
        self.folder = out / "ordinary-commits"
        self.first = json.loads(self.path.read_text())

    def rows(self):
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def file(self, row):
        return self.folder / f"{row['review_claims'][KEY]['commit_id']}.json"

    def add(self, number, *, confirmed=True, cost=0.0, **changes):
        """Append the signed review of another function."""
        row = json.loads(json.dumps(self.first))
        row["function"] = f"other_{number}"
        value = row["review_claims"][KEY]
        value.update(commit_id=f"{number:032x}", new_spend_usd=cost, **changes)
        value["occurrence"] = [row["file"], row["function"], row["line_start"]]
        self.sign(row)
        with self.path.open("a") as stream:
            stream.write(json.dumps(row) + "\n")
        if confirmed:
            self.confirm(row)
        return row

    def sign(self, row):
        row.pop("integrity", None)
        row["integrity"] = journal_mac.mint_row(row)

    def confirm(self, row):
        value = row["review_claims"][KEY]
        body = {"version": 1, "role": value["role"], "commit_id": value["commit_id"],
                "run_binding": value["run_binding"],
                "signed_row_sha256": ordinary_commit.signed_row_sha256(row),
                "descriptor_sha256": ordinary_commit.hashlib.sha256(
                    ordinary_commit._canonical(value)).hexdigest(),
                "linearization": "original-ordinary-g-cas-v1"}
        token = journal_mac.mint_ordinary_commit(body, value["run_binding"])
        self.file(row).write_bytes(ordinary_commit._canonical({**body, "integrity": token}))
        self.file(row).chmod(0o600)

    def state(self):
        return (self.path.read_bytes(),
                {name: (self.folder / name).read_bytes() for name in sorted(os.listdir(self.folder))},
                sorted(item.name for item in self.out.glob("review-journal*")))


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    """One real review. It only counts in its own folder and with its own key."""
    return tmp_path_factory.mktemp("recorded")


@pytest.fixture
def run(sdk_clients, recorded):  # noqa: F811
    out, kept, keys = (recorded / name for name in ("run", "kept", "keys"))
    data_home = os.environ["XDG_DATA_HOME"]  # A new folder for each test.
    if kept.exists():
        for item in out.iterdir():
            shutil.rmtree(item) if item.is_dir() and not item.is_symlink() else item.unlink()
        shutil.copytree(kept, out, dirs_exist_ok=True)
        shutil.copytree(keys, data_home, dirs_exist_ok=True)
    else:
        with original_native_case(sdk_clients, recorded, token_cap=30000) as (
                runtime, config, _ctx, bundle):
            with publication._original_ordinary_g_candidate(config, runtime):
                outcome, *_ = invoke_actual_processor(runtime, config, bundle)
                assert outcome.status == "clean"
        assert config.out_dir == out
        shutil.copytree(out, kept)
        shutil.copytree(data_home, keys)
    value = Run(out)
    assert journal.load_entries_checked(out, fresh=True).complete
    return value


def functions(run):
    return [entry.function for entry in journal.require_complete_entries(run.out)]


def refused(run, reason, *, workers=1):
    before = run.state()
    with pytest.raises(UnfinishedReviewRefused, match=reason):
        set_aside_unfinished_reviews(run.out, workers=workers)
    assert run.state() == before
    with pytest.raises(journal.JournalIncomplete):
        journal.require_complete_entries(run.out)


def test_nothing_happens_to_a_confirmed_journal(run):
    run.add(1)
    before = run.state()
    assert set_aside_unfinished_reviews(run.out, workers=1).reviews == ()
    assert run.state() == before


@pytest.mark.parametrize("leftover", ["nothing", "empty", "half"])
def test_the_last_review_without_its_file_is_set_aside(run, leftover):
    run.add(1)
    last = run.add(2)
    whole = run.file(last).read_bytes()
    name = run.file(last).name
    run.file(last).unlink()
    if leftover != "nothing":  # A stop while the temporary file was being written.
        (run.folder / f".atomic-{name}.1.2.abcd.tmp").write_bytes(whole[:len(whole) // 2 if leftover == "half" else 0])
    before = run.path.read_bytes()
    done = set_aside_unfinished_reviews(run.out, workers=1)
    assert done.reviews == ("unit.py:other_2",)
    assert functions(run) == ["caller", "other_1"]
    assert (run.out / done.archives[0]).read_bytes() == before
    assert run.path.read_bytes().splitlines() == before.splitlines()[:2]
    assert set_aside_unfinished_reviews(run.out, workers=1).reviews == ()


def test_the_only_review_of_a_run_can_be_the_unfinished_one(run):
    shutil.rmtree(run.folder)  # The folder is made together with the first file.
    assert set_aside_unfinished_reviews(run.out, workers=1).reviews == ("unit.py:caller",)
    assert functions(run) == []


def test_a_complete_file_that_kept_its_temporary_name_confirms_the_review(run):
    last = run.add(1)
    os.link(run.file(last), run.folder / f".atomic-{run.file(last).name}.1.2.abcd.tmp")
    with pytest.raises(journal.JournalIncomplete):
        journal.require_complete_entries(run.out)
    assert set_aside_unfinished_reviews(run.out, workers=1).reviews == ()
    assert functions(run) == ["caller", "other_1"]
    assert sorted(os.listdir(run.folder)) == sorted(run.file(row).name for row in run.rows())


def test_a_second_name_does_not_make_a_wrong_file_right(run):
    last = run.add(1)
    run.file(last).write_bytes(run.file(run.first).read_bytes())
    os.link(run.file(last), run.folder / f".atomic-{run.file(last).name}.1.2.abcd.tmp")
    with pytest.raises(UnfinishedReviewRefused, match="does not confirm"):
        set_aside_unfinished_reviews(run.out, workers=1)


def test_a_foreign_second_name_is_not_removed(run):
    last = run.add(1)
    os.link(run.file(last), run.out / "elsewhere.json")
    refused(run, "does not confirm")
    assert (run.out / "elsewhere.json").exists()


def test_two_stops_in_a_row_keep_both_archives(run):
    archives = []
    for number in (1, 2):
        run.add(number, confirmed=False)
        archives += set_aside_unfinished_reviews(run.out, workers=1).archives
    assert len(set(archives)) == 2 and all((run.out / name).exists() for name in archives)
    assert functions(run) == ["caller"]


def test_several_workers_leave_at_most_one_review_each(run):
    for number in range(1, 5):
        run.add(number, confirmed=number == 3)
    refused(run, "3 reviews are not confirmed, but only 2", workers=2)
    done = set_aside_unfinished_reviews(run.out, workers=4)
    assert done.reviews == ("unit.py:other_1", "unit.py:other_2", "unit.py:other_4")
    assert functions(run) == ["caller", "other_3"]


@pytest.mark.parametrize("workers, later", [(1, 1), (4, 4)])
def test_an_older_review_without_its_file_is_refused_but_has_a_way_on(run, workers, later):
    run.file(run.first).unlink()
    for number in range(1, later + 1):
        run.add(number)
    refused(run, "not in progress when the audit stopped", workers=workers)
    # The operator's explicit command keeps every confirmed review.
    assert set_aside_unfinished_reviews(run.out, workers=None).reviews == ("unit.py:caller",)
    assert functions(run) == [f"other_{number}" for number in range(1, later + 1)]


def test_reviews_of_the_other_workers_may_follow(run):
    run.file(run.first).unlink()
    for number in range(1, 4):
        run.add(number)
    assert set_aside_unfinished_reviews(run.out, workers=4).reviews == ("unit.py:caller",)


@pytest.mark.parametrize("workers", [1, None])
@pytest.mark.parametrize("attack, reason", [
    ("empty file", "does not confirm"), ("changed file", "does not confirm"),
    ("file of another review", "does not confirm"), ("dangling link", "does not confirm"),
    ("folder is a link", "does not confirm"),
    ("folder is a link to an empty one", "does not confirm"), ("no permission", "cannot be read"),
    ("changed row", "no valid signature"), ("unsigned row", "no valid signature"),
    ("other run", "another run"), ("unrecorded cost", "do not cover the cost"),
    ("no cost records", "do not cover the cost"), ("changed cost record", "do not cover the cost"),
    ("missing cost record", "do not cover the cost"),
])
def test_every_other_state_stays_refused(run, attack, reason, workers):
    cost = 0.5 if attack == "unrecorded cost" else 0.0
    last = run.add(1, confirmed=False, cost=cost,
                   **({"run_binding": "/somewhere/else"} if attack == "other run" else {}))
    path = run.file(last)
    if attack == "empty file":
        path.touch(0o600)
    elif attack == "changed file":
        run.confirm(last)
        path.write_text(path.read_text().replace('"version":1', '"version":2'))
    elif attack == "file of another review":
        path.write_bytes(run.file(run.first).read_bytes())
    elif attack == "dangling link":
        path.symlink_to(run.out / "nothing")
    elif attack == "folder is a link":
        run.folder.rename(run.out / "moved")
        run.folder.symlink_to(run.out / "moved")
    elif attack == "folder is a link to an empty one":
        run.folder.rename(run.out / "moved")
        (run.out / "empty").mkdir(mode=0o700)
        run.folder.symlink_to(run.out / "empty")
    elif attack == "no permission":
        run.folder.chmod(0o600)
    elif attack in ("changed row", "unsigned row"):
        rows = run.rows()
        rows[-1]["verdict" if attack == "changed row" else "integrity"] = "dormant" if attack == "changed row" else None
        run.path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    elif attack == "changed cost record":  # The unchanged ones still hold the whole cost.
        log = run.out / ".audit-log.jsonl"
        call = next(line for line in log.read_text().splitlines() if '"llm_attempt_accounting"' in line)
        with log.open("a") as stream:
            stream.write(json.dumps({**json.loads(call), "changed": 1}) + "\n")
    elif attack == "missing cost record":  # The records before it hold the whole cost.
        store = AttemptReservations(run.out, resume=True)
        assert store.gap is None and store.admit({
            "attempt_id": "later", "call_id": "c", "work_id": "w", "call_class": "review", "provider": "p",
            "model": "m", "reservation_usd": 0.1, "reservation_tokens": 10, "beneficiaries": []})
        assert store.finish("later", cost_usd=0.0)
        log = run.out / ".audit-log.jsonl"
        lines = log.read_text().splitlines(keepends=True)
        assert '"admitted"' in lines[-2] and "later" in lines[-2]
        log.write_text("".join([*lines[:-2], lines[-1]]))
    elif attack == "no cost records":
        (run.out / ".audit-log.jsonl").unlink()
    before = run.path.read_bytes()
    try:
        with pytest.raises(UnfinishedReviewRefused, match=reason):
            set_aside_unfinished_reviews(run.out, workers=workers)
    finally:
        if attack == "no permission":
            run.folder.chmod(0o700)
    assert run.path.read_bytes() == before and not list(run.out.glob("*.pre-resume*"))


def test_a_review_that_builds_on_an_unconfirmed_one_is_refused(run):
    parent = run.add(1)
    child = run.add(2, confirmed=False, predecessor_commit={
        "descriptor": parent["review_claims"][KEY],
        "row_sha256": ordinary_commit.signed_row_sha256(parent)})
    run.file(parent).unlink()
    assert not run.file(child).exists()
    refused(run, "builds on", workers=4)


def test_a_failed_exchange_of_the_journal_changes_nothing(run, monkeypatch):
    run.add(1, confirmed=False)
    before = run.path.read_bytes()

    def fail(*_args, **_kwargs):
        raise OSError("no space")
    with monkeypatch.context() as patch:
        patch.setattr("core.atomic_fs.write_bytes_atomically", fail)
        with pytest.raises(OSError, match="no space"):
            set_aside_unfinished_reviews(run.out, workers=1)
    assert run.path.read_bytes() == before
    assert set_aside_unfinished_reviews(run.out, workers=1).reviews == ("unit.py:other_1",)


@pytest.mark.parametrize("kind", ["link", "pipe"])
def test_a_journal_replaced_after_the_check_is_not_opened(run, monkeypatch, kind):
    run.file(run.add(1)).unlink()
    moved = run.out / "moved.jsonl"

    def replace(_root):
        run.path.rename(moved)
        if kind == "link":
            run.path.symlink_to(moved)
        else:
            os.mkfifo(run.path)

    monkeypatch.setattr(unfinished_reviews.compact, "refuse_live_run", replace)
    before = run.path.read_bytes()
    with pytest.raises(UnfinishedReviewRefused, match="cannot be read as a regular file"):
        set_aside_unfinished_reviews(run.out, workers=1)
    assert moved.read_bytes() == before
    assert not list(run.out.glob("*.pre-resume*"))


def test_a_live_run_is_left_alone(run, monkeypatch):
    from core.coverage.journal_compact import CompactRefused
    run.add(1, confirmed=False)

    def alive(_out):
        raise CompactRefused("still in flight")
    monkeypatch.setattr(unfinished_reviews.compact, "refuse_live_run", alive)
    before = run.state()
    with pytest.raises(CompactRefused):
        set_aside_unfinished_reviews(run.out, workers=1)
    assert run.state() == before


def _main(monkeypatch, command):
    """Run one printed command line, copied as it is."""
    from core.audit.tests.test_finalize_interrupt_lifecycle import _load_cli
    words = shlex.split(command)
    assert words[0] == "libexec/raptor-audit"
    monkeypatch.setattr("sys.argv", words)
    return _load_cli().main()


def _commands(text):
    return [line.strip() for line in text.splitlines() if line.startswith("  libexec/raptor-audit")]


def test_the_printed_commands_help_when_they_are_copied(run, monkeypatch, capsys):
    from core.audit.tests.test_finalize_interrupt_lifecycle import _load_cli
    run.file(run.first).unlink()
    run.add(1)
    resume = f"libexec/raptor-audit resume {shlex.quote(str(run.out))}"
    cli = _load_cli()
    assert cli._set_aside_unfinished_reviews(run.out, workers=1) is False
    first, second = _commands(capsys.readouterr().err)
    assert second == resume and "--set-aside-unconfirmed" in first
    with pytest.raises(journal.JournalIncomplete) as caught:
        journal.require_complete_entries(run.out)
    assert _commands(str(caught.value)) == [first] and "--slim-clean" not in str(caught.value)
    # Plain compaction does not help, and says what does.
    assert _main(monkeypatch, f"libexec/raptor-audit journal compact {run.out}") == 0
    assert _commands(capsys.readouterr().out) == [first]
    assert _main(monkeypatch, first) == 0
    assert _commands(capsys.readouterr().out) == [resume]
    assert functions(run) == ["other_1"]
    assert cli._set_aside_unfinished_reviews(run.out, workers=1) is True


@pytest.mark.parametrize("later", [0, 1])
def test_no_command_is_offered_when_none_helps(run, capsys, later):
    from core.audit.tests.test_finalize_interrupt_lifecycle import _load_cli
    run.add(1, confirmed=False, cost=0.5)  # No record of a model call holds this cost.
    if later:
        run.add(2)
    assert _load_cli()._set_aside_unfinished_reviews(run.out, workers=1) is False
    said = capsys.readouterr().err
    assert "do not cover the cost" in said and "No command changes this" in said and not _commands(said)


def test_a_folder_name_with_a_space_stays_one_argument():
    assert shlex.split(journal.set_aside_command("/runs/my audit"))[-1] == "/runs/my audit"


@pytest.mark.parametrize("reason, compaction", [
    ("ordinary_accounting_incomplete", False), ("ordinary_commit_pending;ordinary_accounting_incomplete", False),
    ("retained-entry budget", True), (None, True)])
def test_compaction_is_only_named_where_it_can_help(reason, compaction):
    remedy = journal._incomplete_remedy("/run", reason)
    assert ("--slim-clean" in remedy) is compaction and "--set-aside-unconfirmed" not in remedy
