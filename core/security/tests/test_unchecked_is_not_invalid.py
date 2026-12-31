"""Signed data that could not be checked is reported as unchecked and kept.

The launch guard may refuse a key for now or for good, and a run may do without
a key it cannot protect. Nothing was checked then, so the data must be neither
accepted nor called planted, and a database must not be deleted. Altered and
unsigned data is treated as bad whenever a key is there to tell.

Each case runs in fresh interpreters with real sandboxed children, a private
data home and dummy keys; no sealed or failed state is reset.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

from core.sandbox.tests.capability import requires_mount

# Every case starts several real programs in a row.
pytestmark = [pytest.mark.wall_budget(30),
              pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")]

REPO = Path(__file__).resolve().parents[3]

_COMMON = '''
import json, logging, os, sys, tempfile, threading, time
from pathlib import Path
import core.sandbox
from core.inventory import checklist_mac
from core.llm.scorecard import integrity as scorecard_integrity, prefilter, scorecard as scorecards
from core.run import verdict_mac
from core.security import mac_key as mac, _normal_launch_retirement as retirement
from packages.codeql import cache_integrity, database_manager

ROOT = Path(os.environ["CASE_ROOT"])
said = []
class Log(logging.Handler):
    def emit(self, record):
        said.append(record.getMessage())
for module in (verdict_mac, database_manager, scorecards):
    getattr(module.logger, "logger", module.logger).addHandler(Log())

manager = database_manager.DatabaseManager(db_root=ROOT / "dbs", codeql_cli="/bin/true")
FINDING = ROOT / "finding.json"
SCORES = ROOT / "scores.json"
CLAIM = ROOT / "claim.json"

def score():
    """Use the scorecard for a decision, then try to add to it."""
    book, before = scorecards.ModelScorecard(SCORES), SCORES.read_bytes()
    trusted = attempt(lambda: book.should_short_circuit("c", "m"))
    added = attempt(lambda: book.record_event(
        "c", "m", scorecards.EventType.CHEAP_SHORT_CIRCUIT, "correct"))
    if added is not None:
        assert "Refused: " in added and "Refused: " in trusted, (trusted, added)
        trusted = None
    return {"trusted": trusted == scorecards.Policy.SHORT_CIRCUIT,
            "changed": SCORES.read_bytes() != before,
            "aside": len(list(ROOT.glob("scores.json.*unverified")))}

def gate():
    """What an analysis does with it: a refused key must not end the analysis."""
    book, about = scorecards.ModelScorecard(SCORES), dict(decision_class="c", model="m")
    skip = attempt(lambda: prefilter.prefilter_decision(
        book, cheap_says_fp=True, **about).short_circuit)
    added = attempt(lambda: prefilter.record_prefilter_outcome(
        book, cheap_says_fp=True, full_says_fp=True, **about))
    return [skip, added]

def claim():
    return checklist_mac.claim_provenance(*json.loads(CLAIM.read_text()))

def launch(*command):
    folder = tempfile.mkdtemp(dir=ROOT)
    return core.sandbox.run(list(command), target=folder, output=folder, block_network=True,
                            restrict_reads=True, capture_output=True, text=True).returncode

def attempt(work):
    try:
        return work()
    except BaseException as error:
        return f"{type(error).__name__}: {error}"

def look():
    """What the consumers make of the stored override and database."""
    said.clear()
    override = verdict_mac.verified_manual_override(json.loads(FINDING.read_text()))
    served = manager.load_metadata("slot", "python") is not None
    manager._evict_stale_canonical("slot", "python", 7)
    kept = manager.get_database_dir("slot", "python").exists()
    scores = score()
    text = " ".join(sorted(set(said)))  # One logger may pass on to the other.
    return {"override": override, "served": served, "kept": kept, "scores": scores,
            "gate": gate(), "claim": claim(),
            "unchecked": text.count("could not be checked"),
            "blamed": text.count("planted") + text.count("tampered")
                      + text.count("scorecard: " + str(SCORES) + " failed integrity")}

def report(**facts):
    print("CASE" + json.dumps(facts))
'''

_STORE = '''
    from datetime import datetime, timezone
    finding = {"id": "F1", "file": "a.c", "function": "f", "vuln_type": "x",
               "manual_override": True, "manual_override_reason": "seen"}
    assert verdict_mac.stamp_manual_override(finding)
    database = manager.get_database_dir("slot", "python")
    database.mkdir(parents=True)
    manager.save_metadata(database_manager.DatabaseMetadata(
        repo_hash="slot", repo_path="/r", language="python",
        created_at=datetime.now(timezone.utc).isoformat(), codeql_version="1",
        build_command="", build_system="no-build", file_count=1, success=True,
        duration_seconds=1.0, errors=[], database_path=str(database)))
    FINDING.write_text(json.dumps(finding))
    scorecards.ModelScorecard(SCORES).set_policy_override(
        "c", "m", "force_short_circuit")
    entry, item = {"path": "a.c", "sha256": "0"}, {"name": "f", "line_start": 1, "line_end": 2}
    item[checklist_mac.TOKEN_MAP_KEY] = {"audit": checklist_mac.mint_checked_claim(entry, item, "audit")}
    CLAIM.write_text(json.dumps([entry, item, "audit"]))
    os.utime(database, (1, 1))  # Past the grace period for a missing record.
    report(before=look())
'''

UNTOUCHED = {"trusted": False, "changed": False, "aside": 0}
# A refused scorecard key raises, so that the caller names the reason.
REFUSED = {"override": False, "served": False, "kept": True, "scores": UNTOUCHED,
           "gate": [False, None], "claim": "unchecked", "unchecked": 2, "blamed": 0}
SWITCHED_OFF = {**REFUSED, "unchecked": 3}
GOOD = {"override": True, "served": True, "kept": True, "unchecked": 0, "blamed": 0,
        "gate": [True, None], "claim": "verified",
        "scores": {"trusted": True, "changed": True, "aside": 0}}


@pytest.fixture(params=["config", "no-config"])
def fresh(request, tmp_path):
    for name in ("case", "data", "config"):
        (tmp_path / name).mkdir(mode=0o700)
    config = tmp_path / "config" / "models.json"
    if request.param == "config":
        config.write_text('{"models": []}')
        config.chmod(0o600)

    def run(body):
        done = subprocess.run(
            [sys.executable, "-c", _COMMON + textwrap.dedent(body)],
            env={**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
                 "RAPTOR_CONFIG": str(config), "XDG_DATA_HOME": str(tmp_path / "data"),
                 "CASE_ROOT": str(tmp_path / "case")},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
        lines = [line for line in done.stdout.splitlines() if line.startswith("CASE")]
        assert done.returncode == 0 and lines, done.stderr[-3000:]
        return json.loads(lines[-1][4:])

    assert run(_STORE) == {"before": GOOD}
    run.keys = tmp_path / "data" / "raptor"
    run.root = tmp_path / "case"
    return run


_REFUSED = {
    "beside-a-launch": '''
        thread = threading.Thread(target=lambda: launch("/bin/sleep", "4"))
        thread.start()
        while mac._NORMAL_DENIAL_ACTIVE is None: time.sleep(0.01)
        seen = look()
        thread.join()
    ''',
    "unknown-history-beside-a-launch": '''
        launch("/bin/true")
        retirement.note_non_native_execution()
        thread = threading.Thread(target=lambda: launch("/bin/sleep", "6"))
        thread.start()
        while mac._NORMAL_DENIAL_ACTIVE is None: time.sleep(0.01)
        seen = look()
        assert mac._NORMAL_DENIAL_ACTIVE is not None
        thread.join()
    ''',
    "after-an-unknown-history": '''
        launch("/bin/true")
        retirement.note_non_native_execution()
        seen = look()
    ''',
    "after-a-launch-of-another-thread": '''
        thread = threading.Thread(target=lambda: launch("/bin/true"))
        thread.start()
        thread.join()
        seen = look()
    ''',
}


@requires_mount
@pytest.mark.parametrize("case", _REFUSED)
def test_a_refused_key_blames_and_deletes_nothing(fresh, case):
    assert fresh(textwrap.dedent(_REFUSED[case]) + "\nreport(seen=seen)\n") == {"seen": REFUSED}
    # Nothing was lost: the next process can check both.
    assert fresh("report(seen=look())") == {"seen": GOOD}


@pytest.mark.parametrize("problem", ["second-name", "open-to-others"])
def test_a_key_the_run_does_without_blames_and_deletes_nothing(fresh, problem):
    keys = [fresh.keys / f"{name}-mac.key" for name in ("codeql-cache", "verdict", "scorecard")]
    claims = fresh.keys / "checklist-mac.key"  # No command can switch this one off.
    claims.chmod(0o644)
    for path in keys:
        if problem == "second-name":
            os.link(path, path.with_suffix(".other"))
        else:
            path.chmod(0o644)
    seen = fresh('''
        cache_integrity.prepare_for_run()  # As every scan does at its start.
        scorecard_integrity.prepare_for_run()
        from core.security._late_key import prepare_optional_key
        prepare_optional_key(verdict_mac._key_path(), verdict_mac._load_or_create_key,
                             verdict_mac._warn_once_suspect_key)
        report(seen=look(), later=attempt(lambda: launch("/bin/true")))
    ''')
    assert seen == {"seen": SWITCHED_OFF, "later": 0}
    for path in (*keys, claims):
        path.with_suffix(".other").unlink(missing_ok=True)
        path.chmod(0o600)
    assert fresh("report(seen=look())") == {"seen": GOOD}


def test_a_scorecard_key_lost_before_the_write_changes_nothing(fresh):
    seen = fresh('''
        path, before = scorecard_integrity._key_path(), SCORES.read_bytes()
        real = scorecards.ModelScorecard._maybe_auto_gc
        def lose(self, data):  # The content was checked, and is not written yet.
            path.chmod(0o644)
            real(self, data)
        scorecards.ModelScorecard._maybe_auto_gc = lose
        added = attempt(lambda: scorecards.ModelScorecard(SCORES).record_event(
            "c", "m", scorecards.EventType.CHEAP_SHORT_CIRCUIT, "correct"))
        report(added=added, changed=SCORES.read_bytes() != before,
               told=sum("updates are not saved" in line for line in set(said)))
    ''')
    assert seen == {"added": None, "changed": False, "told": 1}
    (fresh.keys / "scorecard-mac.key").chmod(0o600)
    assert fresh("report(seen=look())") == {"seen": GOOD}


_FOR_GOOD = {
    "beside-a-launch": """
        launch("/bin/true")
        retirement.note_non_native_execution()
        thread = threading.Thread(target=lambda: launch("/bin/sleep", "4"))
        thread.start()
        while mac._NORMAL_DENIAL_ACTIVE is None: time.sleep(0.01)
    """,
    "after-a-first-use-by-another-thread": """
        cache_integrity.prepare_for_run()
        checklist_mac.key_usable()  # Both in use, and refused all the same later.
        launch("/bin/true")
        thread = threading.Thread(target=lambda: attempt(verdict_mac._load_or_create_key))
        thread.start()
        thread.join()
        assert mac._NORMAL_DENIAL_FAILURE
    """,
}


@requires_mount
@pytest.mark.parametrize("case", _FOR_GOOD)
def test_finished_work_is_kept_when_its_key_is_refused_for_good(fresh, case):
    seen = fresh(textwrap.dedent(_FOR_GOOD[case]) + textwrap.dedent('''
        import dataclasses
        from core.inventory.coverage import update_coverage
        stored = json.loads((ROOT / "dbs/slot/python-metadata.json").read_text())
        fields = {field.name for field in dataclasses.fields(database_manager.DatabaseMetadata)}
        new = {name: value for name, value in stored.items() if name in fields}
        new.update(repo_hash="new", database_path=str(ROOT / "dbs/new/python-db"))
        saved = attempt(lambda: manager.save_metadata(database_manager.DatabaseMetadata.from_dict(new)))
        inventory = {"files": [{"path": "a.c", "sha256": "0", "items": [
            {"name": "f", "kind": "function", "line_start": 1, "line_end": 2}]}]}
        marked = attempt(lambda: update_coverage(
            inventory, [{"file": "a.c", "function": "f"}], "audit")["files"][0]["items"][0])
        thread.join()
        written = json.loads((ROOT / "dbs/new/python-metadata.json").read_text())
        report(saved=saved, success=written["success"], signed="integrity" in written,
               reviewed=marked["checked_by"], stamped=checklist_mac.TOKEN_MAP_KEY in marked)
    '''))
    assert seen == {"saved": None, "success": True, "signed": False,
                    "reviewed": ["audit"], "stamped": False}


def _spoil(root, how):
    path = root / "claim.json"
    entry, item, label = json.loads(path.read_text())
    if how == "altered":
        item["line_end"] = 9
    else:
        del item["checked_by_mac"]
    path.write_text(json.dumps([entry, item, label]))
    finding, metadata = root / "finding.json", root / "dbs" / "slot" / "python-metadata.json"
    for path, field, token in ((root / "scores.json", "last_gc_at", "integrity"),
                               (finding, "manual_override_reason", "manual_override_mac"),
                               (metadata, "build_system", "integrity")):
        data = json.loads(path.read_text())
        assert field in data and token in data, data
        if how == "altered":
            data[field] = "changed"
        else:
            del data[token]
        path.write_text(json.dumps(data))


@pytest.mark.parametrize("how", ["altered", "unsigned"])
def test_bad_data_is_still_bad_when_the_key_can_tell(fresh, how):
    _spoil(fresh.root, how)
    assert fresh("report(seen=look())")["seen"] == {
        "override": False, "served": False, "kept": False, "unchecked": 0, "blamed": 3,
        "gate": [False, None], "claim": "tampered" if how == "altered" else "unstamped",
        "scores": {"trusted": False, "changed": True, "aside": 1}}


@requires_mount
@pytest.mark.parametrize("case", _REFUSED)
def test_altered_data_is_never_accepted_without_a_check(fresh, case):
    _spoil(fresh.root, "altered")
    assert fresh(textwrap.dedent(_REFUSED[case]) + "\nreport(seen=seen)\n") == {"seen": REFUSED}
    seen = fresh("report(seen=look())")["seen"]
    assert (seen["override"], seen["served"], seen["kept"]) == (False, False, False), seen
    assert seen["scores"]["trusted"] is False and seen["scores"]["aside"] == 1, seen
