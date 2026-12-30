"""Specs that a tool confirmed in an earlier run still count after a launch.

The store of learned specs is signed. Its key used to be read for the first
time after a sandboxed command, where every such read is refused: the confirmed
specs then counted as mere guesses, and new ones were not saved. A launch seals
its process, so every case runs in a fresh interpreter with real children.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

from core.sandbox.tests.capability import requires_mount

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection"),
              requires_mount]

REPO = Path(__file__).resolve().parents[3]

_COMMON = '''
import json, logging, os, sys, tempfile, threading
from pathlib import Path
logging.basicConfig(level=logging.WARNING, format="%(message)s")
import core.sandbox
from core.evidence import EvidenceTier
from core.iris import api, integrity, store
from core.iris.specs import TaintSpec
from core.security import mac_key

ROOT = Path(os.environ["CASE_ROOT"])
RUN, TARGET = ROOT / "project" / "run", ROOT / "target"
KEYS = integrity._key_path().parent

def spec(name, tier=EvidenceTier.HEURISTIC):
    return TaintSpec(function=name, file="a.py", role="sanitiser", evidence_tier=tier)

def attempt(work):
    try:
        return work()
    except BaseException as error:
        return f"{type(error).__name__}: {error}"

def launch(*command):
    folder = tempfile.mkdtemp(dir=ROOT)
    return attempt(lambda: core.sandbox.run(
        list(command or ("/bin/true",)), target=folder, output=folder, block_network=True,
        restrict_reads=True, capture_output=True, text=True).returncode)

def overlapping():
    gate, codes = threading.Barrier(2), []
    def build():
        gate.wait(30)
        codes.append(launch("/bin/sleep", "1"))
    threads = [threading.Thread(target=build) for _ in range(2)]
    for thread in threads: thread.start()
    for thread in threads: thread.join(120)
    return codes

def confirmed():
    return sorted(api.get_project_sanitisers(out_dir=RUN, target_path=TARGET))

def save(name):
    done = attempt(lambda: store.persist_refined_specs(RUN, [spec(name)], target_path=TARGET))
    return done if isinstance(done, str) else done is not None

def report(**facts):
    facts["failed"] = mac_key._NORMAL_DENIAL_FAILURE
    facts["later"] = launch()
    print("CASE" + json.dumps(facts))
'''


def _fresh(body, root):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root / "home"), "CASE_ROOT": str(root),
           "XDG_DATA_HOME": str(root / "data"), "RAPTOR_CONFIG": str(root / "none.json"),
           "RAPTOR_DIR": str(REPO), "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", _COMMON + textwrap.dedent(body)], cwd=REPO, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
    lines = [line for line in done.stdout.splitlines() if line.startswith("CASE")]
    assert lines, done.stderr[-3000:]
    return json.loads(lines[-1][4:]), done.stderr


@pytest.fixture
def root(tmp_path):
    for name in ("home", "data", "target"):
        (tmp_path / name).mkdir(mode=0o700)
    (tmp_path / "target" / "a.py").write_text("def check(x):\n    return x\n")
    (tmp_path / "project" / "run").mkdir(parents=True)
    return tmp_path


@pytest.fixture
def learned(root):
    """The project's store as an earlier run left it."""
    seen, _log = _fresh('''
        store.save_specs(RUN, [spec("check", EvidenceTier.XREF_BACKED)], target_path=TARGET)
        report(confirmed=confirmed())
    ''', root)
    assert seen["confirmed"] == ["check"]
    return root


def test_confirmed_specs_count_and_new_ones_are_saved_after_overlapping_launches(learned):
    seen, _log = _fresh('''
        api.prepare_for_run(RUN)
        codes = overlapping()
        report(codes=codes, confirmed=confirmed(), saved=save("other"), after=confirmed())
    ''', learned)
    assert seen == {"codes": [0, 0], "confirmed": ["check"], "saved": True, "after": ["check"],
                    "failed": False, "later": 0}
    seen, _log = _fresh('report(names=sorted(s.function for s in store.load_specs(RUN)), confirmed=confirmed())',
                        learned)
    assert (seen["names"], seen["confirmed"]) == (["check", "other"], ["check"])


def test_a_key_not_loaded_in_time_is_named_and_harms_nothing_else(learned):
    before = (learned / "project" / "iris-specs" / "specs.json").read_bytes()
    seen, log = _fresh('''
        first = launch()
        report(first=first, confirmed=confirmed(), saved=save("other"))
    ''', learned)
    assert (seen["first"], seen["confirmed"], seen["failed"], seen["later"]) == (0, [], False, 0), seen
    assert "Refused" in str(seen["saved"])
    assert log.count("not loaded before the first sandboxed command") == 1, log
    assert (learned / "project" / "iris-specs" / "specs.json").read_bytes() == before
    assert "could not be checked" in log and "failed provenance verification" not in log, log


def test_a_key_that_cannot_be_protected_is_named_and_the_store_is_kept(learned):
    before = (learned / "project" / "iris-specs" / "specs.json").read_bytes()
    os.link(learned / "data" / "raptor" / "iris-store-mac.key", learned / "second-name")
    seen, log = _fresh('''
        api.prepare_for_run(RUN)
        first = launch()
        note = attempt(lambda: api.promote_spec_on_annotation(
            "a.py", "check", "sink", out_dir=RUN, human_grade=True))
        report(first=first, confirmed=confirmed(), saved=save("other"), note=note)
    ''', learned)
    assert seen == {"first": 0, "confirmed": [], "saved": False, "note": None, "failed": False, "later": 0}
    assert "second name" in log and "not saved" in log, log
    assert (learned / "project" / "iris-specs" / "specs.json").read_bytes() == before


@pytest.mark.parametrize("state", ["no store", "unsigned store"])
def test_the_key_is_loaded_only_for_a_run_that_needs_it(root, state):
    if state == "unsigned store":
        (root / "project" / "iris-specs").mkdir()
        (root / "project" / "iris-specs" / "specs.json").write_text('{"specs": []}')
    seen, _log = _fresh('''
        api.prepare_for_run(RUN, None)
        reads = KEYS.exists()
        api.prepare_for_run(RUN, writes=True)
        report(reads=reads, writes=[p.name for p in KEYS.glob("*.key")])
    ''', root)
    assert (seen["reads"], seen["writes"]) == (False, ["iris-store-mac.key"])


def test_a_scan_of_several_languages_reads_the_specs_after_its_builds(learned):
    """The start of the real analysis loads the key; its builds overlap."""
    seen, _log = _fresh('''
        from packages.codeql.agent import CodeQLAgent
        agent = CodeQLAgent.__new__(CodeQLAgent)
        agent.out_dir, agent.repo_path = RUN, TARGET
        ended = attempt(agent._run_autonomous_analysis)  # At its first missing part.
        codes = overlapping()
        specs = api.load_project_specs(out_dir=RUN, target_path=TARGET)
        report(ended=str(ended), codes=codes, tiers=[s.evidence_tier.value for s in specs])
    ''', learned)
    assert seen["ended"].startswith("AttributeError"), seen
    assert (seen["codes"], seen["tiers"], seen["failed"], seen["later"]) == ([0, 0], ["xref_backed"], False, 0), seen
