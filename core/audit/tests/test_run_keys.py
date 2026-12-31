"""An audit still signs its records after its first tool.

The key protection accepts a new key only from the thread whose tool ended last
and cleanly. After a tool that ran into its time limit, and in every other
review thread, a new key is refused, and that ends all signing in the process.
So the keys that the audit is going to use are loaded before its first tool. The
real command runs here, from argument parsing to the pipeline call; only the
pipeline is replaced, by a real tool and by the first use of a key after it.
"""

import json
import os
import subprocess
import sys

import pytest

from core.audit.tests.test_journal_key_before_codeql_build import REPO, _setup

# Every case starts several real programs in a row.
pytestmark = [pytest.mark.wall_budget(30),
              pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")]

CASE = '''
import importlib, importlib.machinery, importlib.util, json, os, sys, tempfile, threading, types
from pathlib import Path

repo, target, out, case = sys.argv[1], sys.argv[2], Path(sys.argv[3]), json.loads(sys.argv[4])
loader = importlib.machinery.SourceFileLoader("raptor_audit", repo + "/libexec/raptor-audit")
script = importlib.util.module_from_spec(importlib.util.spec_from_loader("raptor_audit", loader))
loader.exec_module(script)

import core.sandbox
from core.audit import codeql_provision, pipeline, resume, run_keys, sweep_checkpoint
from core.audit.orchestrator import SweepMemo
from core.audit.sweep import SweepResult
from core.security import mac_key
from packages.coccinelle import runner

facts = {}
folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
options = dict(target=folder, output=folder, block_network=True, restrict_reads=True,
               capture_output=True, text=True)

def attempt(work):
    try:
        return work()
    except BaseException as error:  # Sandbox refusals are not Exceptions.
        return f"{type(error).__name__}: {error}"

def sweep():
    checkpoint = sweep_checkpoint.checkpoint_for_run(out)
    if checkpoint is None:
        return "no checkpoint"
    key = SweepMemo.make_key("coccinelle", {"rule": "r", "file": "f"})
    earlier = checkpoint.lookup(key) is not None
    checkpoint.record(key, SweepResult(
        tool="coccinelle", file_path="a.c", function_name="", outcome="refuted",
        matches=[], errors=[], rule_id="rule"))
    return [checkpoint.recorded, earlier]

def scorecard():
    from core.llm.scorecard import integrity
    return integrity.mint({"model": "m"}) is not None

def verdict():
    from core.run import verdict_mac
    return verdict_mac.key_usable()

def codeql():
    from packages.codeql import cache_integrity
    return cache_integrity.mint("cpp", {"language": "cpp"}) is not None

def learned():
    from core.iris import api, specs, store
    found = specs.TaintSpec(function="first", file="a.c", role="sanitiser",
                            evidence_tier=specs.EvidenceTier.XREF_BACKED)
    store.persist_refined_specs(out, [found], target_path=Path(target))
    return sorted(api.get_project_sanitisers(out_dir=out, target_path=Path(target)))

def outcome():
    from core.audit.outcome_trail import record_confirmed_outcomes
    from core.labeled_attempts.view import collect_outcomes
    added = record_confirmed_outcomes({"findings": [{
        "id": "FIND-1", "file": "a.c", "function": "first", "status": "finding",
        "discovery": {"confirmed_by": ["dark_verify:sanitizer-violation"]}}]}, out)
    return [added, sorted(found.status.value for found in collect_outcomes(out))]

def graphs():
    from core.understand_graph import integrity
    from packages.binary_analysis import graph_store
    return [integrity.key_usable(), graph_store.provenance_key_usable()]

def every_key():
    """All keys that an audit can use, those that it loads later included."""
    names = ["core.coverage.journal_mac", "core.witness.provenance", "core.run.verdict_mac",
             "core.inventory.checklist_mac", "core.sage.rowmac", "core.iris.integrity",
             "core.labeled_attempts.trail_provenance", "packages.codeql.cache_integrity",
             "core.understand_graph.integrity", "packages.binary_analysis.graph_store"]
    modules = [importlib.import_module(name) for name in names]
    return all((getattr(module, "_load_or_create_key", None)
                or module._load_or_create_provenance_key)() for module in modules)

USES = {"every key": every_key, "sweep": sweep, "scorecard": scorecard, "verdict": verdict, "codeql": codeql,
        "learned": learned, "outcome": outcome, "graphs": graphs}

def in_a_review_thread(work):
    answers = []
    thread = threading.Thread(target=lambda: answers.append(attempt(work)))
    thread.start()
    thread.join(120)
    return answers[0]

def work(opts):
    keys = Path(os.environ["XDG_DATA_HOME"]) / "raptor"
    facts["keys"] = sorted(item.name for item in keys.glob("*.key"))
    seen = core.sandbox.run(
        ["/bin/sh", "-c", 'cat "$@" > /dev/null 2>&1 && echo read; echo ran', "sh",
         *(str(keys / name) for name in facts["keys"][:1])], **options).stdout
    after = case.get("after", "a time-out")
    if after == "a time-out":
        tool = attempt(lambda: core.sandbox.run(["/bin/sleep", "60"], timeout=1, **options))
        assert tool.startswith("TimeoutExpired"), tool
    facts["child"] = seen
    use = USES[case["use"]]
    facts["use"] = attempt(use) if after == "a time-out" else in_a_review_thread(use)
    facts["protected"] = len(mac_key._NORMAL_DENIAL_RECORDS)
    facts["signed"] = attempt(lambda: resume.persist_spend_floor(out, 0.5, segment=1))
    facts["spent"] = [resume.spend_floor_usd(out), attempt(lambda: resume.spend_floor_trusted(out))]
    raise KeyboardInterrupt

original = run_keys.load_run_keys
def load(*args):
    facts["before the first tool"] = not mac_key._NORMAL_DENIAL_SEALED
    original(*args)
    if case["use"] == "every key":
        assert every_key()
run_keys.load_run_keys = load
runner.is_available = lambda: case.get("spatch", True)
from core.audit import joern_backend
from core.config import RaptorConfig
joern_backend.joern_available = lambda *_: case["use"] == "learned"
os.environ.pop("CODEQL_CLI", None)
run_keys.shutil = types.SimpleNamespace(which=lambda _name: None)
if case["use"] == "codeql":
    from packages.codeql import database_manager, language_detector

    class Manager:
        def get_cached_database(self, *_args, **_kwargs):
            return None

    class Detector:
        def __init__(self, _target):
            pass

        def detect_languages_tiered(self, **_options):
            return {"cpp": 1}
    RaptorConfig.CODEQL_ENABLED = True
    database_manager.DatabaseManager, language_detector.LanguageDetector = Manager, Detector
codeql_provision.provision_codeql_dbs = lambda *_a, **_k: codeql_provision.CodeqlProvision()
pipeline.run_audit_pipeline = work

sys.argv = ["raptor-audit", case["command"], target if case["command"] == "run" else str(out)]
if case["command"] == "run":
    sys.argv += ["--out", str(out), "--max-cost", "1", *case.get("options", [])]
code = attempt(script.main)
print(json.dumps([str(code), facts]))
'''


def _run(tmp_path, env, use, command="run", **more):
    done = subprocess.run(
        [sys.executable, "-c", CASE, str(REPO), str(tmp_path / "target"),
         str(tmp_path / "out"), json.dumps({"use": use, "command": command, **more})],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-3000:]
    code, facts = json.loads(done.stdout.splitlines()[-1])
    assert "use" in facts, (code, facts, done.stderr[-3000:])
    assert facts["child"] == "ran\n"  # No key was read.
    return facts, done.stderr


def _still_signs(facts):
    assert facts["before the first tool"] is True
    assert facts["signed"] is None and facts["spent"] == [0.5, True], facts


AFTER = pytest.mark.parametrize("after", ["a time-out", "a tool of another thread"])


@AFTER
def test_sweep_results_are_kept_after_a_tool_in_run_and_resume(tmp_path, after):
    env = _setup(tmp_path)
    facts, _stderr = _run(tmp_path, env, "sweep", after=after)
    assert facts["use"] == [1, False]
    _still_signs(facts)
    facts, _stderr = _run(tmp_path, env, "sweep", command="resume", after=after)
    assert facts["use"] == [0, True]  # The first segment's result is used again.
    _still_signs(facts)


@pytest.mark.parametrize("more", [{"spatch": False}, {}], ids=["no tool", "no C files"])
def test_an_audit_without_sweeps_does_not_load_the_sweep_key(tmp_path, more):
    env = _setup(tmp_path)
    if not more:
        (tmp_path / "target" / "a.c").rename(tmp_path / "target" / "a.py")
        (tmp_path / "target" / "a.py").write_text("def first(a):\n    return a\n")
    facts, _stderr = _run(tmp_path, env, "verdict", after="a tool of another thread", **more)
    assert "sweep-checkpoint-mac.key" not in facts["keys"] and "resume-state-mac.key" in facts["keys"]
    # A key that no audit uses is not loaded either, and stays refused.
    assert "verified child retirement" in str(facts["use"])


def test_an_unusable_sweep_key_turns_off_only_the_kept_sweeps(tmp_path):
    env = _setup(tmp_path)
    key = tmp_path / "data" / "raptor" / "sweep-checkpoint-mac.key"
    key.write_bytes(b"K" * 32)
    key.chmod(0o644)
    facts, stderr = _run(tmp_path, env, "sweep")
    assert facts["use"] == [0, False]
    _still_signs(facts)
    assert "sweep checkpoint MAC key unavailable" in stderr and str(key) in stderr


@AFTER
@pytest.mark.parametrize("command", ["run", "resume"])
def test_the_scorecard_is_signed_after_a_tool(tmp_path, command, after):
    env = _setup(tmp_path)
    if command == "resume":
        _run(tmp_path, env, "verdict")  # Any first segment; it is interrupted.
        (tmp_path / "data" / "raptor" / "scorecard-mac.key").unlink()
    facts, _stderr = _run(tmp_path, env, "scorecard", command=command, after=after)
    assert facts["use"] is True
    _still_signs(facts)


def test_an_unusable_scorecard_key_turns_off_only_the_signed_scorecard(tmp_path):
    env = _setup(tmp_path)
    key = tmp_path / "data" / "raptor" / "scorecard-mac.key"
    key.write_bytes(b"K" * 32)
    key.chmod(0o644)
    facts, stderr = _run(tmp_path, env, "scorecard")
    assert facts["use"] is False
    _still_signs(facts)
    assert "no usable scorecard key" in stderr and str(key) in stderr


@AFTER
def test_a_codeql_database_is_signed_after_a_tool(tmp_path, after):
    facts, _stderr = _run(tmp_path, _setup(tmp_path), "codeql", after=after)
    assert facts["use"] is True
    _still_signs(facts)


@pytest.mark.parametrize(("use", "name", "expected"), [
    ("sweep", "sweep-checkpoint-mac.key", [0, False]), ("scorecard", "scorecard-mac.key", False),
    ("codeql", "codeql-cache-mac.key", False)])
def test_a_key_that_cannot_be_kept_from_a_tool_turns_off_only_its_feature(tmp_path, use, name, expected):
    """A second name of the file: its loader accepts it, but no launch can exclude it."""
    env = _setup(tmp_path)
    key = tmp_path / "data" / "raptor" / name
    key.write_bytes(b"K" * 32)
    key.chmod(0o600)
    os.link(key, tmp_path / "second")
    facts, stderr = _run(tmp_path, env, use, after="a tool of another thread")
    assert facts["use"] == expected
    _still_signs(facts)
    assert str(key) in stderr and "second name (hard link)" in stderr


@pytest.mark.parametrize("command", ["run", "resume"])
def test_the_response_cache_key_is_loaded_before_the_first_tool(tmp_path, command):
    env = _setup(tmp_path)
    if command == "resume":
        _run(tmp_path, env, "scorecard")
        (tmp_path / "data" / "raptor" / "llm-cache-mac.key").unlink()
    facts, _stderr = _run(tmp_path, env, "scorecard", command=command)
    assert "llm-cache-mac.key" in facts["keys"]


def test_an_audit_with_a_given_codeql_database_does_not_load_the_codeql_key(tmp_path):
    (tmp_path / "db").mkdir()
    facts, _stderr = _run(tmp_path, _setup(tmp_path), "codeql",
                          options=["--codeql-db", str(tmp_path / "db")])
    assert "codeql-cache-mac.key" not in facts["keys"]


def test_a_forecast_loads_no_key_for_model_calls(tmp_path):
    env = _setup(tmp_path)
    done = subprocess.run(
        [sys.executable, str(REPO / "libexec" / "raptor-audit"), "run", str(tmp_path / "target"),
         "--out", str(tmp_path / "out"), "--forecast"],
        env={**env, "_RAPTOR_TRUSTED": "1"}, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=300)
    assert "AUDIT FORECAST COMPLETE" in done.stdout, done.stderr[-3000:]
    keys = {item.name for item in (tmp_path / "data" / "raptor").glob("*.key")}
    assert not keys & {"llm-cache-mac.key", "scorecard-mac.key", "codeql-cache-mac.key",
                       "sweep-checkpoint-mac.key"}, keys


@AFTER
def test_learned_specs_are_saved_and_trusted_after_a_tool(tmp_path, after):
    env = _setup(tmp_path)
    facts, _stderr = _run(tmp_path, env, "learned", after=after)
    assert facts["use"] == ["first"]
    _still_signs(facts)


def test_an_audit_without_a_tool_to_check_specs_does_not_load_their_key(tmp_path):
    facts, _stderr = _run(tmp_path, _setup(tmp_path), "scorecard")
    assert "iris-store-mac.key" not in facts["keys"] and "scorecard-mac.key" in facts["keys"]


@AFTER
@pytest.mark.parametrize("command", ["run", "resume"])
def test_a_confirmed_finding_is_a_verified_outcome_after_a_tool(tmp_path, command, after):
    env = _setup(tmp_path)
    if command == "resume":
        _run(tmp_path, env, "scorecard")
        (tmp_path / "data" / "raptor" / "outcome-trail-mac.key").unlink()
    facts, stderr = _run(tmp_path, env, "outcome", command=command, after=after)
    assert facts["use"] == [1, ["verified"]], stderr[-2000:]
    _still_signs(facts)


def test_an_unusable_outcome_key_is_named_and_turns_off_only_the_list(tmp_path):
    env = _setup(tmp_path)
    key = tmp_path / "data" / "raptor" / "outcome-trail-mac.key"
    key.write_bytes(b"K" * 32)
    key.chmod(0o644)
    facts, stderr = _run(tmp_path, env, "outcome")
    assert facts["use"] == [0, []]
    _still_signs(facts)
    assert "outcome-trail provenance: refusing key" in stderr and str(key) in stderr


def _store_graphs(tmp_path, env):
    """A code graph beside the run, and an earlier binary analysis of the target."""
    (tmp_path / "out" / "graph").mkdir(parents=True)
    (tmp_path / "earlier" / "graph").mkdir(parents=True)
    code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from core.understand_graph.store import graph_path_for_run\n"
        "from packages.binary_analysis import graph_store\n"
        "root, target = Path(sys.argv[1]), sys.argv[2]\n"
        "graph_path_for_run(root / 'out', target).touch()\n"
        "graph_store.graph_path_for_run(root / 'earlier').touch()\n"
        "(root / 'earlier' / '.raptor-run.json').write_text(json.dumps({\n"
        "    'command': 'binary', 'status': 'completed', 'target_path': target}))\n")
    subprocess.run([sys.executable, "-c", code, str(tmp_path), str(tmp_path / "target")],
                   env=env, check=True, timeout=60)


def test_stored_graphs_are_checked_after_a_tool(tmp_path):
    env = _setup(tmp_path)
    _store_graphs(tmp_path, env)
    facts, _stderr = _run(tmp_path, env, "graphs")
    assert facts["use"] == [True, True], facts
    _still_signs(facts)


def test_an_audit_without_stored_graphs_does_not_load_their_keys(tmp_path):
    facts, _stderr = _run(tmp_path, _setup(tmp_path), "scorecard")
    assert not {"graph-mac.key", "graph-store-mac.key"} & set(facts["keys"])


def test_an_audit_with_every_key_stays_within_the_protected_files(tmp_path):
    env = _setup(tmp_path)
    env["SAGE_ENABLED"] = "true"
    _store_graphs(tmp_path, env)
    facts, _stderr = _run(tmp_path, env, "every key")
    assert facts["use"] is True and facts["protected"] <= 16, facts
    _still_signs(facts)
