"""An audit signs its resume settings before the background CodeQL build.

The build launches its child from another thread; a key not used before is
then refused on the main thread. The real command runs here, from argument
parsing to the pipeline call. Only two parts are replaced: the CodeQL build, by
a real sandboxed child on a real background thread, and the pipeline, by checks
made where its work would begin.
"""

import json
import shutil
import subprocess
import sys

import pytest

from core.audit import codeql_provision, resume
from core.audit.tests.test_journal_key_before_codeql_build import REPO, _setup
from core.run import resume_state_provenance as provenance

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection"),
    pytest.mark.wall_budget(60),  # Real launches in a process of their own.
]

CASE = '''
import importlib.machinery, importlib.util, json, os, sys, tempfile, threading, time
from concurrent.futures import Future
from pathlib import Path

repo, target, out, mode = sys.argv[1:]
out = Path(out)
loader = importlib.machinery.SourceFileLoader("raptor_audit", repo + "/libexec/raptor-audit")
script = importlib.util.module_from_spec(importlib.util.spec_from_loader("raptor_audit", loader))
loader.exec_module(script)

import core.sandbox
from core.audit import codeql_provision, pipeline, resume
from core.run import resume_state_provenance as provenance, verdict_mac as other
from core.security import mac_key

KEY = provenance._key_path()
CACHED = str(out / "cached-db")
facts = {}
threads = []

def attempt(work):
    try:
        return work()
    except BaseException as error:  # Sandbox refusals are not Exceptions.
        return f"{type(error).__name__}: {error}"

def settings():
    config = resume.load_run_config(out)
    return [config is not None and provenance.verify_cost_cap(config, out),
            config and config["max_cost_usd"], config and config["integer_abi"] is not None,
            resume.spend_floor_trusted(out)]

def build(target_path, *, out_dir=None, traced_build=None):
    facts["sealed by the binary"] = mac_key._NORMAL_DENIAL_SEALED
    facts["at build"] = settings()
    facts["key protected"] = (
        mac_key._retained_fd_identity(KEY.stat()) in mac_key._NORMAL_DENIAL_RECORDS)
    def child():
        folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        script = 'echo ran; od -An -tx1 "$0"; sleep "$1"'
        options = dict(target=folder, output=folder, block_network=True,
                       restrict_reads=True, capture_output=True, text=True)
        texts = [attempt(lambda: core.sandbox.run(
            ["/bin/sh", "-c", script, str(KEY), "4" if mode == "during" else "0"],
            **options, **extra).stdout)
            for extra in ({}, {"readable_paths": [str(KEY.parent)]})]
        flat = ["".join(text.split()) for text in texts]
        secret = KEY.read_bytes().hex()
        facts["child"] = ["ran" in flat[0], any(secret in text for text in flat)]
    thread = threading.Thread(target=child)
    threads.append(thread)
    thread.start()
    if mode == "during":
        while mac_key._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
    else:
        thread.join(120)
    result = codeql_provision.CodeqlProvision()
    result.db_paths = [CACHED]
    result.build_future = Future()
    result.build_future.set_result([])
    return result

def work(opts):
    facts["live"] = mac_key._NORMAL_DENIAL_ACTIVE is not None
    floor = (out / resume.SPEND_FLOOR_FILENAME).read_bytes()
    beside = attempt(lambda: resume.persist_spend_floor(out, 0.5, segment=1))
    facts["beside"] = [beside is None, (out / resume.SPEND_FLOOR_FILENAME).read_bytes() == floor]
    facts["at work"] = settings()  # Verifying waits for a live child to end.
    facts["databases"] = resume.load_run_config(out)["codeql_db_paths"] == [CACHED]
    for thread in threads:
        thread.join(120)
    resume.persist_spend_floor(out, 0.75, segment=1)
    facts["later floor"] = [resume.spend_floor_usd(out), resume.spend_floor_trusted(out)]
    facts["other key"] = attempt(other._load_or_create_key)
    raise RuntimeError("reached the first work")

codeql_provision.provision_codeql_dbs = build
pipeline.run_audit_pipeline = work
if mode == "refused":
    def refuse():
        raise mac_key.ExistingKeyRefused("refused for this test")
    provenance._load_or_create_key = refuse

sys.argv = ["raptor-audit", "run", target, "--out", str(out), "--max-cost", "1"]
if mode == "forecast":
    sys.argv.append("--forecast")
code = attempt(script.main)
for thread in threads:
    thread.join(120)
print(json.dumps([code, facts]))
'''


def _run(tmp_path, mode, env=None):
    done = subprocess.run(
        [sys.executable, "-c", CASE, str(REPO), str(tmp_path / "target"),
         str(tmp_path / "out"), mode],
        env=env or _setup(tmp_path), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-3000:]
    code, facts = json.loads(done.stdout.splitlines()[-1])
    return code, facts, done.stderr


@pytest.mark.parametrize("mode", ["during", "after"])
def test_settings_are_signed_before_the_build_and_updated_after_it(tmp_path, mode):
    code, facts, stderr = _run(tmp_path, mode)
    assert code == 1 and "reached the first work" in stderr, stderr[-3000:]
    assert facts["at build"] == [True, 1.0, True, True]
    assert facts["key protected"] is True
    assert facts["live"] is (mode == "during")
    assert facts["beside"] == [True, False]  # Updated at once, also beside the child.
    assert facts["at work"] == [True, 1.0, True, True]
    assert facts["databases"] is True
    assert facts["later floor"] == [0.75, True]
    assert facts["child"] == [True, False]  # It ran, and never saw the key.
    assert "Refused: " in str(facts["other key"])  # Not a licence for other keys.


@pytest.mark.parametrize("mode", ["refused", "open key", "no config", "no floor", "foreign floor"])
def test_an_audit_that_cannot_be_resumed_does_not_start(tmp_path, mode):
    env, out = _setup(tmp_path), tmp_path / "out"
    out.mkdir(mode=0o700)
    if mode == "open key":
        key = tmp_path / "data" / "raptor" / "resume-state-mac.key"
        key.write_bytes(b"K" * 32)
        key.chmod(0o644)
    elif mode == "no config":
        (out / resume.RUN_CONFIG_FILENAME).mkdir()
    elif mode == "no floor":
        (out / resume.SPEND_FLOOR_FILENAME).symlink_to(out)
    elif mode == "foreign floor":
        (out / resume.SPEND_FLOOR_FILENAME).write_text(
            '{"spend_usd": 0.0, "spend_usd_provenance": "%s"}' % ("0" * 64))
        (out / resume.RUN_CONFIG_FILENAME).write_text('{"max_cost_usd": 7.0, "earlier": true}')
    code, facts, stderr = _run(tmp_path, mode, env)
    if mode == "foreign floor":  # The earlier audit is still there to be resumed.
        assert (out / resume.RUN_CONFIG_FILENAME).read_text() == '{"max_cost_usd": 7.0, "earlier": true}'
        assert f"raptor-audit resume {out}" in " ".join(stderr.split())
    assert code == 1 and facts == {}, stderr[-3000:]  # No build and no work.
    assert "error: audit not started, because it could not be resumed" in stderr
    assert "run the audit again" in " ".join(stderr.split())
    assert json.loads((out / ".raptor-run.json").read_text())["status"] == "failed"


def test_failed_later_update_keeps_the_last_valid_settings(tmp_path, monkeypatch):
    path = resume.save_run_config(tmp_path, {"version": 1, "codeql_db_paths": None})
    before = path.read_bytes()

    def refuse(*_args, **_kwargs):
        raise OSError("no space for this test")

    with monkeypatch.context() as patch:
        for name in ("replace", "rename"):
            patch.setattr(f"os.{name}", refuse)
        codeql_provision.stamp_run_config_dbs(tmp_path, ["later-db"])
    assert path.read_bytes() == before
    assert [item.name for item in tmp_path.iterdir()] == [path.name]
    codeql_provision.stamp_run_config_dbs(tmp_path, ["later-db"])
    assert resume.load_run_config(tmp_path)["codeql_db_paths"] == ["later-db"]


def test_a_target_with_a_compiled_binary_starts_with_signed_settings(tmp_path):
    env = _setup(tmp_path)
    shutil.copy(shutil.which("true"), tmp_path / "target" / "program")
    code, facts, stderr = _run(tmp_path, "binary", env)
    assert code == 1 and "reached the first work" in stderr, stderr[-3000:]
    assert facts["sealed by the binary"] is True  # Its children ran before the settings.
    assert facts["at build"] == facts["at work"] == [True, 1.0, True, True]


def test_a_forecast_does_not_need_the_resume_key(tmp_path):
    env = _setup(tmp_path)
    key = tmp_path / "data" / "raptor" / "resume-state-mac.key"
    key.write_bytes(b"K" * 32)
    key.chmod(0o644)
    code, facts, stderr = _run(tmp_path, "forecast", env)
    assert code == 0 and facts == {} and "could not be resumed" not in stderr, stderr[-3000:]


def test_settings_that_do_not_verify_after_writing_stop_the_audit(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    def wrong(config, _out):
        config[provenance.COST_CAP_PROVENANCE_KEY] = "0" * 64
    monkeypatch.setattr(provenance, "stamp_cost_cap", wrong)
    with pytest.raises(RuntimeError, match="does not verify after writing"):
        resume.prepare_run_for_resume(tmp_path, {"version": 1, "max_cost_usd": 1.0})


def test_an_unusable_key_keeps_the_last_signed_floor(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    resume.persist_spend_floor(tmp_path, 0.25)
    with monkeypatch.context() as patch:
        patch.setattr(provenance, "_load_or_create_key", lambda: None)
        resume.persist_spend_floor(tmp_path, 0.5)
    assert resume.spend_floor_usd(tmp_path) == 0.25 and resume.spend_floor_trusted(tmp_path)
    resume.persist_spend_floor(tmp_path, 0.75)
    assert resume.spend_floor_usd(tmp_path) == 0.75 and resume.spend_floor_trusted(tmp_path)


def test_a_run_stopped_during_its_preparation_says_how_to_go_on(tmp_path):
    env, out = _setup(tmp_path), tmp_path / "out"
    out.mkdir()
    (out / ".raptor-run.json").write_text(json.dumps({
        "command": "audit", "status": "running", "target": str(tmp_path / "target")}))

    def refused():
        done = subprocess.run(
            [sys.executable, str(REPO / "libexec" / "raptor-audit"), "resume", str(out)],
            env={**env, "_RAPTOR_TRUSTED": "1"}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=120)
        assert done.returncode == 1
        return " ".join(done.stderr.split())
    assert "same command again" in refused()
    (out / ".audit-log.jsonl").write_text("{}\n")  # Work was recorded: not claimed as unstarted.
    assert "no audit-run-config.json" in refused()
