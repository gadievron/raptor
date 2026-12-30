"""/agentic loads the keys it will need before its first launch, and no others.

A launch seals its process, so every case with a launch runs in a fresh
interpreter with private folders; nothing here resets or bypasses that state.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
from types import SimpleNamespace

import pytest

from core.run import agentic_keys
from core.run.tests.test_agentic_entrypoint_hardening import _import_agentic

REPO = Path(__file__).resolve().parents[3]
SCORECARD, CACHE, WITNESS, JOURNAL, MEMORY = KEYS = (
    "core.llm.scorecard.integrity", "core.llm.cache_integrity", "core.witness.provenance",
    "core.coverage.journal_mac", "core.sage.rowmac")
linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")

_COMMON = """
import importlib, json, logging, os, shutil, subprocess, sys, tempfile, threading
from pathlib import Path
logging.basicConfig(level=logging.WARNING, format="%(message)s")
import core.sandbox
from core.run import agentic_keys
from core.security import mac_key

def keys(name):
    return importlib.import_module(name)

def launch():
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    try:
        return core.sandbox.run(["/bin/true"], target=folder, output=folder, block_network=True,
                                restrict_reads=True, stdin=subprocess.DEVNULL,
                                capture_output=True).returncode
    except (Exception, core.sandbox.SandboxSetupError) as error:
        return f"{type(error).__name__}: {error}"

def launch_elsewhere():
    done = []
    thread = threading.Thread(target=lambda: done.append(launch()))
    thread.start(); thread.join()
    return done[0]

def usable(name):
    module = keys(name)
    try:
        return getattr(module, "key_usable", lambda: bool(module._load_or_create_key()))()
    except Exception as error:
        return type(error).__name__

def report(**facts):
    print("CASE" + json.dumps({**facts, "failed": mac_key._NORMAL_DENIAL_FAILURE}))
"""


def _fresh(code, root, data=None):
    for name in ("home", "data"):
        (root / name).mkdir(mode=0o700, exist_ok=True)
    env = {"PATH": os.environ["PATH"], "HOME": str(root / "home"), "CASE_ROOT": str(root),
           "XDG_DATA_HOME": str(data or root / "data"), "TMPDIR": str(root),
           "RAPTOR_CONFIG": str(root / "none.json"), "RAPTOR_DIR": str(REPO), "SAGE_ENABLED": "true",
           "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", _COMMON + textwrap.dedent(code)], cwd=REPO, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    lines = [line for line in done.stdout.splitlines() if line.startswith("CASE")]
    assert lines, done.stderr[-3000:]
    return json.loads(lines[-1][4:]), done.stderr


def _prepared(monkeypatch, call, **options):
    seen = []
    for name in KEYS:
        monkeypatch.setattr(f"{name}.prepare_for_run", lambda name=name: seen.append(name))
    call(**options)
    return seen


@pytest.mark.parametrize(("options", "expected"), [
    ({}, [MEMORY, JOURNAL, SCORECARD, CACHE]),
    ({"exploits": False}, [MEMORY, JOURNAL, SCORECARD, CACHE]),
    ({"journal": False}, [MEMORY, SCORECARD, CACHE]),
    # Claude Code analyses: no model call, no cache, but journal entries.
    ({"models": False}, [MEMORY, JOURNAL]),
    ({"analysis": False, "models": False}, [MEMORY]),
    # The agent's own process analyses; only its evidence is verified here.
    ({"sequential": True}, [MEMORY, JOURNAL, WITNESS]),
    ({"sequential": True, "exploits": False}, [MEMORY, JOURNAL]),
    ({"sequential": True, "exploits": False, "sca_review": True}, [MEMORY, JOURNAL, SCORECARD, CACHE]),
])
def test_main_process_prepares_only_what_the_run_uses(monkeypatch, options, expected):
    chosen = {"analysis": True, "models": True, "sequential": False, "sca_review": False,
              "exploits": True, "journal": True, **options}
    assert _prepared(monkeypatch, agentic_keys.prepare_main, **chosen) == expected


@pytest.mark.parametrize(("exploits", "journal", "expected"), [
    (True, True, [MEMORY, SCORECARD, CACHE, JOURNAL, WITNESS]), (False, False, [MEMORY, SCORECARD, CACHE])])
def test_agent_prepares_only_what_the_run_uses(monkeypatch, exploits, journal, expected):
    assert _prepared(monkeypatch, agentic_keys.prepare_agent,
                     exploits=exploits, journal=journal) == expected


class _Reached(BaseException):
    pass


@pytest.mark.parametrize("sequential", [False, True])
def test_main_prepares_before_the_first_launch(tmp_path, monkeypatch, sequential):
    """The first launch of all is the git copy of a target without .git."""
    module, seen, learned = _import_agentic(), [], []

    def launch(*_args, **_options):
        raise _Reached

    (tmp_path / "target").mkdir()
    monkeypatch.setattr("packages.llm_analysis.detect_llm_availability", lambda: SimpleNamespace(
        external_llm=True, claude_code=False, llm_available=True))
    monkeypatch.setattr(agentic_keys, "prepare_main", lambda **options: seen.append(options))
    monkeypatch.setattr("core.iris.api.prepare_for_run", lambda *folders: learned.append(folders))
    monkeypatch.setattr("core.git.snapshot.commit_snapshot", launch)
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py", "--repo", str(tmp_path / "target"),
                                      "--no-exploits", *(["--sequential"] if sequential else [])])
    with pytest.raises(_Reached):
        module.main()
    assert seen == [{"analysis": True, "models": True, "sequential": sequential,
                     "sca_review": False, "exploits": False, "journal": True}]
    assert learned == [(None, None)]  # No folder yet: the specs of the active project.


@pytest.mark.parametrize("prep_only", [False, True])
def test_agent_prepares_before_it_starts(tmp_path, monkeypatch, prep_only):
    from packages.llm_analysis import agent
    seen, learned = [], []

    def start(*_args, **_options):
        raise _Reached

    (tmp_path / "findings.json").write_text("[]")
    monkeypatch.setattr(agentic_keys, "prepare_agent", lambda **options: seen.append(options))
    monkeypatch.setattr("core.iris.api.prepare_for_run", lambda *folders: learned.append(folders))
    monkeypatch.setattr(agent, "AutonomousSecurityAgentV2", start)
    monkeypatch.setattr(sys, "argv", [
        "agent.py", "--repo", str(tmp_path), "--findings", str(tmp_path / "findings.json"),
        "--out", str(tmp_path / "out"), *(["--prep-only"] if prep_only else [])])
    with pytest.raises(_Reached):
        agent.main()
    assert seen == ([] if prep_only else [{"exploits": True, "journal": True, "findings": True}])
    assert learned == ([] if prep_only else [(tmp_path / "out", None)])


@linux
def test_prepared_keys_serve_after_a_launch_in_another_thread(tmp_path):
    """The case a new key is refused in: the scan stage launches in threads."""
    code = """
        {prepare}
        first = launch_elsewhere()
        report(first=first, keys=[usable(name) for name in %r], later=launch())
    """ % (list(KEYS),)
    prepared, _ = _fresh(code.format(prepare="agentic_keys.prepare_agent(exploits=True, journal=True)"), tmp_path)
    assert prepared == {"first": 0, "keys": [True] * len(KEYS), "later": 0, "failed": False}
    without, _ = _fresh(code.format(prepare=""), tmp_path)
    assert (without["first"], True in without["keys"]) == (0, False), without


_BAD = {
    "linked data home": "shutil.move(home, ROOT / 'real'); home.symlink_to(ROOT / 'real')",
    "linked key folder": "shutil.move(folder, ROOT / 'moved'); folder.symlink_to(ROOT / 'moved')",
    "second name": "os.link(path, ROOT / 'second')",
    "open folder": "folder.chmod(0o755)",
    "open key": "path.chmod(0o644)",
    "linked key": "shutil.move(path, ROOT / 'moved'); path.symlink_to(ROOT / 'moved')",
    "short key": "path.write_bytes(b'short')",
}


@linux
@pytest.mark.parametrize("name", KEYS)
@pytest.mark.parametrize("state", _BAD)
def test_unusable_key_ends_its_feature_and_no_launch(tmp_path, name, state):
    seen, log = _fresh(f"""
        ROOT = Path(os.environ["CASE_ROOT"])
        path = keys({name!r})._key_path()
        folder, home = path.parent, path.parent.parent
        folder.mkdir(mode=0o700)
        path.write_bytes(b"k" * 32); path.chmod(0o600)
        {_BAD[state]}
        ready = keys({name!r}).prepare_for_run()
        before = usable({name!r})
        first = launch_elsewhere()
        report(ready=ready, before=before, first=first, after=usable({name!r}), later=launch())
    """, tmp_path)
    assert (seen["ready"], seen["before"], seen["first"], seen["later"], seen["failed"]) == (
        False, False, 0, 0, False), (seen, log)
    assert seen["after"] is not True
    assert log.count("refusing key") == 1, log


@linux
def test_message_for_a_linked_data_home_names_a_way_that_works(tmp_path):
    (tmp_path / "data").mkdir(mode=0o700)
    (tmp_path / "link").symlink_to("data")
    code = "report(ready=keys(%r).prepare_for_run(), first=launch())" % SCORECARD
    seen, log = _fresh(code, tmp_path, tmp_path / "link")
    assert seen == {"ready": False, "first": 0, "failed": False}
    remedy = f"XDG_DATA_HOME={tmp_path / 'data'}"
    assert f"symbolic link {tmp_path / 'link'}" in log and remedy in log
    assert _fresh(code, tmp_path, Path(remedy.partition("=")[2]))[0]["ready"] is True


@linux
def test_key_every_run_needs_still_refuses_with_the_command(tmp_path):
    (tmp_path / "data").mkdir(mode=0o700)
    (tmp_path / "data/raptor").mkdir(mode=0o755)
    (tmp_path / "data/raptor").chmod(0o755)
    seen, _ = _fresh("""
        keys("core.run.resume_state_provenance")._load_or_create_key()
        report(first=launch())
    """, tmp_path)
    assert f"chmod 700 {tmp_path}/data/raptor" in seen["first"]


@linux
def test_journal_key_names_the_open_folder_above_it(tmp_path):
    """The usual state under umask 002; the run used to lose its signatures silently."""
    (tmp_path / "data").mkdir(mode=0o700)
    (tmp_path / "data").chmod(0o775)
    code = "report(ready=keys(%r).prepare_for_run(), first=launch_elsewhere(), later=launch())" % JOURNAL
    seen, log = _fresh(code, tmp_path)
    assert seen == {"ready": False, "first": 0, "later": 0, "failed": False}, log
    assert log.count("refusing key") == 1 and f"chmod go-w {tmp_path / 'data'}" in log, log
    (tmp_path / "data").chmod(0o755)
    assert _fresh(code, tmp_path)[0]["ready"] is True


@linux
@pytest.mark.parametrize("name", KEYS)
def test_a_key_that_cannot_be_created_now_ends_its_feature_and_no_launch(tmp_path, name):
    """For instance on a full disk: later the key could be created, but no longer used."""
    seen, log = _fresh(f"""
        import errno
        real = os.open
        def full(path, flags, *more, **options):
            if str(path).endswith(".key") and flags & os.O_CREAT:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, flags, *more, **options)
        os.open = full
        ready = keys({name!r}).prepare_for_run()
        os.open = real
        report(ready=ready, first=launch_elsewhere(), after=usable({name!r}), later=launch())
    """, tmp_path)
    assert seen == {"ready": False, "first": 0, "after": False, "later": 0, "failed": False}, log
    assert log.count("refusing key") == 1, log


@linux
def test_a_journal_key_another_process_holds_ends_its_feature_and_no_launch(tmp_path):
    (tmp_path / "hold.py").write_text(textwrap.dedent("""
        import sys
        from core.coverage import journal_mac
        with journal_mac._journal_material_use(journal_mac._material_data_home(None), writer=True):
            print("held", flush=True)
            sys.stdin.read()
    """))
    seen, log = _fresh(f"""
        journal = keys({JOURNAL!r})
        journal._BUSY_LOCK_WAIT_SECONDS = 0.5
        holder = subprocess.Popen(
            [sys.executable, os.environ["CASE_ROOT"] + "/hold.py"], text=True,
            env=dict(os.environ, PYTHONPATH=os.environ["RAPTOR_DIR"]),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert holder.stdout.readline().strip() == "held"
        ready = journal.prepare_for_run()
        holder.communicate("")
        report(ready=ready, first=launch_elsewhere(), after=usable({JOURNAL!r}), later=launch())
    """, tmp_path)
    assert seen == {"ready": False, "first": 0, "after": False, "later": 0, "failed": False}, log
    assert log.count("refusing key") == 1, log


@linux
@pytest.mark.parametrize("enabled", ["true", "false"])
def test_the_memory_key_is_loaded_only_with_sage_and_signs_after_a_launch(tmp_path, enabled):
    facts, _stderr = _fresh(f"""
        os.environ["SAGE_ENABLED"] = {enabled!r}
        from core.sage import rowmac
        agentic_keys._memory_key()
        existed = rowmac._key_path().exists()
        launched = launch()
        if existed:
            text = rowmac.stamp("row", {{"a": "b"}})
            existed = rowmac.verify({{"a": "b"}}, rowmac.strip(text)[1])
        report(launched=launched, signed=existed)
    """, tmp_path)
    assert facts == {"launched": 0, "signed": enabled == "true", "failed": False}


@linux
def test_a_memory_key_first_needed_after_a_launch_is_named(tmp_path):
    facts, stderr = _fresh("""
        launched = launch()
        from core.sage import hooks
        report(launched=launched, row=hooks._stamp_row("test", "row", {"a": "b"}))
    """, tmp_path)
    assert facts == {"launched": 0, "row": "row", "failed": False}
    assert "rowmac: refusing key" in stderr and "start the command again" in stderr


@linux
@pytest.mark.parametrize("findings", [True, False])
def test_an_override_of_given_findings_counts_after_a_launch(tmp_path, findings):
    facts, _stderr = _fresh(f"""
        agentic_keys.prepare_agent(exploits=False, journal=False, findings={findings})
        from core.run import verdict_mac
        prepared = verdict_mac._key_path().exists()
        first = launch_elsewhere()
        finding = {{"id": "FIND-1", "file": "a.c", "function": "f", "manual_override": True}}
        signed = prepared and verdict_mac.stamp_manual_override(finding)
        report(prepared=prepared, first=first, later=launch(),
               counts=bool(signed and verdict_mac.verified_manual_override(finding)))
    """, tmp_path)
    assert facts == {"prepared": findings, "first": 0, "later": 0, "counts": findings,
                     "failed": False}
