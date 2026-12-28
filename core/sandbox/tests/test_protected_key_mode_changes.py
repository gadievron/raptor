"""chmod under live credential protection: own outputs only, never the credential.

Launches with live credentials seal process-wide state, so each native case
runs in its own fresh process and nothing here resets that state.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox import mount_ns
from core.sandbox import seccomp as policy
from core.security._journal_refusal import JournalProtectionRefused
from core.testing.module_views import module_function_view
from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]
_MODE_FAMILY = {"chmod", "fchmod", "fchmodat", "fchmodat2"}

_WORKER = r'''
import json, sys
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
from core.security import mac_key
steps = json.loads(sys.argv[1])
results = []
for step in steps:
    try:
        done = run(step["cmd"], target=step["target"], output=step["output"],
                   readable_paths=step.get("readable"), block_network=True,
                   restrict_reads=True, capture_output=True, text=True, timeout=60)
        results.append({"rc": done.returncode, "out": done.stdout, "err": done.stderr})
    except SandboxSetupError as error:
        results.append({"refused": str(error)})
print(json.dumps({"results": results, "live": bool(mac_key._NORMAL_DENIAL_RECORDS)}))
'''

_PROBE = r'''
import errno, json, os, sys
config, target_file, own = sys.argv[1:]
def attempt(operation):
    try:
        operation()
    except OSError as error:
        return errno.errorcode[error.errno]
    return "ok"
def through_descriptor():
    descriptor = os.open(target_file, os.O_RDONLY)
    try:
        os.fchmod(descriptor, 0o666)
    finally:
        os.close(descriptor)
open(own, "w").close()
print(json.dumps({
    "own": attempt(lambda: os.chmod(own, 0o755)),
    "own_mode": os.stat(own).st_mode & 0o7777,
    "own_chown": attempt(lambda: os.chown(own, -1, -1)),
    "own_setxattr": attempt(lambda: os.setxattr(own, "user.raptor_fixture", b"x")),
    "target": attempt(lambda: os.chmod(target_file, 0o666)),
    "target_fd": attempt(through_descriptor),
    "config": attempt(lambda: os.chmod(config, 0o666)),
    "config_dir": attempt(lambda: os.chmod(os.path.dirname(config), 0o777)),
    "config_read": attempt(lambda: open(config).close()),
}))
'''


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def layout(tmp_path):
    for name in ("target", "output", "private"):
        (tmp_path / name).mkdir(mode=0o700)
    config = tmp_path / "private" / "models.json"
    config.write_text('{"models": []}')
    config.chmod(0o600)
    (tmp_path / "target" / "input.c").write_text("int main(void){return 42;}\n")
    (tmp_path / "target" / "input.c").chmod(0o600)
    return tmp_path


def _launch(layout, *steps):
    if sys.platform != "linux":
        pytest.skip("Linux sandbox lane")
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()
            and policy.check_seccomp_available()):
        pytest.skip("requires mount namespaces, Landlock and seccomp")
    with standalone_cli_env() as env:
        env.update(RAPTOR_CONFIG=str(layout / "private" / "models.json"),
                   PYTHONPATH=str(_REPO))
        done = subprocess.run(
            [sys.executable, "-c", _WORKER, json.dumps(steps)], cwd=_REPO, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout.splitlines()[-1])
    return report


def _step(layout, cmd, **overrides):
    return {"cmd": cmd, "target": str(layout / "target"),
            "output": str(layout / "output"), **overrides}


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not installed")
def test_compiled_output_runs_with_live_config(layout):
    binary = str(layout / "output" / "prog")
    report = _launch(
        layout,
        _step(layout, ["gcc", "-o", binary, str(layout / "target" / "input.c")]),
        _step(layout, [binary]),
    )
    assert report["live"], "the config was never protected; the case proves nothing"
    compiled, ran = report["results"]
    assert compiled.get("rc") == 0, compiled
    assert ran.get("rc") == 42, ran


def test_child_cannot_reach_credential_or_readonly_metadata(layout):
    config = layout / "private" / "models.json"
    source = layout / "target" / "input.c"
    report = _launch(layout, _step(layout, [
        "/usr/bin/python3", "-I", "-S", "-c", _PROBE,
        str(config), str(source), str(layout / "output" / "own")]))
    assert report["live"]
    (result,) = report["results"]
    assert result.get("rc") == 0, result
    seen = json.loads(result["out"])
    assert (seen["own"], seen["own_mode"]) == ("ok", 0o755)
    assert seen["own_chown"] == seen["own_setxattr"] == "EPERM"
    # The mount refuses these; Landlock would not have.
    assert seen["target"] == seen["target_fd"] == "EROFS"
    for name in ("config", "config_dir", "config_read"):
        assert seen[name] != "ok", (name, seen)
    assert _mode(config) == 0o600
    assert _mode(config.parent) == 0o700
    assert _mode(source) == 0o600


@pytest.mark.parametrize("grant", ["output", "target", "readable", "ancestor"])
def test_credential_directory_is_never_granted(layout, grant):
    private = str(layout / "private")
    overrides = {"readable": {"readable": [private]},
                 "ancestor": {"output": str(layout)}}.get(grant, {grant: private})
    report = _launch(layout, _step(layout, ["/bin/true"], **overrides))
    assert "refused" in report["results"][0], report
    assert _mode(layout / "private" / "models.json") == 0o600


def test_hardlinked_credential_refuses_launch(layout):
    os.link(layout / "private" / "models.json", layout / "output" / "alias")
    report = _launch(layout, _step(layout, ["/bin/true"]))
    assert "refused" in report["results"][0], report


def test_mode_allowance_releases_only_the_chmod_family():
    def resolve(name):
        return 10 + policy._KEY_METADATA_MUTATIONS.index(name)

    strict = policy._key_metadata_rule_plan(resolve, 0xC000003E)
    scoped = policy._key_metadata_rule_plan(resolve, 0xC000003E, allow_mode_changes=True)
    assert {rule[0] for rule in strict} == set(policy._KEY_METADATA_MUTATIONS)
    assert set(strict) - set(scoped) == {r for r in strict if r[0] in _MODE_FAMILY}
    assert not {rule[0] for rule in scoped} & _MODE_FAMILY


@pytest.mark.parametrize("value", [None, 0, 1, "true"])
def test_mode_allowance_cannot_be_coerced(value):
    with pytest.raises(JournalProtectionRefused, match="explicit"):
        policy._make_seccomp_preexec("full", deny_metadata_mutation=True,
                                     allow_mode_changes=value)


class _PastBinds(Exception):
    pass


@pytest.mark.parametrize("protected", [False, True])
@pytest.mark.parametrize("kind", ["target", "readable"])
def test_failed_readonly_remount_is_fatal_only_under_protection(
        tmp_path, monkeypatch, kind, protected):
    """Landlock does not mediate chmod, so it is no backstop for these binds."""
    if not hasattr(os, "O_PATH"):  # The simulated mounts also run on macOS.
        monkeypatch.setattr(os, "O_PATH", 0, raising=False)
    monkeypatch.chdir(tmp_path)  # The simulated setup changes this process's folder.
    source = tmp_path / "source"
    source.mkdir()
    failed = []

    def mount(src, target, filesystem, flags=0, data=None):
        if flags & mount_ns.MS_REMOUNT and target.endswith(str(source)):
            failed.append(target)
            raise OSError(1, "owned remount fault")

    def finished(*_args, **_kwargs):
        raise _PastBinds

    view = module_function_view(mount_ns, bindings={
        "_mount": mount, "_mount_minimal_dev": lambda root: None,
        "_SYSTEM_RO_DIRS": (), "warn_post_fork": lambda message: None,
        "_bind_pinned_source": lambda *args, **kwargs: None,
        "_pivot_root": finished, "_mask_protected_read_files": finished,
    })
    with pytest.raises(OSError if protected else _PastBinds):
        view.setup_mount_ns(
            str(source) if kind == "target" else None, None,
            extra_ro_paths=[str(source)] if kind == "readable" else None,
            root_path=str(tmp_path / "root"), fresh_netns=True,
            rw_submounts_ok=True, require_target_ro=False,
            protected_key_view=protected)
    assert failed
