"""Isolated launches beside a live config see only their own minimal /proc."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux procfs")

_ROOT = Path(__file__).resolve().parents[3]
_CONFIG_KEY = "planted-config-key-91c2"
_ENV_KEY = "planted-env-key-47ab"

# Hostile child: report what it can open, and hunt for the planted values.
# They arrive reversed, so its own command line is not a hit.
_HUNT = r'''
import json, os, sys
needles = [v[::-1].encode() for v in sys.argv[1:3]]
def read(path, size=1 << 20):
    try:
        with open(path, "rb", 0) as stream:
            return stream.read(size)
    except OSError:
        return None
try:
    names = sorted(os.listdir("/proc"))
except OSError:
    names = None
hits = []
for pid in [n for n in names or () if n.isdigit()]:
    base = f"/proc/{pid}/"
    for leaf in ("environ", "cmdline", "maps"):
        if any(n in (read(base + leaf) or b"") for n in needles):
            hits.append(base + leaf)
    if pid == str(os.getpid()):
        continue
    for line in (read(base + "maps") or b"").splitlines():
        low, high = (int(v, 16) for v in line.split()[0].split(b"-"))
        try:
            with open(base + "mem", "rb", 0) as mem:
                mem.seek(low)
                if any(n in mem.read(high - low) for n in needles):
                    hits.append(base + "mem")
        except (OSError, ValueError, OverflowError):
            pass
try:
    fds = os.listdir("/proc/1/fd")
except OSError:
    fds = None
grandchild = os.popen("cat /proc/self/maps | wc -l").read().strip()
print(json.dumps({
    "names": names, "hits": hits, "init_fds": fds,
    "init": [p for p in ("environ", "maps", "mem") if read("/proc/1/" + p, 1) is not None],
    "self_maps": bool(read("/proc/self/maps")), "grandchild_maps": grandchild,
    "config": read(sys.argv[3]) is not None,
    "env": any(n.decode() in v for n in needles for v in os.environ.values()),
}))
'''

_WORKER = r'''
import json, os, sys
from core.sandbox import run
from core.sandbox.python_paths import python_tool_paths
work, config, hunt, extra = sys.argv[1:5]
result = run([sys.executable, "-c", hunt, *sys.argv[5:7], config],
             target=work, output=work, cwd=work, block_network=True,
             restrict_reads=True, fake_home=True, capture_output=True, text=True,
             timeout=60, tool_paths=python_tool_paths(sys.executable),
             **json.loads(extra))
sys.stderr.write(result.stderr)
print(result.stdout)
'''


def _launch(tmp_path, **options):
    from core.sandbox import check_mount_available
    if not check_mount_available():
        pytest.skip("needs the mount-namespace sandbox")
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    config = private / "models.json"
    config.write_text(json.dumps({"models": [], "note": _CONFIG_KEY}))
    config.chmod(0o600)
    work = tmp_path / "work"
    work.mkdir()
    env = {**os.environ, "RAPTOR_CONFIG": str(config), "PYTHONPATH": str(_ROOT),
           "ANTHROPIC_API_KEY": _ENV_KEY}
    # A fresh process: guarded launches seal process-wide key state.
    done = subprocess.run(
        [sys.executable, "-c", _WORKER, str(work), str(config), _HUNT,
         json.dumps(options), _CONFIG_KEY[::-1], _ENV_KEY[::-1]],
        env=env, cwd=_ROOT, capture_output=True, text=True, timeout=90, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_isolated_launch_reads_only_its_own_processes(tmp_path):
    seen = _launch(tmp_path, require_fresh_procfs=True)
    assert seen["self_maps"] is True
    assert int(seen["grandchild_maps"]) > 0
    assert {n for n in seen["names"] if not n.isdigit()} == {"self", "thread-self"}
    assert not {str(os.getpid()), str(os.getppid())} & set(seen["names"])


def test_hostile_child_finds_no_planted_key(tmp_path):
    seen = _launch(tmp_path, require_fresh_procfs=True, profile="frida")
    assert seen["self_maps"] is True  # the hunt really had a procfs to search
    assert seen["hits"] == []
    assert seen["init"] == [] and seen["init_fds"] is None
    assert seen["config"] is False and seen["env"] is False


@pytest.mark.parametrize("options", [
    {}, {"require_fresh_procfs": True, "omit_proc_reads": True},
], ids=["not-requested", "omitted"])
def test_proc_stays_withheld_unless_requested(tmp_path, options):
    seen = _launch(tmp_path, **options)
    assert seen["names"] is None and seen["self_maps"] is False
