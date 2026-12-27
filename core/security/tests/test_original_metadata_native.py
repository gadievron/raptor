"""Opt-in installed-filter checks; require separate native resource admission.

No seccomp module is imported or availability-probed during collection. The environment switch
is only test selection, never production authority or a successful admission.
Only explicitly owned synthetic files/aliases/FDs are passed to raw syscalls.
"""

import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or os.environ.get("RAPTOR_TEST_KEY_METADATA_NATIVE") != "1",
    reason="requires explicit native metadata profile admission",
)

# Independent case inventory, not generated from the production deny list.
_NAMES = (
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "lchown", "fchown", "fchownat",
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat",
    "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
)


_WORKER = r'''
import ctypes
import errno
import json
import os
from pathlib import Path
import sys

root, directory, mode, required_text, expected_text = sys.argv[1:]
required = required_text == "1"
directory = Path(directory)
expected_objects = json.loads(expected_text)

# The original ctypes.util lookup may query the loader cache. Never let a
# cache miss silently widen this finite test into gcc/cc/ld/objdump execution.
# This is a cooperative test-resource guard, not native confinement proof.
def resource_event(event, args):
    if event in ("subprocess.Popen", "os.posix_spawn", "os.exec"):
        executable, argv = args[:2]
        if (executable not in ("/sbin/ldconfig", "/usr/sbin/ldconfig")
                or not isinstance(argv, (list, tuple))
                or list(argv) != [executable, "-p"]):
            raise PermissionError("native test executable discovery is outside its finite scope")
    elif event == "os.system" or event.startswith((
            "socket.connect", "socket.getaddrinfo", "socket.gethostby")):
        raise PermissionError("native metadata test does not authorize network/NSS discovery")

sys.addaudithook(resource_event)
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.restype = ctypes.c_int
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                       ctypes.c_ulong, ctypes.c_ulong]
# This worker intentionally tests a fatal filter action. Suppress core dumping
# before product imports/probes and verify it; do not invoke host core handlers.
if libc.prctl(4, 0, 0, 0, 0) != 0 or libc.prctl(3, 0, 0, 0, 0) != 0:
    os.write(1, b'{"status":"unqualified","reason":"nondumpable setup failed"}\n')
    os._exit(3)
from core.sandbox import seccomp as policy, state
from core.security._journal_refusal import JournalProtectionRefused

assert Path(policy.__file__).resolve() == Path(root) / "core/sandbox/seccomp.py"
names = (
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "lchown", "fchown", "fchownat",
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat",
    "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
)

def report(data, code):
    encoded = json.dumps(data, sort_keys=True).encode("ascii") + b"\n"
    if len(encoded) > 16384:
        os._exit(124)
    os.write(1, encoded)
    os._exit(code)

try:
    apply = policy._make_seccomp_preexec(
        "full", audit_mode=mode in ("audit", "observe"), observe_mode=mode == "observe",
        deny_metadata_mutation=required,
    )
except JournalProtectionRefused as error:
    report({"status": "unqualified", "reason": str(error)}, 3)
if apply is None:
    report({"status": "unqualified", "reason": "filter unavailable"}, 3)

lib = state._libseccomp_cache
numbers = {name: lib.seccomp_syscall_resolve_name(name.encode("ascii")) for name in names}
if any(number < 0 for number in numbers.values()):
    report({"status": "unqualified", "reason": "unresolved native case"}, 3)
libc.syscall.restype = ctypes.c_long

# Observe the actual function-owner mappings, not the CDLL's bare-name label.
# This validates image identity after allowed initialization, not authority to
# perform that initialization or protection against a hostile host/root.
with open("/proc/self/maps", "rb") as maps_file:
    raw_maps = maps_file.read(1048577)
if len(raw_maps) > 1048576:
    report({"status": "unqualified", "reason": "mapped-image bound exceeded"}, 3)
mapped = {}
for name, symbol in (("libseccomp", lib.seccomp_init), ("libc", libc.syscall)):
    address = ctypes.cast(symbol, ctypes.c_void_p).value
    matches = []
    for line in raw_maps.decode("ascii").splitlines():
        fields = line.split(None, 5)
        start, end = (int(value, 16) for value in fields[0].split("-"))
        if start <= address < end:
            matches.append(fields)
    if len(matches) != 1 or len(matches[0]) != 6 or matches[0][5].endswith(" (deleted)"):
        report({"status": "unqualified", "reason": "function image not uniquely file-backed"}, 3)
    fields = matches[0]
    path = str(Path(fields[5]).resolve(strict=True))
    info = os.stat(path)
    observed = {"resolved": path, "dev": info.st_dev, "ino": info.st_ino,
                "bytes": info.st_size, "mode": oct(info.st_mode & 0o7777),
                "observed_uid": info.st_uid, "observed_gid": info.st_gid}
    expected = expected_objects[name]
    device = tuple(int(value, 16) for value in fields[3].split(":"))
    if (any(observed[key] != expected[key] for key in observed)
            or int(fields[4]) != info.st_ino
            or device != (os.major(info.st_dev), os.minor(info.st_dev))):
        report({"status": "unqualified", "reason": "mapped image differs from pinned input"}, 3)
    mapped[name] = observed
with open(directory / "mapped-runtime.json", "x", encoding="ascii") as mapping_file:
    json.dump(mapped, mapping_file, sort_keys=True)
    mapping_file.write("\n")
uid, gid = os.geteuid(), os.getegid()  # No account/NSS lookup.
attribute = ctypes.c_char_p(b"user.raptor_metadata_native")
value = ctypes.create_string_buffer(b"after")

# Linux UAPI linux/xattr.h: aligned u64 value, u32 size, u32 flags.
class XattrArgs(ctypes.Structure):
    _fields_ = [("value", ctypes.c_uint64), ("size", ctypes.c_uint32),
                ("flags", ctypes.c_uint32)]

xargs = XattrArgs(ctypes.addressof(value), 5, 0)
assert ctypes.sizeof(xargs) == 16
directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
records = []
for name in names:
    leaf = directory / name
    leaf.write_bytes(b"synthetic metadata fixture, not a real key")
    leaf.chmod(0o600)
    alias = directory / (name + ".alias")
    os.link(leaf, alias)
    if "xattr" in name:
        try:
            os.setxattr(leaf, "user.raptor_metadata_native", b"before")
        except OSError as error:
            report({"status": "unqualified", "reason": "owned xattr seed failed",
                    "errno": error.errno}, 3)
    fd = os.open(leaf, os.O_RDONLY | os.O_CLOEXEC)
    absolute = ctypes.c_char_p(os.fsencode(alias))
    relative = ctypes.c_char_p(os.fsencode(alias.name))
    if name == "chmod":
        args = (absolute, ctypes.c_long(0o640))
    elif name == "fchmod":
        args = (ctypes.c_long(fd), ctypes.c_long(0o640))
    elif name in ("fchmodat", "fchmodat2"):
        args = (ctypes.c_long(directory_fd), relative, ctypes.c_long(0o640))
        if name == "fchmodat2":
            args += (ctypes.c_long(0),)
    elif name in ("chown", "lchown"):
        args = (absolute, ctypes.c_long(uid), ctypes.c_long(gid))
    elif name == "fchown":
        args = (ctypes.c_long(fd), ctypes.c_long(uid), ctypes.c_long(gid))
    elif name == "fchownat":
        args = (ctypes.c_long(directory_fd), relative, ctypes.c_long(uid),
                ctypes.c_long(gid), ctypes.c_long(0))
    elif name in ("setxattr", "lsetxattr", "fsetxattr"):
        target = ctypes.c_long(fd) if name == "fsetxattr" else absolute
        args = (target, attribute, ctypes.cast(value, ctypes.c_void_p),
                ctypes.c_long(5), ctypes.c_long(0))
    elif name == "setxattrat":
        args = (ctypes.c_long(directory_fd), relative, ctypes.c_long(0),
                attribute, ctypes.byref(xargs), ctypes.c_long(ctypes.sizeof(xargs)))
    elif name == "removexattrat":
        args = (ctypes.c_long(directory_fd), relative, ctypes.c_long(0), attribute)
    else:
        target = ctypes.c_long(fd) if name == "fremovexattr" else absolute
        args = (target, attribute)
    records.append((name, numbers[name], args))

x32_record = next(record for record in records if record[0] == "fchmod")
x32_number = ctypes.c_long(x32_record[1] | 0x40000000)
x32_args = x32_record[2]

# All handles/buffers/imports/fixtures are prepared before filter installation.
# No tracer is required for these cases: the intended metadata probes, write
# and exit_group are outside the remaining TRACE set. Python allocation may
# additionally use ordinary allocator syscalls. A mistaken metadata TRACE
# downgrade yields ENOSYS rather than EPERM, as in the original audit tests.
json.dumps({"warm": True})
apply()
if mode == "x32":
    os.write(1, b"x32-probe-ready\n")
    result = libc.syscall(x32_number, *x32_args)
    report({"status": "unexpected-x32-return", "result": result,
            "errno": ctypes.get_errno()}, 0)
results = []
for name, number, args in records:
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *args)
    results.append({"name": name, "result": result, "errno": ctypes.get_errno()})
report({"status": "observed", "required": required, "mode": mode, "rows": results}, 0)
'''


def _verify_runtime_resources(resources):
    """Check sealed static inputs before/after each returned native worker.

    These test observations do not authorize a run or certify a hostile host.
    A worker timeout/failure never qualifies as successful enforcement.
    """
    assert len(resources) == len({row["resolved"] for row in resources}) == 11
    for row in resources:
        path = Path(row["resolved"])
        assert path.is_absolute() and path.resolve(strict=True) == path
        assert 0 < row["bytes"] <= 32 * 1024 * 1024
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            assert stat.S_ISREG(before.st_mode)
            observed = {"dev": before.st_dev, "ino": before.st_ino,
                        "bytes": before.st_size, "mode": oct(stat.S_IMODE(before.st_mode)),
                        "observed_uid": before.st_uid, "observed_gid": before.st_gid}
            assert observed == {key: row[key] for key in observed}
            data = stream.read(row["bytes"] + 1)
            after = os.fstat(stream.fileno())
        assert len(data) == row["bytes"]
        assert hashlib.sha256(data).hexdigest() == row["sha256"]
        for field in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns"):
            assert getattr(before, field) == getattr(after, field)


def _observe(tmp_path, mode, required, *, expected_signal=None):
    import resource

    # Check the real inherited cap without changing it. The opt-in flag alone
    # cannot authorize unbounded stdout/stderr files or a native test phase.
    limits = resource.getrlimit(resource.RLIMIT_FSIZE)
    assert all(0 < limit <= 8 * 1024 * 1024 for limit in limits), (
        "native metadata profile requires inherited soft/hard file limits <=8MiB")
    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0), (
        "native metadata profile requires inherited core limits of zero")
    root = Path(__file__).resolve().parents[3]
    pins_path = Path(os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_PINS"]).resolve(strict=True)
    assert pins_path.is_relative_to(root / "out"), "test resource inputs must be explicitly owned"
    with pins_path.open("rb") as pins_file:
        pins_bytes = pins_file.read(65537)
    assert len(pins_bytes) <= 65536
    assert hashlib.sha256(pins_bytes).hexdigest() == os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_SHA256"]
    pins = json.loads(pins_bytes)
    expected_objects = pins["mapped_objects"]
    assert set(expected_objects) == {"libseccomp", "libc"}
    _verify_runtime_resources(pins["resources"])
    directory = tmp_path / (mode + ("-required" if required else "-baseline"))
    directory.mkdir(mode=0o700)
    stdout = directory / "worker.stdout"
    stderr = directory / "worker.stderr"
    with standalone_cli_env(env=os.environ) as env:
        env["PYTHONPATH"] = str(root)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with stdout.open("wb") as out, stderr.open("wb") as err:
            result = run_in_process_group(
                [sys.executable, "-B", "-S", "-c", _WORKER, str(root),
                 str(directory), mode, "1" if required else "0",
                 json.dumps(expected_objects, sort_keys=True)],
                timeout=8, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            )
    _verify_runtime_resources(pins["resources"])
    with stdout.open("rb") as stream:
        raw = stream.read(16385)
    assert len(raw) <= 16384, "native worker output exceeded its declared bound"
    expected_returncode = -expected_signal if expected_signal is not None else 0
    assert result.returncode == expected_returncode, (
        "native metadata result UNQUALIFIED (not a denial pass): "
        + str(result.returncode) + " " + raw.decode("ascii", "replace"))
    with (directory / "mapped-runtime.json").open("rb") as mapping_file:
        mapping_bytes = mapping_file.read(16385)
    assert len(mapping_bytes) <= 16384
    actual_objects = json.loads(mapping_bytes)
    assert set(actual_objects) == set(expected_objects)
    for name, observed in actual_objects.items():
        assert set(observed) == {"resolved", "dev", "ino", "bytes", "mode", "observed_uid", "observed_gid"}
        assert observed == {key: expected_objects[name][key] for key in observed}
    if expected_signal is not None:
        assert raw == b"x32-probe-ready\n", "worker did not reach the tagged probe after installation"
        return directory, []
    data = json.loads(raw)
    assert data["status"] == "observed"
    assert data["required"] is required and data["mode"] == mode
    assert [row["name"] for row in data["rows"]] == list(_NAMES)
    return directory, data["rows"]


@pytest.mark.parametrize("mode", ["default", "audit", "observe"])
def test_installed_metadata_denies_require_successful_owned_baseline(tmp_path, mode):
    baseline_dir, baseline = _observe(tmp_path, "default", False)
    protected_dir, protected = _observe(tmp_path, mode, True)
    for before, after in zip(baseline, protected, strict=True):
        name = before["name"]
        assert before["result"] == 0, (
            "native case UNQUALIFIED; no successful original baseline: " + repr(before))
        assert after == {"name": name, "result": -1, "errno": errno.EPERM}
        before_path, after_path = baseline_dir / name, protected_dir / name
        assert after_path.stat().st_nlink == 2
        if "chmod" in name:
            assert stat.S_IMODE(before_path.stat().st_mode) == 0o640
            assert stat.S_IMODE(after_path.stat().st_mode) == 0o600
        elif "xattr" in name:
            assert os.getxattr(after_path, "user.raptor_metadata_native") == b"before"
            if name.startswith(("set", "lset", "fset")):
                assert os.getxattr(before_path, "user.raptor_metadata_native") == b"after"
            else:
                with pytest.raises(OSError) as caught:
                    os.getxattr(before_path, "user.raptor_metadata_native")
                assert caught.value.errno == errno.ENODATA


def test_installed_filter_terminates_x32_tagged_number_after_ready_marker(tmp_path):
    directory, _rows = _observe(tmp_path, "x32", True, expected_signal=signal.SIGSYS)
    assert stat.S_IMODE((directory / "fchmod").stat().st_mode) == 0o600
