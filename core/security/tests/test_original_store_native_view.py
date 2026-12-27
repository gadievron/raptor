"""Genuine original selection in a private synthetic account/root view.

Namespace uid0 belongs only to trusted fixture setup. This does not admit a
protected target or enable the CLI. Original selector/issuer functions and
both incomplete-execution stops are used unchanged.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.security.tests.test_original_metadata_native import _verify_runtime_resources
from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or os.environ.get("RAPTOR_TEST_ORIGINAL_STORE_VIEW") != "1",
    reason="requires the bounded private synthetic account-view profile",
)


_CLI_PACKAGE_NAMES = frozenset({"requests", "pydantic", "openai", "yaml"})


def _cli_packages_input(source):
    """Load only the separately sealed package resource manifest."""
    import stat

    path = Path(os.environ["RAPTOR_TEST_CLI_PACKAGE_INPUT"])
    expected = os.environ["RAPTOR_TEST_CLI_PACKAGE_SHA256"]
    assert path.is_absolute() and path == source / "out/key-current-inputs/CLI-PACKAGES.json"
    parent = path.parent.lstat()
    assert stat.S_ISDIR(parent.st_mode) and not path.parent.is_symlink()
    assert parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    assert before.st_uid == os.geteuid() and before.st_nlink == 1
    assert stat.S_IMODE(before.st_mode) == 0o444 and 0 < before.st_size <= 65536
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        opened = os.fstat(stream.fileno())
        assert (opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino)
        raw = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
    assert len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == expected
    assert all(getattr(before, field) == getattr(after, field) for field in
               ("st_dev", "st_ino", "st_size", "st_mode", "st_uid", "st_gid", "st_mtime_ns", "st_ctime_ns"))
    manifest = json.loads(raw)
    assert type(manifest) is dict and set(manifest) == {"version", "packages"}
    assert type(manifest["version"]) is int and manifest["version"] == 1
    packages = manifest["packages"]
    assert type(packages) is dict and set(packages) == _CLI_PACKAGE_NAMES
    for pair in packages.values():
        assert type(pair) is list and len(pair) == 2
        directory, digest = pair
        assert type(directory) is str and Path(directory).is_absolute()
        assert Path(directory).resolve(strict=True) == Path(directory)
        assert type(digest) is str and len(digest) == 64
        assert all(char in "0123456789abcdef" for char in digest)
    return packages


_WORKER = r'''
import ctypes, json, os, signal, stat, sys, traceback
from pathlib import Path
source, fixture, case = sys.argv[1:4]
selected_context = case in {
    "selected-public-context-native", "selected-public-context-fault-ordinary",
    "selected-public-context-fault-budget", "selected-public-context-fault-interrupt",
    "selected-public-context-proc-refusal", "selected-public-context-metadata-integrity",
}
selected_cli = case in ("selected-record-cli-clean", "selected-record-cli-secret-body",
                        "selected-record-cli-models-body", "selected-record-cli-secret-source")
selected_native = case == "selected-nonroot-native" or selected_context or selected_cli
cache_input = json.loads(sys.argv[4]) if case.startswith("policy-") or selected_native else None
mapping_input = json.loads(sys.argv[5]) if selected_native else None
# Plain resource observations only. The kernel/helper, not this input, must
# authorize the second host UID. No fallback values or helper discovery.
if selected_native:
    assert set(mapping_input) == {"version", "parent_uid", "parent_gid", "delegated_uid", "helper", "runtime_view"}
    assert type(mapping_input["version"]) is int and mapping_input["version"] == 1
    assert all(type(mapping_input[k]) is int and 0 <= mapping_input[k] < 2**32 - 1
               for k in ("parent_uid", "parent_gid", "delegated_uid"))
    assert mapping_input["parent_uid"] == os.getuid() == os.geteuid() != 0
    assert mapping_input["parent_gid"] == os.getgid() == os.getegid()
    assert mapping_input["delegated_uid"] not in (0, mapping_input["parent_uid"])
selected_exec_argv = None
cli_exec_argv = None
cli_attempts = []
cli_spawn_attempts = []
CLI_PACKAGES = json.loads(sys.argv[6]) if selected_cli else None
if selected_cli:
    assert type(CLI_PACKAGES) is dict and set(CLI_PACKAGES) == {"requests", "pydantic", "openai", "yaml"}
    for pair in CLI_PACKAGES.values():
        assert type(pair) is list and len(pair) == 2
        directory, digest = pair
        assert type(directory) is str and Path(directory).is_absolute()
        assert Path(directory).resolve(strict=True) == Path(directory)
        assert type(digest) is str and len(digest) == 64
        assert all(char in "0123456789abcdef" for char in digest)
helper_attempts = []
helper_spawn_attempts = []
source, fixture = Path(source), Path(fixture)
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                      ctypes.c_ulong, ctypes.c_char_p]
libc.mount.restype = ctypes.c_int
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                       ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int
# This fresh worker contains no key state. Its child mapping files must remain
# caller-owned until the original unprivileged mapper finishes. Do not lower
# dumpability before that handshake or relax an inherited nondumpable posture.
if libc.prctl(3, 0, 0, 0, 0) != 1:
    raise RuntimeError("fresh fixture worker is unavailable for own-ID mapping")

def mount(src, dst, kind=None, flags=0, data=None):
    args = [None if value is None else os.fsencode(value)
            for value in (src, dst, kind)]
    if libc.mount(*args, flags, None if data is None else data.encode("ascii")) != 0:
        raise OSError(ctypes.get_errno(), "owned fixture mount failed", str(dst))

denied_effects = []
allowed_loader_queries = []
def no_external_effect(event, args):
    if (case.startswith("policy-") or selected_native) and event in {"subprocess.Popen", "os.posix_spawn", "os.exec"}:
        executable, argv = args[:2]
        if (executable in {"/sbin/ldconfig", "/usr/sbin/ldconfig"}
                and isinstance(argv, (list, tuple)) and list(argv) == [executable, "-p"]):
            allowed_loader_queries.append((event, executable))
            if len(allowed_loader_queries) <= 8:
                return
    if selected_native and event == "subprocess.Popen":
        executable, argv = args[:2]
        expected = [mapping_input["helper"]["resolved"], str(child),
                    "0", str(mapping_input["parent_uid"]), "1",
                    "1000", str(mapping_input["delegated_uid"]), "1"]
        if executable == expected[0] and isinstance(argv, (list, tuple)) and list(argv) == expected:
            helper_attempts.append(tuple(expected))
            if len(helper_attempts) == 1:
                return
    if selected_native and event == "os.posix_spawn":
        executable, argv = args[:2]
        expected = [mapping_input["helper"]["resolved"], str(child),
                    "0", str(mapping_input["parent_uid"]), "1",
                    "1000", str(mapping_input["delegated_uid"]), "1"]
        if executable == expected[0] and isinstance(argv, (list, tuple)) and list(argv) == expected:
            # Python may implement the one Popen intent using posix_spawn.
            # No standalone/repeated spawn or second helper intent is allowed.
            helper_spawn_attempts.append(tuple(expected))
            if helper_attempts == [tuple(expected)] and len(helper_spawn_attempts) == 1:
                return
    if selected_cli and cli_exec_argv is not None and event in {"subprocess.Popen", "os.posix_spawn"}:
        executable, argv = args[:2]
        if executable == cli_exec_argv[0] and isinstance(argv, (list, tuple)) and list(argv) == cli_exec_argv:
            if event == "subprocess.Popen":
                cli_attempts.append(tuple(cli_exec_argv))
                if len(cli_attempts) == 1:
                    return
            else:
                cli_spawn_attempts.append(tuple(cli_exec_argv))
                if cli_attempts == [tuple(cli_exec_argv)] and len(cli_spawn_attempts) == 1:
                    return
    if selected_native and event == "os.exec" and selected_exec_argv is not None:
        executable, argv = args[:2]
        if executable == selected_exec_argv[0] and list(argv) == selected_exec_argv:
            return  # Only this own benign target; no general exec permission.
    if (event.startswith(("subprocess.", "socket.connect", "socket.getaddrinfo", "socket.gethostby"))
            or event in {"os.system", "os.posix_spawn", "os.exec"}):
        denied_effects.append(event)
        raise PermissionError("account-view fixture does not admit external execution or lookup")
sys.addaudithook(no_external_effect)

ready_r, ready_w = os.pipe()
go_r, go_w = os.pipe()
child = os.fork()  # Fresh interpreter, before product imports/threads/owners.
if child == 0:
    try:
        os.close(ready_r)
        os.close(go_w)
        os.unshare(0x10000000 | 0x00020000
                   | (0x40000000 if selected_native else 0))  # NEWUSER | NEWNS | selected NEWNET
        os.write(ready_w, b"R")
        os.close(ready_w)
        if os.read(go_r, 1) != b"G":
            raise RuntimeError("original own-ID mapping did not finish")
        os.close(go_r)
        if selected_native:
            def map_rows(name):
                raw = Path("/proc/self/" + name).read_bytes()
                assert 0 < len(raw) <= 4096
                return [tuple(map(int, row.split())) for row in raw.splitlines()]
            assert map_rows("uid_map") == [(0, mapping_input["parent_uid"], 1),
                                           (1000, mapping_input["delegated_uid"], 1)]
            assert map_rows("gid_map") == [(0, mapping_input["parent_gid"], 1)]
            assert Path("/proc/self/setgroups").read_bytes() == b"deny\n"
            inherited_mapped_groups = tuple(os.getgroups())
        if (libc.prctl(4, 0, 0, 0, 0) != 0
                or libc.prctl(3, 0, 0, 0, 0) != 0):
            raise OSError(ctypes.get_errno(), "fixture nondumpability setup failed")
        assert (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) == (0, 0, 0, 0)
        if case == "pinned-directory-projection" or selected_native:
            # This branch alone creates an authentic PID namespace BEFORE
            # product imports or synthetic key construction. The original
            # first child becomes only its trusted supervisor/reaper.
            os.unshare(0x20000000)  # CLONE_NEWPID, affects subsequent child.
            life_r, life_w = os.pipe()
            init_pid = os.fork()
            if init_pid != 0:
                os.close(life_r)
                try:
                    try:
                        waited, init_status = os.waitpid(init_pid, 0)
                        assert waited == init_pid
                    except BaseException:
                        # This remains our unreaped direct child, never a
                        # guessed/recycled PID. Do not abandon it on failure.
                        try:
                            os.kill(init_pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        try:
                            os.waitpid(init_pid, 0)
                        except ChildProcessError:
                            pass
                        raise
                finally:
                    os.close(life_w)
                if os.WIFEXITED(init_status):
                    os._exit(os.WEXITSTATUS(init_status))
                if os.WIFSIGNALED(init_status):
                    # No product/key state ever entered this supervisor.
                    # Preserve terminal signal status, with nondumpability
                    # already enforced above and inherited core limits zero.
                    terminal_signal = os.WTERMSIG(init_status)
                    if terminal_signal not in (signal.SIGKILL, signal.SIGSTOP):
                        signal.signal(terminal_signal, signal.SIG_DFL)
                    os.kill(os.getpid(), terminal_signal)
                    os._exit(128 + terminal_signal)
                raise RuntimeError("trusted PID1 did not return terminal status")
            os.close(life_w)
            if libc.prctl(1, int(signal.SIGKILL), 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "trusted PID1 parent-death binding failed")
            # Close the parent-died-before-prctl race without relying on
            # getppid(), which is zero for this namespace's PID1.
            os.set_blocking(life_r, False)
            try:
                try:
                    alive = os.read(life_r, 1)
                except BlockingIOError:
                    pass  # Sole writer is still the actual supervising child.
                else:
                    assert alive != b"", "trusted PID1 supervisor already exited"
            finally:
                os.close(life_r)
            assert os.getpid() == 1
        mount(None, "/", flags=0x4000 | 0x40000)  # REC | PRIVATE
        root = fixture / "root"
        root.mkdir(mode=0o700)
        mount("tmpfs", root, "tmpfs", flags=2 | 4, data="size=16m,mode=0755")
        root.chmod(0o755)  # Never use tmpfs's permissive default for account authority.
        for directory in ("/usr", "/lib", "/lib64", "/bin", "/sbin", str(source)):
            original = Path(directory)
            if not original.is_dir():
                continue
            destination = root / original.relative_to("/")
            destination.mkdir(parents=True, exist_ok=True)
            if selected_native and original == source:
                # The host-owned private checkout root is0700. Do not chmod
                # its inode or pretend UID1000 can traverse it. Build only
                # OWN tmpfs ancestry and bind the actual original code leaves
                # read-only at the same paths; host source bytes stay intact.
                cursor = destination
                while cursor != root:
                    cursor.chmod(0o755)
                    cursor = cursor.parent
                for name in ("core", "packages", "libexec"):
                    code_source = original / name
                    assert code_source.is_dir() and not code_source.is_symlink()
                    code_view = destination / name
                    code_view.mkdir(mode=0o755)
                    mount(code_source, code_view, flags=0x1000 | 0x4000)
                    mount(None, code_view, flags=0x1000 | 0x20 | 1 | 2 | 4)
                marker_source = original / "pyproject.toml"
                assert marker_source.is_file() and not marker_source.is_symlink()
                marker_view = destination / "pyproject.toml"
                marker_view.touch(exist_ok=False)
                mount(marker_source, marker_view, flags=0x1000)
                mount(None, marker_view, flags=0x1000 | 0x20 | 1 | 2 | 4)
                (destination / "out").mkdir(mode=0o700)
                continue
            mount(original, destination, flags=0x1000 | 0x4000)  # BIND | REC
            mount(None, destination, flags=0x1000 | 0x20 | 1 | 2 | 4)
        if selected_cli:
            # Genuine installed package directories, explicitly supplied by
            # parent static input; original dependency find_spec unchanged.
            import hashlib
            dependency_root = root / "fixture-dependencies"
            dependency_root.mkdir(mode=0o755)
            for name, (directory, digest) in CLI_PACKAGES.items():
                origin = Path(directory)
                initial = origin / "__init__.py"
                assert origin.is_dir() and not origin.is_symlink()
                assert initial.is_file() and not initial.is_symlink()
                before = initial.stat()
                assert 0 < before.st_size <= 1024*1024
                with initial.open("rb") as stream:
                    raw = stream.read(before.st_size+1)
                assert len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == digest
                destination = dependency_root / name
                destination.mkdir(mode=0o755)
                mount(origin, destination, flags=0x1000)
                mount(None, destination, flags=0x1000 | 0x20 | 1 | 2 | 4)
                assert (destination / "__init__.py").stat().st_ino == before.st_ino
                after = initial.stat()
                assert all(getattr(before, field) == getattr(after, field) for field in
                           ("st_dev","st_ino","st_size","st_mode","st_uid","st_gid","st_mtime_ns","st_ctime_ns"))
        # Product logs get their genuine destination in a new private mount;
        # no host checkout/out log file or source is overwritten.
        mount("tmpfs", root / source.relative_to("/") / "out", "tmpfs",
              flags=2 | 4, data="size=16m,mode=0700")
        (root / "dev").mkdir()
        (root / "dev/null").touch()
        mount("/dev/null", root / "dev/null", flags=0x1000)
        if selected_native:
            for name, minor in (("zero",5),("full",7),("random",8),("urandom",9),("tty",0)):
                origin = Path("/dev") / name
                info = origin.stat()
                assert stat.S_ISCHR(info.st_mode)
                assert (os.major(info.st_rdev),os.minor(info.st_rdev)) == ((5,0) if name=="tty" else (1,minor))
                destination = root / "dev" / name
                destination.touch(exist_ok=False)
                mount(origin,destination,flags=0x1000)
        if cache_input is not None:
            import hashlib
            # Copy ONLY the already-declared immutable loader-cache input;
            # no config/account file from the host is discovered or copied.
            assert cache_input["resolved"] == "/etc/ld.so.cache"
            assert 0 < cache_input["bytes"] <= 1024 * 1024
            with open("/etc/ld.so.cache", "rb") as cache_file:
                cache_info = os.fstat(cache_file.fileno())
                assert (cache_info.st_dev, cache_info.st_ino, cache_info.st_size) == (
                    cache_input["dev"], cache_input["ino"], cache_input["bytes"])
                cache_bytes = cache_file.read(cache_input["bytes"] + 1)
            assert len(cache_bytes) == cache_input["bytes"]
            assert hashlib.sha256(cache_bytes).hexdigest() == cache_input["sha256"]
            (root / "etc").mkdir(mode=0o755)
            (root / "etc/ld.so.cache").write_bytes(cache_bytes)
            (root / "etc/ld.so.cache").chmod(0o644)
        if case == "pinned-directory-projection" or selected_native:
            assert os.getpid() == 1
            (root / "proc").mkdir(mode=0o555)
            mount("proc", root / "proc", "proc", flags=2 | 4 | 8)
            assert ctypes.sizeof(ctypes.c_long) == ctypes.sizeof(ctypes.c_void_p) == 8
            libc.fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
            libc.fstatfs.restype = ctypes.c_int
            proc_fd = os.open(root / "proc", os.O_RDONLY | os.O_DIRECTORY
                              | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                # Oversized native-long storage; only the first f_type word
                # is interpreted on this explicitly checked64-bit Linux ABI.
                proc_info = (ctypes.c_long * 32)()
                if libc.fstatfs(proc_fd, ctypes.byref(proc_info)) != 0:
                    raise OSError(ctypes.get_errno(), "own procfs metadata unavailable")
                assert proc_info[0] & 0xFFFFFFFF == 0x9FA0  # PROC_SUPER_MAGIC
            finally:
                os.close(proc_fd)
            assert os.readlink(root / "proc/self") == "1"
        if selected_native:
            # Provide a genuinely fresh outer sysfs in the network namespace
            # owned by this setup userns. The original nested sandbox must
            # still create its OWN fresh sysfs; no host-sysfs bind/fallback.
            (root / "sys").mkdir(mode=0o555)
            mount("sysfs", root / "sys", "sysfs", flags=2 | 4 | 8)
        root_info = root.stat()
        if selected_native:
            # CLONE_NEWUSER refuses a mere chroot whose root differs from
            # its mount namespace root (Linux unshare(2), EPERM). Use a real
            # private mount root, as the original native sandbox does, so
            # its subsequent original nested namespace creation is genuine.
            assert os.uname().machine == "x86_64"  # Sealed runtime ABI.
            (root / ".oldroot").mkdir(mode=0o700)
            os.chdir(root)
            libc.syscall.restype = ctypes.c_long
            if libc.syscall(155, ctypes.c_char_p(b"."), ctypes.c_char_p(b".oldroot")) != 0:
                raise OSError(ctypes.get_errno(), "own fixture pivot_root failed")
            os.chdir("/")
            libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
            libc.umount2.restype = ctypes.c_int
            if libc.umount2(b"/.oldroot", 2) != 0:
                raise OSError(ctypes.get_errno(), "own fixture old-root detach failed")
            Path("/.oldroot").rmdir()
        else:
            os.chroot(root)
            os.chdir("/")  # Do not retain a host cwd outside the view.
        if case == "pinned-directory-projection" or selected_native:
            assert os.getpid() == 1 and os.readlink("/proc/self") == "1"
        actual_root = os.stat("/")
        assert (actual_root.st_dev, actual_root.st_ino) == (root_info.st_dev, root_info.st_ino)
        os.environ.update(HOME="/home/fixture", XDG_DATA_HOME="/selected-data",
                          XDG_CONFIG_HOME="/home/fixture/.config",
                          XDG_CACHE_HOME="/home/fixture/.cache",
                          TMPDIR="/tmp", TEMP="/tmp", TMP="/tmp",
                          USER="fixture", LOGNAME="fixture",
                          RAPTOR_CONFIG="/home/fixture/.config/raptor/models.json")
        for directory in ("/etc", "/home", "/tmp"):
            Path(directory).mkdir(mode=0o755, exist_ok=True)
            info = Path(directory).lstat()
            assert info.st_uid == 0 and stat.S_ISDIR(info.st_mode), (directory, info)
            # mkdir's requested mode is filtered by the inherited umask.
            # These are empty OWN private-view directories, not host paths.
            Path(directory).chmod(0o755)
            info = Path(directory).stat()
            assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755, (directory, info)
        home, config, data = Path("/home/fixture"), Path("/home/fixture/.config/raptor"), Path("/selected-data")
        home.mkdir(mode=0o700)
        (home / ".config").mkdir(mode=0o700)
        config.mkdir(mode=0o700)
        data.mkdir(mode=0o700)
        (data / "raptor").mkdir(mode=0o700)
        passwd = Path("/etc/passwd")
        passwd.write_bytes(b"fixture:x:1000:0:synthetic account:/home/fixture:/bin/false\n"
                           if selected_native else
                           b"fixture:x:0:0:synthetic account:/home/fixture:/bin/false\n")
        passwd.chmod(0o644)
        registration = config / "journal-owner.json"
        if case != "missing-registration":
            registration.write_text(json.dumps({"version": 1, "journal_data_home": str(data)}))
            registration.chmod(0o600)
        models = config / "models.json"
        models.write_bytes(
            b'{"models":[{"provider":"synthetic","model":"fixture",'
            b'"api_key":"SYNTHETIC-NOT-A-CREDENTIAL"}]}\n'
            if case.startswith("policy-models") else b"{}\n")
        models.chmod(0o600)
        key = data / "raptor/unread.key"
        key.write_bytes(b"K" * 32)
        key.chmod(0o644 if case == "unsafe-key" else 0o600)
        if selected_native or case.startswith("policy-") or case in ("artifact-writers", "parent-data-boundary", "parent-append-boundary", "strict-repair-priority", "legacy-unselected-roundtrip", "findings-directory-alias"):
            # Provision before the genuine store inventory is installed.
            journal_key = data / "raptor/journal-mac.key"
            journal_key.write_bytes(b"J" * 32)
            journal_key.chmod(0o600)
            sidecar = data / "raptor/.journal-mac.lock"
            sidecar.touch(exist_ok=False)
            sidecar.chmod(0o600)
        assert os.stat("/").st_uid == os.stat(passwd).st_uid == 0

        if selected_native:
            # CI states expected in-view observations. Hashes outside the view
            # never imply UID0 projection. Unmapped65534 is neither silently
            # accepted nor rejected on its own; require the declared actual
            # view and let original source owner rules make their own checks.
            assert type(mapping_input["runtime_view"]) is list
            assert len(mapping_input["runtime_view"]) == 10
            assert len({r["resolved"] for r in mapping_input["runtime_view"]}) == 10
            for row in mapping_input["runtime_view"]:
                assert set(row)=={"resolved","dev","ino","bytes","mode","uid","gid"}
                info=Path(row["resolved"]).stat()
                assert stat.S_ISREG(info.st_mode)
                assert {"dev":info.st_dev,"ino":info.st_ino,"bytes":info.st_size,
                        "mode":oct(stat.S_IMODE(info.st_mode)),"uid":info.st_uid,"gid":info.st_gid} == {
                        k:row[k] for k in ("dev","ino","bytes","mode","uid","gid")}
            assert Path("/etc/ld.so.cache").stat().st_uid == 0
            # Trusted UID0 setup only. Preserve root/system ownership, then
            # create genuine account-owned objects before any product import.
            for private_root in (home, data):
                for parent, directories, files in os.walk(private_root):
                    os.chown(parent, 1000, 0, follow_symlinks=False)
                    for name in files:
                        os.chown(Path(parent) / name, 1000, 0, follow_symlinks=False)
            Path("/tmp").chmod(0o1777)  # OWN empty tmpfs path; nonroot native setup scratch.
            (Path("/selected-target")).mkdir(mode=0o700)
            (Path("/selected-output")).mkdir(mode=0o700)
            for path in (Path("/selected-target"), Path("/selected-output"),
                         source / "out"):
                os.chown(path, 1000, 0, follow_symlinks=False)
            # Mapping does not erase inherited supplementary groups: unmapped
            # host groups remain visible as the kernel overflow GID. Preserve
            # the actual post-map observation through setup and credential drop;
            # original product owner/permission checks remain authoritative.
            assert tuple(os.getgroups()) == inherited_mapped_groups
            os.setresgid(0, 0, 0)
            os.setresuid(1000, 1000, 1000)
            assert os.getresuid() == (1000, 1000, 1000)
            assert os.getresgid() == (0, 0, 0)
            assert tuple(os.getgroups()) == inherited_mapped_groups
            assert os.stat("/").st_uid == passwd.stat().st_uid == 0
            assert all(p.stat().st_uid == 1000 for p in (home, config, data, key, models, registration))
            # This still-empty trusted interpreter needs ordinary own-ID child
            # map access. Set before imports/secrets; native PID1 later applies
            # its original nondumpability/capability protections unchanged.
            assert libc.prctl(4, 1, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 1

        if case == "selected-public-context-metadata-integrity":
            # Real owned tmpfs baseline, after UID drop but BEFORE any product
            # import/origin/store/normal registration. Unsupported fs/operation
            # fails this fixture UNQUALIFIED; never accepted as policy denial.
            assert os.getuid() == os.geteuid() == 1000
            assert stat.S_IMODE(models.stat().st_mode) == 0o600
            os.chmod(models,0o644)
            assert stat.S_IMODE(models.stat().st_mode) == 0o644
            os.chmod(models,0o600)
            os.chown(models,-1,-1)
            attribute = "user.raptor_integrity_fixture"
            os.setxattr(models,attribute,b"baseline")
            assert os.getxattr(models,attribute) == b"baseline"
            os.removexattr(models,attribute)
            assert attribute not in os.listxattr(models)
            info = models.stat()
            integrity_fields = ("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink",
                                "st_size","st_mtime_ns","st_ctime_ns")
            integrity_snapshot = tuple(getattr(info,name) for name in integrity_fields)
            integrity_attributes = tuple(sorted(os.listxattr(models)))

        sys.path.insert(0, str(source))
        from core.config._journal_account_location import select_local_account_location
        from core.llm.budget_errors import LLMBudgetExceededError
        from core.startup._journal_initial_origin import original_journal_invocation
        from core.startup.journal_owner import (
            select_original_record_owner, require_original_record_source_preconditions,
            OriginalRecordPreconditionRefused,
        )
        from core.security import _private_key_store as store
        from core.security.mac_key import ExistingKeyRefused
        from core.security._journal_execution_policy import (
            refuse_unsupported_original_journal_execution, OriginalJournalExecutionUnsupported,
        )
        def genuine_cli_record_case():
            # Parent scope is original, not authority manufactured for a child.
            # All original material/descriptor/DATA contexts retire before Popen.
            from core.audit.record import append_audit_log
            from core.audit.journal import append_entry, ReviewJournalEntry
            from core.coverage import journal_mac
            from core.audit._record_input import read_original_record_text, read_original_record_bytes
            from core.security import mac_key
            from core.security._journal_child_descriptors import active_scope
            from core.staleness import hash_spans_text
            import subprocess

            clean = case == "selected-record-cli-clean"
            secret_source = case == "selected-record-cli-secret-source"
            file_name = str(data / "raptor/journal-mac.key") if secret_source else "own.py"
            run = Path("/selected-output/cli-run")
            run.mkdir(mode=0o700)
            target = Path("/selected-target")
            source_text = "def f():\n    return 1\n"
            (target / "own.py").write_text(source_text, encoding="utf-8")
            append_audit_log(run, {"action":"context", "key":file_name+":f"}, expected_data_home=data)
            if not clean:
                append_entry(run, ReviewJournalEntry(ts="2000-01-01T00:00:00Z", run_id=run.name,
                    file="sentinel.py", function="sentinel", verdict="error", source_hash="own-sentinel"),
                    expected_data_home=data)
            assert active_scope() is None
            assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
            assert mac_key._NORMAL_PARENT_DATA.get() is None
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            assert journal_mac._verification_context_if_present() is None
            with journal_mac.existing_key_verification(
                    expected_data_home=data, out_dir=run, require_material_custody=True):
                before_audit = read_original_record_bytes(run / ".audit-log.jsonl", out_dir=run, max_bytes=65536)
                before_journal = (None if clean else read_original_record_bytes(
                    run / "review-journal.jsonl", out_dir=run, max_bytes=65536))
                seed = [json.loads(line) for line in before_audit.splitlines()]
                assert len(seed) == 1 and seed[0]["action"] == "context"
                assert journal_mac.verify_audit_log_row(
                    seed[0], seed[0].get("integrity"), journal_mac.audit_log_run_binding(run)) is True
            assert active_scope() is None and mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
            assert store.require_private_store_exclusions() == observed
            # This bootstrap adds no callable policy/owner and changes no CLI
            # function. It runs the actual canonical script/main in a fresh
            # isolated Python process, with a pre-product-import resource hook.
            startup = """import os,runpy,sys
sys.path.insert(0,'/fixture-dependencies')
bad=[]
queries=[]
def effects(event,args):
    if event=='import' and len(args)>1 and isinstance(args[1],str) and args[1].startswith('/fixture-dependencies/') and args[1].endswith('.so'):
        bad.append('package-native-import')
        raise PermissionError('package native extension is outside declared runtime')
    if event=='ctypes.dlopen' and args and isinstance(args[0],str) and args[0].startswith('/fixture-dependencies/'):
        bad.append('package-dlopen')
        raise PermissionError('package dlopen is outside declared runtime')
    if event in ('subprocess.Popen','os.posix_spawn','os.exec'):
        exe,argv=args[:2]
        if exe in ('/sbin/ldconfig','/usr/sbin/ldconfig') and isinstance(argv,(tuple,list)) and list(argv)==[exe,'-p']:
            queries.append((event,exe))
            if len(queries)<=8:return
    if event.startswith(('subprocess.','socket.connect','socket.getaddrinfo','socket.gethostby')) or event in ('os.system','os.posix_spawn','os.exec'):
        bad.append(event)
        raise PermissionError('synthetic CLI effect outside declared scope')
sys.addaudithook(effects)
assert not os.environ.get('CI') and not os.environ.get('RAPTOR_CI')
assert os.environ.get('_RAPTOR_DEP_CHECK')=='1'
sys.argv=sys.argv[1:]
try:
    runpy.run_path(sys.argv[0],run_name='__main__')
finally:
    if bad:os.write(2,('forbidden-cli-effects '+repr(bad[:16])+'\\n').encode('ascii','backslashreplace'))
"""
            global cli_exec_argv
            cli_exec_argv = ["/usr/bin/python3.14", "-I", "-B", "-S", "-c", startup,
                             str(source / "libexec/raptor-audit"), "record",
                             "--out", str(run), "--target", str(target), "--file", file_name,
                             "--function", "f", "--status", "clean", "--line-start", "1", "--line-end", "2"]
            if not clean and not secret_source:
                body_path = models if case == "selected-record-cli-models-body" else key
                cli_exec_argv += ["--body-file", str(body_path)]  # Actual protected synthetic inode.
            # Documented standalone test entry marker (libexec lines47-57),
            # child-only: not a session signature, key/root/issuer/store grant.
            # Original main/bootstrap/selector/custody gates run unchanged.
            scratch = home / ".cli-tmp"
            scratch.mkdir(mode=0o700)
            # Exact synthetic standalone environment: no inherited provider
            # credentials, proxy/session/scratch/install authority or CI skips.
            env = dict(PATH="/usr/bin:/bin", LANG="C", LC_ALL="C", USER="fixture", LOGNAME="fixture",
                       HOME=str(home), XDG_DATA_HOME=str(data), XDG_CONFIG_HOME=str(home/".config"),
                       XDG_CACHE_HOME=str(home/".cache"), XDG_STATE_HOME=str(home/".local/state"),
                       TMPDIR=str(scratch), TEMP=str(scratch), TMP=str(scratch), RAPTOR_CONFIG=str(models),
                       _RAPTOR_TRUSTED="1", RAPTOR_REGISTRY_HOME=str(home/".raptor"),
                       _RAPTOR_DEP_CHECK="1")  # Force ORIGINAL dependency guard ON.
            assert not env.get("_RAPTOR_SCRATCH_AUTH") and not env.get("RAPTOR_SESSION_PID")
            assert not env.get("RAPTOR_SESSION_TOKEN") and not env.get("RAPTOR_INSTALL_PROTECTED")
            capture = Path("/selected-output/cli-capture")
            capture.mkdir(mode=0o700)
            stdout, stderr = capture / "stdout", capture / "stderr"
            with stdout.open("xb") as out, stderr.open("xb") as err:
                process = subprocess.Popen(cli_exec_argv, cwd="/", env=env,
                    stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=False)
                try:
                    code = process.wait(timeout=15)
                except BaseException:
                    from core.sandbox._retirement import retire_parent_resources

                    def kill_owned_cli():
                        if process.poll() is None:
                            process.kill()

                    retire_parent_resources(kill_owned_cli, lambda: process.wait(timeout=3))
                    raise  # Original terminal after all retirement attempts; no retry.
            assert len(cli_attempts) == 1 and len(cli_spawn_attempts) <= 1
            with stdout.open("rb") as stream:
                out = stream.read(16385)
            with stderr.open("rb") as stream:
                err = stream.read(65537)
            assert len(out) <= 16384 and len(err) <= 65536
            if clean:
                assert code == 0, (code, err[:8192])
                assert err == b"", err[:8192]
                assert out.decode("utf-8") == "recorded: own.py:f → Clean\n"
            else:
                assert code == 1, (code, err[:8192])
                assert out == b""  # No ACK or secret payload on stdout.
                assert err == b"ERROR: protected config or store file cannot be record input\n"
                assert b"K"*32 not in out+err and b"J"*32 not in out+err
                assert b"SYNTHETIC-NOT-A-CREDENTIAL" not in out+err
            assert journal_mac._verification_context_if_present() is None
            with journal_mac.existing_key_verification(
                    expected_data_home=data, out_dir=run, require_material_custody=True):
                entries = [json.loads(line) for line in read_original_record_text(
                    run / "review-journal.jsonl", out_dir=run).splitlines()]
                rows = [json.loads(line) for line in read_original_record_text(
                    run / ".audit-log.jsonl", out_dir=run).splitlines()]
                if clean:
                    assert len(entries) == 1 and len(rows) == 2
                    entry = entries[0]
                    assert (entry["file"],entry["function"],entry["verdict"]) == ("own.py","f","clean")
                    expected_hash = hash_spans_text(source_text, [(1,2)])[0]
                    assert expected_hash and entry["source_hash"] == expected_hash
                    assert journal_mac.verify_row(entry, entry.get("integrity")) is True
                    assert [row["action"] for row in rows] == ["context","record"]
                    assert rows[1]["hash"] == expected_hash
                else:
                    assert read_original_record_bytes(run / ".audit-log.jsonl", out_dir=run, max_bytes=65536) == before_audit
                    assert read_original_record_bytes(run / "review-journal.jsonl", out_dir=run, max_bytes=65536) == before_journal
                    assert len(entries) == len(rows) == 1
                    assert entries[0]["file"] == "sentinel.py" and rows[0]["action"] == "context"
                binding = journal_mac.audit_log_run_binding(run)
                for row in rows:
                    assert journal_mac.verify_audit_log_row(row,row.get("integrity"),binding) is True
                    assert journal_mac.verify_audit_log_row(row,row.get("integrity"),binding+"-wrong") is False
            assert store.require_private_store_exclusions() == observed
            assert active_scope() is None and mac_key._NORMAL_DENIAL_ACTIVE is None
            assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
            assert mac_key._NORMAL_PARENT_DATA.get() is None and not mac_key._NORMAL_DENIAL_FAILURE
            result = {"fresh_canonical_cli":True, "strict_g5_breadcrumb_verified":True,
                      "custom_selected_root_used":True, "original_registry_current":True,
                      "parent_custody_retired":True}
            if clean:
                result.update(single_ack=True, both_original_appends_verified=True, original_source_hash=True)
            else:
                result.update(original_input_refusal_diagnostic=True, no_ack_or_secret_echo=True,
                              preseeded_journal_and_audit_unchanged=True)
            return result

        def selected_policy_case():
            # Trusted fixture policy installation only. No target execution,
            # original-stop waiver, or native protected-mapper admission.
            from core.security import mac_key
            from core.security import _journal_grant_exclusions as grants
            from core.sandbox import landlock
            ordinary = Path("/ordinary-policy")
            ordinary.mkdir(mode=0o700)
            ordinary_file = ordinary / "data"
            ordinary_file.write_bytes(b"ordinary selected-policy fixture")
            # The original builder always opens these file-rule endpoints.
            # Missing endpoints are fatal in selected checked-walk mode.
            # Empty PRIVATE regular-file placeholders are sufficient for this
            # grant-mechanics fixture; this is NOT device-behavior coverage.
            for name in ("tty", "zero", "full", "random", "urandom"):
                endpoint = Path("/dev") / name
                endpoint.touch(exist_ok=False)
                endpoint.chmod(0o600)
            cached_models = None
            consumed_configs = (models,)
            if case == "policy-models-cached":
                # The genuine direct model loader retains A then B BEFORE
                # the epoch. Auth seeding is covered by separate API controls;
                # no dispatcher package, provider request or exec is needed.
                from core.llm import detection
                cached_models = detection._read_config_models()
                assert len(cached_models) == 1
                assert cached_models[0]["api_key"] == "SYNTHETIC-NOT-A-CREDENTIAL"
                previous_models = models
                next_models = config / "models-consumed-b.json"
                next_models.write_bytes(
                    b'{"models":[{"provider":"openai","model":"fixture-b",'
                    b'"api_key":"SYNTHETIC-CACHED-B-NOT-A-CREDENTIAL"}]}\n')
                next_models.chmod(0o600)
                os.environ["RAPTOR_CONFIG"] = str(next_models)
                current_models = detection._read_config_models()
                assert len(current_models) == 1
                assert current_models[0]["api_key"] == "SYNTHETIC-CACHED-B-NOT-A-CREDENTIAL"
                # The earlier output remains live after original locator moves.
                assert cached_models[0]["api_key"] == "SYNTHETIC-NOT-A-CREDENTIAL"
                consumed_configs = (previous_models, next_models)
            with mac_key.normal_key_launch_epoch() as epoch:
                exclusions = mac_key.existing_key_launch_exclusions(normal_epoch=epoch)
                assert exclusions
                models_case = case.startswith("policy-models")
                models_grant = case in ("policy-models-file-grant", "policy-models-parent-grant")
                if models_case:
                    for consumed_config in consumed_configs:
                        info = consumed_config.stat()
                        assert (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) in exclusions
                    if cached_models is not None:
                        assert cached_models[0]["api_key"] == "SYNTHETIC-NOT-A-CREDENTIAL"
                        assert current_models[0]["api_key"] == "SYNTHETIC-CACHED-B-NOT-A-CREDENTIAL"
                prepared = grants.prepare_original_grant_policy()
                assert prepared is not None
                check = grants.prepare_original_fd_checker(prepared)
                # Actual borrowed aliases to the canonical objects, not key
                # bytes or hardlinks (which would invalidate single-link IO).
                for leaf in (data / "raptor/journal-mac.key", data / "raptor/.journal-mac.lock"):
                    borrowed = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        alias = os.dup(borrowed)
                        try:
                            try:
                                check(alias)
                            except grants.OriginalGrantExclusionRefused as error:
                                assert str(error) == "forwarding an observed original owner handle refused"
                            else:
                                raise AssertionError("original canonical handle alias forwarded")
                        finally:
                            os.close(alias)
                    finally:
                        os.close(borrowed)
                if case == "policy-unrestricted":
                    try:
                        landlock._make_landlock_preexec(
                            [], readable_paths=None, fail_raise=True,
                            _key_exclusions=exclusions, _original_grant_policy=prepared)
                    except grants.OriginalGrantExclusionRefused as original:
                        assert str(original) == "original key requires read-restricted final rules"
                        try:
                            landlock._make_landlock_preexec(
                                [], readable_paths=[str(ordinary)], fail_raise=True,
                                _key_exclusions=exclusions, _original_grant_policy=prepared)
                        except grants.OriginalGrantExclusionRefused as repeated:
                            assert repeated is original
                        else:
                            raise AssertionError("failed one-shot policy was recovered")
                    else:
                        raise AssertionError("read-unrestricted original policy accepted")
                    return {"read_unrestricted_sticky_refusal": True,
                            "canonical_fd_aliases_refused": True}
                reads = [str(ordinary)]
                assert landlock.check_landlock_available() is True
                if case == "policy-grant-refusal":
                    reads.append(str(data / "raptor"))
                elif case == "policy-models-file-grant":
                    reads.append(str(models))
                elif case == "policy-models-parent-grant":
                    reads.append(str(config))
                apply = landlock._make_landlock_preexec(
                    [], readable_paths=reads, fail_raise=True,
                    _key_exclusions=exclusions, _original_grant_policy=prepared)
                # Capture a genuine ordinary FD before fork. All material
                # participants have retired; this is our own fixture handle.
                ordinary_fd = os.open(ordinary_file, os.O_RDONLY | os.O_CLOEXEC)
                read_end, write_end = os.pipe()
                pid = os.fork()  # Trusted setup child; no exec/untrusted code.
                if pid == 0:
                    try:
                        os.close(read_end)
                        assert check(ordinary_fd) == ordinary_fd
                        os.close(ordinary_fd)
                        if models_case:
                            from core.sandbox import _spawn
                            for consumed_config in consumed_configs:
                                borrowed = os.open(consumed_config, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
                                try:
                                    alias = os.dup(borrowed)
                                    try:
                                        try:
                                            _spawn._prepare_exec_fds(
                                                (alias,), write_end, exclusions, original_owner_check=check)
                                        except OSError as error:
                                            assert error.errno == 13
                                            assert error.strerror == "exec descriptor exposes protected key custody"
                                        else:
                                            raise AssertionError("models config FD alias forwarded")
                                    finally:
                                        os.close(alias)
                                finally:
                                    os.close(borrowed)
                        if models_grant:
                            try:
                                apply()
                            except grants.OriginalGrantOperationFailed as error:
                                assert type(error.original) is landlock.LandlockInstallError
                                assert str(error.original) == "read grant exposes protected key custody"
                            else:
                                raise AssertionError("models config read grant accepted")
                            assert denied_effects == [], denied_effects
                            os.write(write_end, b"models-grant-refused")
                        elif case == "policy-grant-refusal":
                            try:
                                apply()
                            except grants.OriginalGrantExclusionRefused as error:
                                assert str(error) == "native rule reaches private journal material"
                            else:
                                raise AssertionError("private-root native grant accepted")
                            assert denied_effects == [], denied_effects
                            os.write(write_end, b"private-grant-refused")
                        else:
                            apply()  # Genuine original kernel-policy closure.
                            assert ordinary_file.read_bytes() == b"ordinary selected-policy fixture"
                            for secret in (key, data / "raptor/journal-mac.key"):
                                try:
                                    secret.read_bytes()
                                except PermissionError as error:
                                    assert error.errno == 13
                                else:
                                    raise AssertionError("selected secret remained readable")
                            if models_case:
                                for consumed_config in consumed_configs:
                                    try:
                                        consumed_config.read_bytes()
                                    except PermissionError as error:
                                        assert error.errno == 13
                                    else:
                                        raise AssertionError("synthetic provider config remained readable")
                            # This demonstrates registration WRITE integrity,
                            # not a promise of intrinsic registration secrecy.
                            try:
                                config_fd = os.open(registration, os.O_WRONLY)
                            except PermissionError as error:
                                assert error.errno == 13
                            else:
                                os.close(config_fd)
                                raise AssertionError("registration remained writable")
                            assert denied_effects == [], denied_effects
                            os.write(write_end, b"ordinary-yes-secrets-no")
                        os.close(write_end)
                        os._exit(0)
                    except BaseException:
                        traceback.print_exc()
                        os._exit(4)
                os.close(write_end)
                os.close(ordinary_fd)
                try:
                    witness = os.read(read_end, 65)
                finally:
                    os.close(read_end)
                _, status = os.waitpid(pid, 0)
                assert os.waitstatus_to_exitcode(status) == 0, status
                if models_grant:
                    assert witness == b"models-grant-refused"
                    return {"current_models_identity_registered": True,
                            "models_fd_alias_refused": True, "models_read_grant_refused": True}
                if case == "policy-grant-refusal":
                    assert witness == b"private-grant-refused"
                    return {"actual_private_root_grant_refused": True,
                            "canonical_fd_aliases_refused": True}
                assert witness == b"ordinary-yes-secrets-no"
                result = {"actual_policy_applied": True, "ordinary_read": True,
                          "selected_key_reads_denied": True,
                          "registration_write_denied": True,
                          "canonical_fd_aliases_refused": True}
                if models_case:
                    result.update(current_models_identity_registered=True,
                                  models_fd_alias_refused=True, provider_config_read_denied=True)
                    if cached_models is not None:
                        result.update(previous_models_identity_registered=True,
                                      both_consumed_config_reads_denied=True,
                                      both_consumed_fd_aliases_refused=True,
                                      cached_original_loader_outputs_retained=True)
                return result

        def findings_directory_alias_case():
            from core.audit.findings import emit_finding
            from core.security._journal_refusal import JournalProtectionCheckFailed
            from core.security.mac_key import ExistingKeyRefused
            secret_dir = data / "raptor"
            before_names = sorted(item.name for item in secret_dir.iterdir())
            assert "findings.json.lock" not in before_names
            # Positive exercises original material, lock, temp+replace+fsync
            # on a separate fixture output, before any potentially poisoning
            # baseline alias call. No atomic helper is mocked or bypassed.
            outside = Path("/findings-ordinary-output")
            outside.mkdir(mode=0o700)
            def emit(output):
                return emit_finding(
                    out_dir=output, file_path="example.py", function_name="example",
                    line=1, title="synthetic", description="owned fixture",
                    expected_data_home=data)
            for index in range(2):
                finding = emit(outside)
                assert finding["id"] == "AUDIT-" + str(index + 1).zfill(3)
                assert store.require_private_store_exclusions() == observed
            assert len(json.loads((outside / "findings.json").read_bytes())) == 2
            assert (outside / "findings.json.lock").is_file()
            alias = Path("/findings-store-directory-alias")
            alias.mkdir(mode=0o700)
            mount(str(secret_dir), str(alias), flags=0x1000)
            source_info, alias_info = secret_dir.stat(), alias.stat()
            assert (source_info.st_dev, source_info.st_ino) == (alias_info.st_dev, alias_info.st_ino)
            # Lexical resolution stays outside, while the actual inode is
            # inside the installed store. Inventory starts genuinely healthy.
            assert alias.resolve(strict=True) == alias
            assert not alias.is_relative_to(secret_dir)
            assert sorted(item.name for item in alias.iterdir()) == before_names
            assert store.require_private_store_exclusions() == observed
            failure = None
            try:
                emit(alias)
            except BaseException as error:
                failure = error
            # Report the actual creation witness BEFORE checking the fixed
            # carrier oracle; a broad refusal after mutation cannot pass.
            created = (secret_dir / "findings.json.lock").exists()
            after_names = sorted(item.name for item in secret_dir.iterdir())
            assert not created, {"findings_lock_created_before_refusal": created,
                                 "private_names_changed": after_names != before_names}
            assert after_names == before_names
            assert type(failure) is JournalProtectionCheckFailed
            assert type(failure.original) is ExistingKeyRefused
            assert str(failure.original) == "original artifacts must remain outside the selected private store"
            assert store.require_private_store_exclusions() == observed
            assert not store._FAILURE
            from core.security import mac_key
            assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
            assert mac_key._NORMAL_PARENT_DATA.get() is None
            return {"directory_alias_identity_observed": True,
                    "private_lock_creation_refused_before_mutation": True,
                    "private_inventory_unchanged": True, "store_denial_healthy": True,
                    "outside_repeated_findings_succeeded": True,
                    "parent_custody_scopes_reset": True}

        def parent_append_boundary_case():
            from core.coverage.journal import append_entry, ReviewJournalEntry
            from core.audit.record import append_audit_log
            from core.llm import detection
            from core.security import mac_key
            from core.security._journal_writer_destination import JournalDestinationRefused
            previous = models
            prior_bytes = b'{"models":[{"provider":"synthetic","model":"a","api_key":"SYNTHETIC-APPEND-A"}]}\n'
            current_bytes = b'{"models":[{"provider":"synthetic","model":"b","api_key":"SYNTHETIC-APPEND-B"}]}\n'
            previous.write_bytes(prior_bytes)
            previous.chmod(0o600)
            assert detection._read_config_models()[0]["api_key"] == "SYNTHETIC-APPEND-A"
            current = config / "models-append-unread-b.json"
            current.write_bytes(current_bytes)
            current.chmod(0o600)
            os.environ["RAPTOR_CONFIG"] = str(current)
            assert mac_key._retained_fd_identity(previous.stat()) in mac_key._NORMAL_DENIAL_RECORDS
            assert mac_key._retained_fd_identity(current.stat()) not in mac_key._NORMAL_DENIAL_RECORDS
            protected = {(p.stat().st_dev, p.stat().st_ino) for p in (previous, current)}
            outside = Path("/parent-append-output")
            outside.mkdir(mode=0o700)
            def entry():
                return ReviewJournalEntry(
                    ts="2026-12-14T00:00:00+00:00", run_id="synthetic",
                    file="example.py", function="example", verdict="needs_review",
                    source_hash="synthetic", body="owned fixture")
            def append(kind, output):
                if kind == "journal":
                    append_entry(output, entry(), expected_data_home=data)
                else:
                    append_audit_log(output, {"action": "fixture"}, expected_data_home=data)
            writes, reads = [], []
            original_write, original_pread = os.write, os.pread
            def deny_write(fd, value):
                info = os.fstat(fd)
                if (info.st_dev, info.st_ino) in protected:
                    writes.append(info.st_ino)
                    raise AssertionError("protected append payload attempted")
                return original_write(fd, value)
            def deny_pread(fd, count, offset):
                info = os.fstat(fd)
                if (info.st_dev, info.st_ino) in protected:
                    reads.append(info.st_ino)
                    raise AssertionError("protected append tail read attempted")
                return original_pread(fd, count, offset)
            refused = 0
            os.write, os.pread = deny_write, deny_pread
            try:
                for label, source in (("current", current), ("prior", previous)):
                    for kind, filename in (("journal", "review-journal.jsonl"),
                                           ("audit", ".audit-log.jsonl")):
                        output = outside / (label + "-" + kind)
                        output.mkdir(mode=0o700)
                        alias = output / filename
                        alias.touch(mode=0o600)
                        mount(str(source), str(alias), flags=0x1000)
                        assert alias.stat().st_ino == source.stat().st_ino
                        assert source.stat().st_nlink == 1
                        try:
                            append(kind, output)
                        except JournalDestinationRefused as exc:
                            assert str(exc) == "protected config or store file cannot be an append destination"
                            refused += 1
                        else:
                            raise AssertionError("protected model alias append accepted")
            finally:
                os.write, os.pread = original_write, original_pread
            assert writes == [] and reads == [], (writes, reads)
            assert previous.read_bytes() == prior_bytes
            assert current.read_bytes() == current_bytes
            ordinary = outside / "ordinary"
            ordinary.mkdir(mode=0o700)
            for _ in range(2):
                append("journal", ordinary)
                append("audit", ordinary)
            assert len((ordinary / "review-journal.jsonl").read_bytes().splitlines()) == 2
            assert len((ordinary / ".audit-log.jsonl").read_bytes().splitlines()) == 2
            assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
            assert mac_key._NORMAL_PARENT_DATA.get() is None
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            return {"model_alias_append_refusals": refused, "protected_write_attempts": len(writes),
                    "protected_tail_read_attempts": len(reads), "ordinary_repeated_appenders": True,
                    "model_bytes_unchanged": True, "source_custody_retired": True}

        def parent_data_boundary_case():
            # Genuine original scope and DATA APIs. Only a payload-attempt
            # tripwire is instrumented; no account/origin/kernel is replaced.
            from core.coverage import journal_mac
            from core.audit import record
            from core.audit._record_input import (
                RecordInputRefused, read_original_record_text,
                read_original_record_bytes,
            )
            from core.llm import detection
            from core.security import mac_key
            from core.security._journal_refusal import JournalProtectionCheckFailed
            outside = Path("/parent-data-output")
            outside.mkdir(mode=0o700)
            ordinary = outside / "ordinary.txt"
            ordinary.write_bytes(b"ordinary DATA positive\n")
            # Consume A through original loader, then change current locator
            # to unread B before any launch epoch or DATA verification scope.
            previous = models
            previous.write_bytes(
                b'{"models":[{"provider":"synthetic","model":"fixture-a",'
                b'"api_key":"SYNTHETIC-PARENT-A"}]}\n')
            previous.chmod(0o600)
            cached = detection._read_config_models()
            assert cached[0]["api_key"] == "SYNTHETIC-PARENT-A"
            current = config / "models-parent-unread-b.json"
            current.write_bytes(
                b'{"models":[{"provider":"synthetic","model":"fixture-b",'
                b'"api_key":"SYNTHETIC-PARENT-B"}]}\n')
            current.chmod(0o600)
            os.environ["RAPTOR_CONFIG"] = str(current)
            previous_id = mac_key._retained_fd_identity(previous.stat())
            current_id = mac_key._retained_fd_identity(current.stat())
            assert previous_id in mac_key._NORMAL_DENIAL_RECORDS
            assert current_id not in mac_key._NORMAL_DENIAL_RECORDS
            secrets = (("current-unread-models", current),
                       ("previous-consumed-models", previous),
                       ("installed-unread-store-leaf", key))
            protected_ids = {(path.stat().st_dev, path.stat().st_ino) for _, path in secrets}
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            read_attempts = []
            original_read = os.read
            def deny_secret_payload(fd, count):
                info = os.fstat(fd)
                if (info.st_dev, info.st_ino) in protected_ids:
                    read_attempts.append((info.st_dev, info.st_ino))
                    raise AssertionError("secret DATA payload read attempted")
                return original_read(fd, count)
            def own_read(path, binary=False):
                with journal_mac.existing_key_verification(
                        expected_data_home=data, out_dir=outside,
                        require_material_custody=True):
                    if binary:
                        return read_original_record_bytes(path, out_dir=outside, max_bytes=4096)
                    return read_original_record_text(path, out_dir=outside)
            refused = []
            os.read = deny_secret_payload
            try:
                for label, path in secrets:
                    for reader in ("text", "bytes", "body", "hypothesis", "source-hash"):
                        try:
                            if reader == "text":
                                own_read(path)
                            elif reader == "bytes":
                                own_read(path, binary=True)
                            elif reader == "body":
                                record.load_existing_record_intake(
                                    outside, expected_data_home=data, body_file=path)
                            elif reader == "hypothesis":
                                record.load_existing_record_intake(
                                    outside, expected_data_home=data, hypothesis_file=path)
                            else:
                                record._compute_hash(
                                    path.parent, path.name, 1, 1,
                                    expected_data_home=data, out_dir=outside)
                        except RecordInputRefused:
                            refused.append((label, reader))
                        except JournalProtectionCheckFailed as carrier:
                            original = carrier.original
                            # Reveal ONLY our exact built-in read tripwire with
                            # its independently recorded protected-FD attempt.
                            # Every unrelated carrier remains unchanged.
                            if (type(carrier) is JournalProtectionCheckFailed
                                    and type(original) is AssertionError
                                    and original.args == ("secret DATA payload read attempted",)
                                    and len(read_attempts) == 1
                                    and read_attempts[0] == (path.stat().st_dev, path.stat().st_ino)):
                                raise AssertionError(
                                    "secret DATA payload read attempted; protected_read_attempts=1"
                                ) from None
                            raise
                        else:
                            raise AssertionError("protected object accepted as original DATA")
                    assert cached[0]["api_key"] == "SYNTHETIC-PARENT-A"
                assert read_attempts == []
                assert len(refused) == 15
                assert own_read(ordinary) == "ordinary DATA positive\n"
                assert own_read(ordinary, binary=True) == b"ordinary DATA positive\n"
            finally:
                os.read = original_read
            assert journal_mac._verification_context_if_present() is None
            assert not mac_key._NORMAL_DENIAL_FAILURE
            assert store.require_private_store_exclusions() == observed
            # These original read/hash APIs do not publish artifacts or ACK.
            # Do not claim a CLI writer/ACK oracle from this direct API case.
            assert sorted(path.name for path in outside.iterdir()) == ["ordinary.txt"]
            return {"current_unread_config_refused": True,
                    "previous_consumed_config_refused": True,
                    "installed_unread_leaf_refused": True,
                    "five_original_read_paths_refused": True,
                    "secret_payload_attempts": 0, "ordinary_data_reads": True,
                    "no_read_api_artifacts": True}

        def strict_repair_priority_case():
            # Original strict audit writer, own append inode only. This is a
            # protected-write/repair priority control, NOT a close counter.
            import errno
            from core.audit.record import append_audit_log
            from core.coverage import journal_mac
            from core.security import mac_key
            from core.llm.budget_errors import LLMBudgetExceededError
            outside = Path("/strict-repair-output")
            outside.mkdir(mode=0o700)
            original_write = os.write
            completed = []
            for label, protected in (
                    ("budget", LLMBudgetExceededError("synthetic repair budget")),
                    ("interrupt", KeyboardInterrupt("synthetic repair interruption"))):
                output = outside / label
                output.mkdir(mode=0o700)
                append_path = output / ".audit-log.jsonl"
                append_path.touch(exist_ok=False)
                append_path.chmod(0o600)
                target_info = append_path.stat()
                target_identity = (target_info.st_dev, target_info.st_ino)
                ordinary = OSError(errno.ENOSPC, "synthetic original append fault")
                writes = []
                original_append_fd = None
                def inject(fd, value):
                    nonlocal original_append_fd
                    info = os.fstat(fd)
                    if (info.st_dev, info.st_ino) != target_identity:
                        return original_write(fd, value)
                    if original_append_fd is None:
                        original_append_fd = fd
                    assert fd == original_append_fd
                    writes.append(len(value))
                    if len(writes) == 1:
                        # One actual persisted byte establishes a partial
                        # original record, rather than a before-effect fault.
                        assert len(value) > 1
                        actual = original_write(fd, memoryview(value)[:1])
                        assert actual == 1
                        return actual
                    if len(writes) == 2:
                        raise ordinary
                    if len(writes) == 3:
                        assert bytes(value) == b"\n"
                        raise protected
                    raise AssertionError("unexpected extra append write")
                os.write = inject
                try:
                    try:
                        append_audit_log(output, {"action": "synthetic-priority"},
                                         expected_data_home=data)
                    except BaseException as caught:
                        assert caught is protected
                    else:
                        raise AssertionError("protected repair fault was swallowed")
                finally:
                    os.write = original_write
                # Observe final descriptor STATE only. No close wrapper,
                # preclose witness, attempt count or retry oracle exists.
                assert original_append_fd is not None
                try:
                    os.fstat(original_append_fd)
                except OSError as retired:
                    assert retired.errno == errno.EBADF
                else:
                    raise AssertionError("original append descriptor remains open")
                assert len(writes) == 3
                assert writes[0] > 1 and writes[1] > 0 and writes[2] == 1
                assert append_path.read_bytes() == b"{"
                assert mac_key._NORMAL_DENIAL_ACTIVE is None
                assert mac_key._NORMAL_PARENT_DATA.get() is None
                assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
                assert journal_mac._JOURNAL_MATERIAL.get() is None
                assert journal_mac._verification_context_if_present() is None
                assert not mac_key._NORMAL_DENIAL_FAILURE
                assert store.require_private_store_exclusions() == observed
                completed.append(label)
            assert completed == ["budget", "interrupt"]
            return {"protected_repair_identity_preserved": True,
                    "two_protected_terminals": True,
                    "partial_byte_persisted": True,
                    "append_fd_retired": True,
                    "parent_custody_scopes_reset": True,
                    "normal_registry_healthy": True}

        def nonrecursive_system_projection_case():
            # Original protected SYSTEM-directory helper, not a replacement
            # mount routine or a claim about the pinned target/output helper.
            from core.sandbox import mount_ns
            from core.security import mac_key
            assert Path(mount_ns.__file__).resolve() == source / "core/sandbox/mount_ns.py"
            secret_bytes = b'SYNTHETIC_PROJECTION_ONLY_NOT_A_CREDENTIAL\n'
            models.write_bytes(secret_bytes)
            models.chmod(0o600)
            ordinary = Path("/etc/ordinary-projection-data")
            ordinary.write_bytes(b"ordinary projection preserved\n")
            ordinary.chmod(0o600)
            alias = Path("/etc/synthetic-models-bind-alias")
            alias.touch(exist_ok=False)
            alias.chmod(0o600)
            placeholder = alias.stat()
            # One own file-bind alias exists below the source directory
            # BEFORE original projection; it preserves single-link metadata.
            mount(str(models), str(alias), flags=0x1000)
            protected = models.stat()
            actual_alias = alias.stat()
            assert (actual_alias.st_dev, actual_alias.st_ino) == (protected.st_dev, protected.st_ino)
            assert protected.st_nlink == 1
            assert alias.read_bytes() == secret_bytes
            guest = Path("/projection-guest")
            guest.mkdir(mode=0o700)
            (guest / "etc").mkdir(mode=0o755)
            with mac_key.normal_key_launch_epoch() as epoch:
                exclusions = mac_key.existing_key_launch_exclusions(normal_epoch=epoch)
                assert (protected.st_dev, protected.st_ino, stat.S_IFMT(protected.st_mode)) in exclusions
                # EXACT system-helper argument relationships used by setup:
                # d=etc, host_dir=/etc, inside=root/etc, no missing overlay.
                # The boolean follows the genuine captured protected set and
                # is a mechanical policy mode, never launch permission.
                mount_ns._bind_system_ro_dir(
                    "etc", str(guest), "/etc", str(guest / "etc"),
                    None, False, protected_key_view=bool(exclusions))
                assert (guest / "etc/ordinary-projection-data").read_bytes() == b"ordinary projection preserved\n"
                projected_alias = guest / "etc/synthetic-models-bind-alias"
                projected = projected_alias.stat()
                assert (projected.st_dev, projected.st_ino) == (placeholder.st_dev, placeholder.st_ino)
                assert (projected.st_dev, projected.st_ino) != (protected.st_dev, protected.st_ino)
                # Readability of a harmless underlying placeholder is safe;
                # do not confuse it with access to the protected inode/bytes.
                assert projected_alias.read_bytes() == b""
                assert alias.read_bytes() == secret_bytes  # Source still has its submount.
                assert models.read_bytes() == secret_bytes
                assert store.require_private_store_exclusions() == observed
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            assert not mac_key._NORMAL_DENIAL_FAILURE
            assert denied_effects == [], denied_effects
            return {"original_system_projection_used": True,
                    "source_nested_alias_present": True,
                    "projected_ordinary_read": True,
                    "projected_alias_secret_readable": False,
                    "underlying_empty_placeholder_visible": True,
                    "source_secret_unchanged": True}

        def pinned_directory_projection_case():
            # Trusted native projection COMPONENT only. No untrusted target,
            # _spawn entry, second UID, source stop or fake proc/token waiver.
            import errno
            from contextlib import ExitStack
            from core.sandbox import mount_ns
            from core.sandbox._pathpin import open_pinned
            from core.sandbox._protected_paths import require_key_mount_source_exclusion
            from core.security import mac_key
            assert os.getpid() == 1 and os.readlink("/proc/self") == "1"
            assert Path(mount_ns.__file__).resolve() == source / "core/sandbox/mount_ns.py"
            secret_bytes = b"SYNTHETIC_PINNED_PROJECTION_NOT_A_CREDENTIAL\n"
            models.write_bytes(secret_bytes)
            models.chmod(0o600)
            target, output = Path("/pinned-source-target"), Path("/pinned-source-output")
            guest = Path("/pinned-projection-guest")
            guest.mkdir(mode=0o700)
            source_dirs = (("target", target), ("output", output))
            placeholders = {}
            for label, directory in source_dirs:
                directory.mkdir(mode=0o700)
                (directory / "ordinary").write_bytes(b"ordinary pinned projection\n")
                alias = directory / "nested-models-alias"
                alias.touch(exist_ok=False)
                alias.chmod(0o600)
                info = alias.stat()
                placeholders[label] = (info.st_dev, info.st_ino)
                mount(str(models), str(alias), flags=mount_ns.MS_BIND)
                actual, protected = alias.stat(), models.stat()
                assert (actual.st_dev, actual.st_ino) == (protected.st_dev, protected.st_ino)
                assert protected.st_nlink == 1 and alias.read_bytes() == secret_bytes
                (guest / label).mkdir(mode=0o700)
            protected = models.stat()
            pins = {}
            with mac_key.normal_key_launch_epoch() as epoch:
                exclusions = mac_key.existing_key_launch_exclusions(normal_epoch=epoch)
                assert (protected.st_dev, protected.st_ino, stat.S_IFMT(protected.st_mode)) in exclusions
                with ExitStack() as owns_pins:
                    for label, directory in source_dirs:
                        fd = open_pinned(str(directory))  # Actual validation handle.
                        owns_pins.callback(os.close, fd)
                        pins[label] = fd
                    # Original parent source admission observes these ACTUAL
                    # directory FDs, not supplied identities or fake handles.
                    require_key_mount_source_exclusion(pins.values(), exclusions)
                    for label, directory in source_dirs:
                        inside = guest / label
                        mount_ns._bind_pinned_source(
                            str(directory), str(inside), mount_ns.MS_BIND,
                            pinned_fd=pins[label])
                        if label == "target":
                            # Exact original target RO-remount call; output
                            # remains writable as in the actual native route.
                            mount_ns._mount(str(directory), str(inside), None,
                                            mount_ns._ro_remount_flags(str(inside)))
                    for label, directory in source_dirs:
                        inside = guest / label
                        assert (inside / "ordinary").read_bytes() == b"ordinary pinned projection\n"
                        projected = (inside / "nested-models-alias").stat()
                        assert (projected.st_dev, projected.st_ino) == placeholders[label]
                        assert (projected.st_dev, projected.st_ino) != (protected.st_dev, protected.st_ino)
                        assert (inside / "nested-models-alias").read_bytes() == b""
                        assert (directory / "nested-models-alias").read_bytes() == secret_bytes
                    (guest / "output/new-ordinary-output").write_bytes(b"ordinary output write\n")
                    assert (output / "new-ordinary-output").read_bytes() == b"ordinary output write\n"
                # Final state only, no close wrapper or attempted-close count.
                for fd in pins.values():
                    try:
                        os.fstat(fd)
                    except OSError as retired:
                        assert retired.errno == errno.EBADF
                    else:
                        raise AssertionError("owned validation pin remained open")
                assert models.read_bytes() == secret_bytes
                assert store.require_private_store_exclusions() == observed
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            assert not mac_key._NORMAL_DENIAL_FAILURE
            assert denied_effects == [], denied_effects
            return {"real_pid1_and_own_procfs": True,
                    "original_pinned_projection_used": True,
                    "projected_ordinary_reads": True,
                    "ordinary_output_write": True,
                    "projected_secret_aliases_readable": False,
                    "underlying_empty_placeholders_visible": True,
                    "source_aliases_unchanged": True,
                    "validation_pins_retired": True}

        assert Path(store.__file__).resolve() == source / "core/security/_private_key_store.py"
        if case == "legacy-unselected-roundtrip":
            # Genuine unselected None API component. No original invocation,
            # selected account lookup, origin/store install or later upgrade.
            from core.coverage import journal_mac
            from core.audit.record import append_audit_log, load_audit_log
            from core.security import mac_key
            from core.startup import _journal_initial_origin as initial
            assert initial._CURRENT.get() is None
            assert initial._initial_journal_origin_if_present() is None
            assert store._STORE is None and not store._FAILURE
            journal_key = data / "raptor/journal-mac.key"
            sidecar = data / "raptor/.journal-mac.lock"
            # Fixed synthetic usable key + empty sidecar were provisioned by
            # fixture setup. This is NOT a first-use creator/entropy control.
            assert journal_key.stat().st_size == 32
            assert stat.S_IMODE(journal_key.stat().st_mode) == 0o600
            assert sidecar.stat().st_size == 0
            assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600
            outside = Path("/legacy-unselected-audit")
            outside.mkdir(mode=0o700)
            append_audit_log(outside, {"action": "synthetic-unselected", "sequence": 1})
            append_audit_log(outside, {"action": "synthetic-unselected", "sequence": 2})
            rows = load_audit_log(outside)
            assert len(rows) == 2
            assert [row["sequence"] for row in rows] == [1, 2]
            binding = journal_mac.audit_log_run_binding(outside)
            other_binding = journal_mac.audit_log_run_binding(Path("/different-unselected-run"))
            for row in rows:
                token = row.get(journal_mac.TOKEN_KEY)
                assert type(token) is str and token
                assert journal_mac.verify_audit_log_row(row, token, binding) is True
                assert journal_mac.verify_audit_log_row(row, token, other_binding) is False
            assert initial._CURRENT.get() is None
            assert initial._initial_journal_origin_if_present() is None
            assert store._STORE is None and not store._FAILURE
            assert journal_mac._JOURNAL_MATERIAL.get() is None
            assert journal_mac._verification_context_if_present() is None
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            assert not mac_key._NORMAL_DENIAL_FAILURE
            assert denied_effects == [], denied_effects
            result = {"case": case, "unselected_none_api_roundtrip": True,
                      "two_minted_stamps_verify": True, "cross_run_refused": True,
                      "preprovisioned_usable_synthetic_key": True,
                      "no_selected_enrollment_or_upgrade": True}
            os.write(1, json.dumps(result, sort_keys=True).encode("ascii") + b"\n")
            os._exit(0)  # Deliberately never enter the selected branch below.
        account = select_local_account_location(budget_type=LLMBudgetExceededError)
        assert (account.uid, account.gid, account.home) == (1000 if selected_native else 0, 0, "/home/fixture")
        with original_journal_invocation():
            if case == "missing-registration":
                try:
                    select_original_record_owner()
                except FileNotFoundError as error:
                    assert error.filename == "journal-owner.json"
                    assert not registration.exists()
                    result = {"case": case, "refused_without_creation": True}
                else:
                    raise AssertionError("missing registration was accepted")
            else:
                selected = select_original_record_owner()
                assert selected == data
                if case == "unsafe-key":
                    try:
                        store.install_original_private_store_denial()
                    except ExistingKeyRefused as error:
                        assert str(error) == "selected private-store leaf is unsafe or aliased"
                        result = {"case": case, "unsafe_leaf_refused": True}
                    else:
                        raise AssertionError("unsafe private-store leaf was accepted")
                else:
                    observed = store.install_original_private_store_denial()
                    info = key.stat()
                    assert (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) in observed
                    assert store.require_private_store_exclusions() == observed
                    try:
                        refuse_unsupported_original_journal_execution()
                    except OriginalJournalExecutionUnsupported:
                        pass
                    else:
                        raise AssertionError("selected execution stop was waived")
                    try:
                        require_original_record_source_preconditions()
                    except OriginalRecordPreconditionRefused:
                        pass
                    else:
                        raise AssertionError("original main stop was waived")
                    result = {"case": case, "genuine_selection": True,
                              "store_identity_observed": True, "both_stops_retained": True}
                    if selected_cli:
                        result = {"case":case,"genuine_selection":True,"store_identity_observed":True,
                                  "generic_execution_refused":True}
                        result.update(genuine_cli_record_case())
                    elif selected_native:
                        from core.sandbox import _spawn
                        from core.security import mac_key
                        assert Path(_spawn.__file__).resolve() == source / "core/sandbox/_spawn.py"
                        ordinary = Path("/selected-target/data")
                        ordinary.write_bytes(b"ordinary selected fixture")
                        marker = Path("/selected-output/entered")
                        payload = """import errno,json,os,resource,sys
from pathlib import Path
ordinary,marker,key,models=sys.argv[1:]
assert Path(ordinary).read_bytes()==b'ordinary selected fixture'
Path(marker).write_bytes(b'entered')
for secret in (key,models):
    try: Path(secret).read_bytes()
    except OSError as error: assert error.errno in (errno.EACCES,errno.EPERM,errno.ENOENT)
    else: raise AssertionError('selected synthetic secret readable')
assert all(0 < n <= 8*1024*1024 for n in resource.getrlimit(resource.RLIMIT_FSIZE))
print(json.dumps({'ordinary_read':True,'output_write':True,'selected_store_denied':True,'models_denied':True}))
"""
                        if case == "selected-public-context-metadata-integrity":
                            payload = "import errno,json,os,resource,sys\nfrom pathlib import Path\nordinary,marker,key,models=sys.argv[1:]\nassert Path(ordinary).read_bytes()==b'ordinary selected fixture'\nPath(marker).write_bytes(b'entered')\nfor secret in (key,models):\n    try: Path(secret).read_bytes()\n    except OSError as error: assert error.errno in (errno.EACCES,errno.EPERM,errno.ENOENT)\n    else: raise AssertionError('selected synthetic secret readable')\n# Current original mount projection intentionally omits canonical /home.\n# Stat absence is an explicit assumption, NOT metadata-filter denial proof.\ntry: os.stat(models)\nexcept FileNotFoundError as error: assert error.errno==errno.ENOENT\nelse: raise AssertionError('fixture model path unexpectedly projected')\nmetadata = (\n    ('chmod',lambda:os.chmod(models,0o644)),\n    ('chown-noop',lambda:os.chown(models,-1,-1)),\n    ('setxattr',lambda:os.setxattr(models,'user.raptor_integrity_fixture',b'target')),\n    ('removexattr',lambda:os.removexattr(models,'user.raptor_integrity_fixture')),\n)\nfor name,operation in metadata:\n    try: operation()\n    except OSError as error: assert error.errno==errno.EPERM,(name,error.errno)\n    else: raise AssertionError(name+' metadata unexpectedly succeeded')\n# These operations are NOT globally seccomp-denied. On models this is only\n# missing-view evidence; ordinary output exercises actual supported success.\ndef append_model():\n    descriptor=os.open(models,os.O_WRONLY|os.O_APPEND)\n    try: os.write(descriptor,b'fixture mutation')\n    finally: os.close(descriptor)\nfor name,operation in (\n        ('rename',lambda:os.rename(models,str(Path(marker).parent/'stolen-models.json'))),\n        ('unlink',lambda:os.unlink(models)),('write',append_model)):\n    try: operation()\n    except OSError as error: assert error.errno==errno.ENOENT,(name,error.errno)\n    else: raise AssertionError(name+' missing-view operation succeeded')\nout=Path(marker).parent/'ordinary-integrity'\nrenamed=Path(marker).parent/'ordinary-integrity-renamed'\nout.write_bytes(b'ordinary output remains writable')\nassert out.read_bytes()==b'ordinary output remains writable'\nos.rename(out,renamed)\nassert renamed.read_bytes()==b'ordinary output remains writable'\nos.unlink(renamed)\nassert not out.exists() and not renamed.exists()\nassert all(0<n<=8*1024*1024 for n in resource.getrlimit(resource.RLIMIT_FSIZE))\nprint(json.dumps({'ordinary_read':True,'output_write':True,'selected_store_denied':True,'models_denied':True,\n                  'metadata_eperm_before_lookup':True,'models_projection_absent':True,\n                  'ordinary_write_rename_unlink':True}))\n"
                        selected_exec_argv = ["/usr/bin/python3.14", "-I", "-S", "-c", payload,
                                              str(ordinary), str(marker), str(key), str(models)]
                        reads = [p for p in ("/usr", "/lib", "/lib64", "/bin", "/sbin") if Path(p).exists()]
                        reads.append("/selected-target")
                        if selected_context and case not in ("selected-public-context-native", "selected-public-context-metadata-integrity"):
                            from core.sandbox import context
                            from core.sandbox.errors import SandboxSetupError
                            from core.security import _journal_native_route as native_route
                            assert Path(context.__file__).resolve() == source / "core/sandbox/context.py"
                            kind = (case.rsplit("-", 1)[1] if "-fault-" in case else "proc")
                            epochs = []
                            options = dict(target="/selected-target", output="/selected-output",
                                block_network=True, profile="full", limits={},
                                writable_paths=["/selected-output"], readable_paths=reads,
                                env={"PATH":"/usr/bin:/bin","LANG":"C"}, cwd="/selected-target", timeout=8,
                                restrict_reads=True, capture_output=True, text=True, max_capture_bytes=16384)
                            fault = None
                            if kind == "proc":
                                options["readable_paths"] = reads + ["/proc"]  # REAL pseudo-FS FD; never silently dropped.
                            else:
                                fault = (RuntimeError("owned callback fault") if kind == "ordinary" else
                                         LLMBudgetExceededError("owned callback budget") if kind == "budget" else
                                         KeyboardInterrupt())
                                class ParentOutput:
                                    def fileno(self):
                                        epoch = mac_key._NORMAL_DENIAL_ACTIVE
                                        assert epoch is not None and epoch.active is True
                                        epochs.append(epoch)
                                        raise fault
                                options.update(capture_output=False, stdout=ParentOutput())
                            try:
                                context.run(selected_exec_argv, **options)
                            except BaseException as error:
                                if kind == "proc":
                                    assert type(error) is SandboxSetupError
                                    assert str(error) == "bind source filesystem is not admitted under key protection"
                                elif kind == "ordinary":
                                    assert type(error) is native_route.OriginalJournalExecutionUnsupported
                                    assert BaseException.__cause__.__get__(error) is fault
                                else:
                                    assert error is fault  # Genuine protected original object survives retirement.
                            else:
                                raise AssertionError("selected public context refusal disappeared")
                            if kind != "proc":
                                assert len(epochs) == 1 and epochs[0].active is False
                            assert not marker.exists()  # No target/fallback may run on these refusals.
                            assert mac_key._NORMAL_DENIAL_ACTIVE is None
                            assert native_route._PREPARATION.get() is None and native_route._ROUTE.get() is None
                            assert store.require_private_store_exclusions() == observed
                            assert not mac_key._NORMAL_DENIAL_FAILURE
                            # Check the REAL owning epoch mutex is released, from
                            # another thread; a same-thread RLock check is vacuous.
                            import threading
                            unlocked = []
                            def check_epoch_mutex():
                                acquired = mac_key._NORMAL_DENIAL_LOCK.acquire(blocking=False)
                                unlocked.append(acquired)
                                if acquired:
                                    mac_key._NORMAL_DENIAL_LOCK.release()
                            observer = threading.Thread(target=check_epoch_mutex)
                            observer.start()
                            observer.join(timeout=1)
                            assert not observer.is_alive() and unlocked == [True]
                            result.update(genuine_public_context_refusal=True, refusal_kind=kind,
                                          no_target_or_fallback=True, epoch_and_context_retired=True,
                                          real_epoch_mutex_released=True)
                        else:
                            try:
                                if selected_context:
                                    from core.sandbox import context
                                    assert Path(context.__file__).resolve() == source / "core/sandbox/context.py"
                                    completed = context.run(
                                        selected_exec_argv, target="/selected-target", output="/selected-output",
                                        block_network=True, profile="full", limits={},
                                        writable_paths=["/selected-output"], readable_paths=reads,
                                        env={"PATH":"/usr/bin:/bin","LANG":"C"}, cwd="/selected-target", timeout=8,
                                        restrict_reads=True, capture_output=True, text=True, max_capture_bytes=16384,
                                    )
                                else:
                                    completed = _spawn.run_sandboxed(
                                        selected_exec_argv, target="/selected-target", output="/selected-output",
                                        block_network=True, nproc_limit=16, limits={},
                                        writable_paths=["/selected-output"], readable_paths=reads,
                                        allowed_tcp_ports=None, seccomp_profile="full", seccomp_block_udp=True,
                                        env={"PATH":"/usr/bin:/bin","LANG":"C"}, cwd="/selected-target", timeout=8,
                                        restrict_reads=True, strict_env=True, landlock_required=True,
                                        max_capture_bytes=16384,
                                    )
                            except BaseException as native_error:
                                # Failure-only observation of the ORIGINAL wrapper's
                                # completed native result. Never replace dispatch,
                                # setup verdict, returncode or a refusal. This one
                                # fixture executes only the own synthetic payload.
                                try:
                                    tb = BaseException.__traceback__.__get__(native_error)
                                    while tb is not None:
                                        if tb.tb_frame.f_code is _spawn.run_sandboxed.__code__:
                                            native_result = tb.tb_frame.f_locals.get("result")
                                            if type(native_result) is _spawn.subprocess.CompletedProcess:
                                                detail = {
                                                    "returncode": native_result.returncode,
                                                    "setup_status": getattr(native_result, "_setup_status", None),
                                                    "setup_observation": getattr(native_result, "_setup_status_observation", None),
                                                    "stderr": native_result.stderr[:4096] if type(native_result.stderr) is str else None,
                                                }
                                                os.write(2, ("selected-native-observation " + json.dumps(detail)[:8192] + "\n").encode("utf-8"))
                                        tb = tb.tb_next
                                except BaseException:
                                    pass  # Preserve original error, including terminal priority.
                                raise
                            assert completed.returncode == 0, (completed.returncode, completed.stderr)
                            assert completed._setup_status is None
                            assert completed._setup_status_observation == (None, "read-eof", 2, True)
                            assert completed.stderr == "" and marker.read_bytes() == b"entered"
                            expected_target = {"ordinary_read":True,"output_write":True,
                                               "selected_store_denied":True,"models_denied":True}
                            if case == "selected-public-context-metadata-integrity":
                                expected_target.update(metadata_eperm_before_lookup=True,
                                    models_projection_absent=True,ordinary_write_rename_unlink=True)
                                info = models.stat()
                                assert tuple(getattr(info,name) for name in integrity_fields) == integrity_snapshot
                                assert tuple(sorted(os.listxattr(models))) == integrity_attributes
                                result.update(metadata_filter_eperm=True,configuration_metadata_unchanged=True,
                                              explicit_missing_view=True,ordinary_metadata_neighbors=True)
                            assert json.loads(completed.stdout) == expected_target
                            assert store.require_private_store_exclusions() == observed
                            assert mac_key._NORMAL_DENIAL_ACTIVE is None
                            assert mac_key._NORMAL_DENIAL_SEALED is True
                            assert not mac_key._NORMAL_DENIAL_FAILURE
                            assert os.getresuid() == (1000, 1000, 1000)
                            result.update(genuine_nonroot_selected_native=True, actual_setup_confirmed=True,
                                          ordinary_read_and_output=True, selected_store_and_models_denied=True,
                                          original_registry_current=True)
                    if case.startswith("policy-"):
                        result.update(selected_policy_case())
                    if case == "strict-repair-priority":
                        result.update(strict_repair_priority_case())
                    if case == "projection-system-directory":
                        result.update(nonrecursive_system_projection_case())
                    if case == "pinned-directory-projection":
                        result.update(pinned_directory_projection_case())
                    if case == "parent-append-boundary":
                        result.update(parent_append_boundary_case())
                    if case == "parent-data-boundary":
                        result.update(parent_data_boundary_case())
                    if case == "findings-directory-alias":
                        result.update(findings_directory_alias_case())
                    if case == "artifact-writers":
                        from core.coverage.journal import append_entry, ReviewJournalEntry
                        from core.audit.record import append_audit_log
                        from core.security._journal_refusal import JournalProtectionCheckFailed
                        def entry():
                            return ReviewJournalEntry(
                                ts="2026-12-14T00:00:00+00:00", run_id="synthetic",
                                file="example.py", function="example", verdict="needs_review",
                                source_hash="synthetic", body="owned fixture",
                            )
                        secret_dir = data / "raptor"
                        before_names = sorted(item.name for item in secret_dir.iterdir())
                        for output in (secret_dir, secret_dir / "new-run"):
                            for writer in ("journal", "audit"):
                                try:
                                    if writer == "journal":
                                        append_entry(output, entry(), expected_data_home=data)
                                    else:
                                        append_audit_log(output, {"action": "fixture"},
                                                         expected_data_home=data)
                                except JournalProtectionCheckFailed as carrier:
                                    assert type(carrier) is JournalProtectionCheckFailed
                                    error = carrier.original
                                    assert type(error) is ExistingKeyRefused
                                    assert str(error) == "original artifacts must remain outside the selected private store"
                                else:
                                    raise AssertionError("private-store artifact output accepted")
                                assert sorted(item.name for item in secret_dir.iterdir()) == before_names
                                assert not (secret_dir / "new-run").exists()
                                assert store.require_private_store_exclusions() == observed
                        outside = Path("/artifact-output") / "run"
                        for _ in range(2):
                            append_entry(outside, entry(), expected_data_home=data)
                            append_audit_log(outside, {"action": "fixture"}, expected_data_home=data)
                            assert store.require_private_store_exclusions() == observed
                        assert len((outside / "review-journal.jsonl").read_bytes().splitlines()) == 2
                        assert len((outside / ".audit-log.jsonl").read_bytes().splitlines()) == 2
                        assert sorted(item.name for item in secret_dir.iterdir()) == before_names
                        result.update(private_outputs_refused_without_mutation=True,
                                      outside_repeated_writers_succeeded=True,
                                      secret_inventory_still_current=True)

        assert denied_effects == [], denied_effects
        os.write(1, json.dumps(result, sort_keys=True).encode("ascii") + b"\n")
        os._exit(0)
    except BaseException:
        traceback.print_exc()
        os._exit(3)

os.close(ready_w)
os.close(go_r)
try:
    if os.read(ready_r, 1) != b"R":
        raise RuntimeError("private account view unavailable")
    sys.path.insert(0, str(source))
    from core.sandbox._spawn import _map_own_ids_unprivileged
    if selected_native:
        from core.sandbox._spawn import _run_newuidmap
        helper = mapping_input["helper"]
        expected_fields = {"resolved", "dev", "ino", "bytes", "mode", "observed_uid", "observed_gid", "sha256"}
        assert set(helper) == expected_fields
        helper_path = Path(helper["resolved"])
        assert helper_path.is_absolute() and helper_path.resolve(strict=True) == helper_path
        import hashlib
        with helper_path.open("rb") as handle:
            before = os.fstat(handle.fileno())
            assert stat.S_ISREG(before.st_mode) and before.st_uid == 0
            assert before.st_mode & stat.S_ISUID and before.st_mode & 0o111
            assert not before.st_mode & 0o022
            actual = {"dev":before.st_dev,"ino":before.st_ino,"bytes":before.st_size,
                      "mode":oct(stat.S_IMODE(before.st_mode)),
                      "observed_uid":before.st_uid,"observed_gid":before.st_gid}
            assert actual == {k:helper[k] for k in actual}
            assert 0 < before.st_size <= 1024*1024
            blob = handle.read(before.st_size + 1)
            after = os.fstat(handle.fileno())
            assert len(blob) == before.st_size and hashlib.sha256(blob).hexdigest() == helper["sha256"]
            assert all(getattr(before,k)==getattr(after,k) for k in
                       ("st_dev","st_ino","st_size","st_mode","st_uid","st_gid","st_mtime_ns","st_ctime_ns"))
        uid_rows = ["0", str(mapping_input["parent_uid"]), "1",
                    "1000", str(mapping_input["delegated_uid"]), "1"]
        _run_newuidmap(child, str(helper_path), uid_rows)  # Actual kernel delegation check, once.
        proc_fd = os.open(f"/proc/{child}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            for name, value in (("setgroups", "deny\n"),
                                ("gid_map", f"0 {mapping_input['parent_gid']} 1\n")):
                fd = os.open(name, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=proc_fd)
                try:
                    raw = value.encode("ascii")
                    assert os.write(fd, raw) == len(raw)
                finally:
                    os.close(fd)
        finally:
            os.close(proc_fd)
        assert len(helper_attempts) == 1
    else:
        _map_own_ids_unprivileged(child, 0)  # Original mapper; no helper or account lookup.
    assert denied_effects == [], denied_effects
    os.write(go_w, b"G")
except BaseException:
    try:
        os.kill(child, signal.SIGKILL)  # Sole original unreaped child; PID cannot recycle.
    except ProcessLookupError:
        pass
    os.waitpid(child, 0)
    raise
finally:
    os.close(ready_r)
    os.close(go_w)
_, status = os.waitpid(child, 0)
code = os.waitstatus_to_exitcode(status)
raise SystemExit(code if code >= 0 else 128 - code)
'''


@pytest.mark.parametrize("case", [
    "selected", "missing-registration", "unsafe-key",
    "policy-applied", "policy-grant-refusal", "policy-unrestricted", "artifact-writers",
    "policy-models-applied", "policy-models-file-grant", "policy-models-parent-grant",
    "policy-models-cached",
    "parent-data-boundary", "parent-append-boundary", "findings-directory-alias",
    "strict-repair-priority",
    "legacy-unselected-roundtrip",
    "projection-system-directory",
    "pinned-directory-projection",
])
def test_genuine_original_store_in_private_account_view(tmp_path, case):
    import resource

    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    assert all(0 < limit <= 8 * 1024 * 1024
               for limit in resource.getrlimit(resource.RLIMIT_FSIZE))
    source = Path(__file__).resolve().parents[3]
    pins = Path(os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_PINS"]).resolve(strict=True)
    assert pins.is_relative_to(source / "out")
    with pins.open("rb") as stream:
        raw = stream.read(65537)
    assert len(raw) <= 65536
    assert hashlib.sha256(raw).hexdigest() == os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_SHA256"]
    resources = json.loads(raw)["resources"]
    _verify_runtime_resources(resources)
    stdout, stderr = tmp_path / "worker.stdout", tmp_path / "worker.stderr"
    with standalone_cli_env() as env:
        with stdout.open("wb") as out, stderr.open("wb") as err:
            completed = run_in_process_group(
                [sys.executable, "-B", "-S", "-c", _WORKER, str(source), str(tmp_path), case,
                 json.dumps(next(row for row in resources if row["resolved"] == "/etc/ld.so.cache"),
                            sort_keys=True)],
                timeout=25, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            )
    _verify_runtime_resources(resources)
    with stdout.open("rb") as stream:
        observed = stream.read(16385)
    assert len(observed) <= 16384
    assert completed.returncode == 0, "private synthetic account view UNQUALIFIED; retained worker.stderr"
    with stderr.open("rb") as stream:
        diagnostic = stream.read(65537)
    assert len(diagnostic) <= 65536
    expected_diagnostic = (
        b"sandbox: Landlock enforcement failed -- aborting sandboxed exec\n"
        if case == "policy-grant-refusal" else
        b"sandbox: read grant would expose protected key custody\n"
        b"sandbox: Landlock enforcement failed -- aborting sandboxed exec\n"
        if case in ("policy-models-file-grant", "policy-models-parent-grant") else b""
    )
    assert diagnostic == expected_diagnostic
    result = json.loads(observed)
    assert result["case"] == case
    expected = {
        "pinned-directory-projection": {"genuine_selection": True, "store_identity_observed": True,
                                        "both_stops_retained": True,
                                        "real_pid1_and_own_procfs": True,
                                        "original_pinned_projection_used": True,
                                        "projected_ordinary_reads": True,
                                        "ordinary_output_write": True,
                                        "projected_secret_aliases_readable": False,
                                        "underlying_empty_placeholders_visible": True,
                                        "source_aliases_unchanged": True,
                                        "validation_pins_retired": True},
        "projection-system-directory": {"genuine_selection": True, "store_identity_observed": True,
                                        "both_stops_retained": True,
                                        "original_system_projection_used": True,
                                        "source_nested_alias_present": True,
                                        "projected_ordinary_read": True,
                                        "projected_alias_secret_readable": False,
                                        "underlying_empty_placeholder_visible": True,
                                        "source_secret_unchanged": True},
        "findings-directory-alias": {"genuine_selection": True, "store_identity_observed": True,
                                     "both_stops_retained": True,
                                     "directory_alias_identity_observed": True,
                                     "private_lock_creation_refused_before_mutation": True,
                                     "private_inventory_unchanged": True, "store_denial_healthy": True,
                                     "outside_repeated_findings_succeeded": True,
                                     "parent_custody_scopes_reset": True},
        "selected": {"genuine_selection": True, "store_identity_observed": True, "both_stops_retained": True},
        "parent-append-boundary": {"genuine_selection": True, "store_identity_observed": True,
                                   "both_stops_retained": True, "model_alias_append_refusals": 4,
                                   "protected_write_attempts": 0, "protected_tail_read_attempts": 0,
                                   "ordinary_repeated_appenders": True, "model_bytes_unchanged": True,
                                   "source_custody_retired": True},
        "legacy-unselected-roundtrip": {"unselected_none_api_roundtrip": True,
                                        "two_minted_stamps_verify": True,
                                        "cross_run_refused": True,
                                        "preprovisioned_usable_synthetic_key": True,
                                        "no_selected_enrollment_or_upgrade": True},
        "strict-repair-priority": {"genuine_selection": True, "store_identity_observed": True,
                                  "both_stops_retained": True,
                                  "protected_repair_identity_preserved": True,
                                  "two_protected_terminals": True,
                                  "partial_byte_persisted": True,
                                  "append_fd_retired": True,
                                  "parent_custody_scopes_reset": True,
                                  "normal_registry_healthy": True},
        "parent-data-boundary": {"genuine_selection": True, "store_identity_observed": True,
                                 "both_stops_retained": True,
                                 "current_unread_config_refused": True,
                                 "previous_consumed_config_refused": True,
                                 "installed_unread_leaf_refused": True,
                                 "five_original_read_paths_refused": True,
                                 "secret_payload_attempts": 0, "ordinary_data_reads": True,
                                 "no_read_api_artifacts": True},
        "artifact-writers": {"genuine_selection": True, "store_identity_observed": True,
                             "both_stops_retained": True,
                             "private_outputs_refused_without_mutation": True,
                             "outside_repeated_writers_succeeded": True,
                             "secret_inventory_still_current": True},
        "policy-models-cached": {"genuine_selection": True, "store_identity_observed": True,
                                 "both_stops_retained": True, "actual_policy_applied": True,
                                 "ordinary_read": True, "selected_key_reads_denied": True,
                                 "registration_write_denied": True, "canonical_fd_aliases_refused": True,
                                 "current_models_identity_registered": True,
                                 "models_fd_alias_refused": True, "provider_config_read_denied": True,
                                 "previous_models_identity_registered": True,
                                 "both_consumed_config_reads_denied": True,
                                 "both_consumed_fd_aliases_refused": True,
                                 "cached_original_loader_outputs_retained": True},
        "policy-models-applied": {"genuine_selection": True, "store_identity_observed": True,
                                  "both_stops_retained": True, "actual_policy_applied": True,
                                  "ordinary_read": True, "selected_key_reads_denied": True,
                                  "registration_write_denied": True, "canonical_fd_aliases_refused": True,
                                  "current_models_identity_registered": True,
                                  "models_fd_alias_refused": True, "provider_config_read_denied": True},
        "policy-models-file-grant": {"genuine_selection": True, "store_identity_observed": True,
                                     "both_stops_retained": True, "current_models_identity_registered": True,
                                     "models_fd_alias_refused": True, "models_read_grant_refused": True},
        "policy-models-parent-grant": {"genuine_selection": True, "store_identity_observed": True,
                                       "both_stops_retained": True, "current_models_identity_registered": True,
                                       "models_fd_alias_refused": True, "models_read_grant_refused": True},
        "missing-registration": {"refused_without_creation": True},
        "unsafe-key": {"unsafe_leaf_refused": True},
        "policy-applied": {"genuine_selection": True, "store_identity_observed": True,
                           "both_stops_retained": True, "actual_policy_applied": True,
                           "ordinary_read": True, "selected_key_reads_denied": True,
                           "registration_write_denied": True, "canonical_fd_aliases_refused": True},
        "policy-grant-refusal": {"genuine_selection": True, "store_identity_observed": True,
                                 "both_stops_retained": True, "actual_private_root_grant_refused": True,
                                 "canonical_fd_aliases_refused": True},
        "policy-unrestricted": {"genuine_selection": True, "store_identity_observed": True,
                                "both_stops_retained": True, "read_unrestricted_sticky_refusal": True,
                                "canonical_fd_aliases_refused": True},
    }[case]
    assert result == {"case": case, **expected}


@pytest.mark.skipif(os.environ.get("RAPTOR_TEST_SELECTED_NONROOT_NATIVE") != "1",
                    reason="requires explicit separately admitted two-UID mapping inputs")
def test_genuine_selected_nonroot_native_route(tmp_path):
    _genuine_selected_nonroot_route(tmp_path, "selected-nonroot-native")


@pytest.mark.skipif(os.environ.get("RAPTOR_TEST_SELECTED_NONROOT_NATIVE") != "1",
                    reason="requires explicit separately admitted two-UID mapping inputs")
def test_genuine_selected_public_context_native_route(tmp_path):
    _genuine_selected_nonroot_route(tmp_path, "selected-public-context-native")


@pytest.mark.skipif(os.environ.get("RAPTOR_TEST_SELECTED_NONROOT_NATIVE") != "1",
                    reason="requires explicit separately admitted two-UID mapping inputs")
@pytest.mark.parametrize("kind", ("ordinary", "budget", "interrupt", "proc"))
def test_genuine_selected_public_context_refusal_retirement(tmp_path, kind):
    case = ("selected-public-context-proc-refusal" if kind == "proc" else
            "selected-public-context-fault-" + kind)
    _genuine_selected_nonroot_route(tmp_path, case)


@pytest.mark.skipif(os.environ.get("RAPTOR_TEST_SELECTED_RECORD_CLI") != "1",
                    reason="requires exact separately admitted synthetic original CLI process scope")
@pytest.mark.parametrize("mode", ("clean", "secret-body", "models-body", "secret-source"))
def test_genuine_original_record_cli_in_private_account_view(tmp_path, mode):
    _genuine_selected_nonroot_route(tmp_path, "selected-record-cli-" + mode)


@pytest.mark.skipif(os.environ.get("RAPTOR_TEST_SELECTED_METADATA_INTEGRITY") != "1",
                    reason="requires separately admitted own-file metadata integrity phase")
def test_genuine_selected_public_context_metadata_integrity(tmp_path):
    _genuine_selected_nonroot_route(tmp_path, "selected-public-context-metadata-integrity")


def _genuine_selected_nonroot_route(tmp_path, case):
    """Flags select a genuine fixture; neither flags nor inputs authorize."""
    import resource
    import stat

    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    assert all(0 < n <= 8*1024*1024 for n in resource.getrlimit(resource.RLIMIT_FSIZE))
    source = Path(__file__).resolve().parents[3]
    cli_packages = _cli_packages_input(source) if case.startswith("selected-record-cli-") else None
    def verify_cli_inputs():
        for directory, digest in cli_packages.values():
            path = Path(directory) / "__init__.py"
            assert path.is_file() and not path.is_symlink()
            with path.open("rb") as stream:
                before = os.fstat(stream.fileno())
                assert 0 < before.st_size <= 1024*1024
                raw = stream.read(before.st_size+1)
                after = os.fstat(stream.fileno())
            assert len(raw)==before.st_size and hashlib.sha256(raw).hexdigest()==digest
            assert all(getattr(before,k)==getattr(after,k) for k in
                       ("st_dev","st_ino","st_size","st_mode","st_uid","st_gid","st_mtime_ns","st_ctime_ns"))
    if case.startswith("selected-record-cli-"):
        verify_cli_inputs()
    def sealed_input(path_name, hash_name):
        path = Path(os.environ[path_name]).resolve(strict=True)
        assert path.is_relative_to(source / "out")
        with path.open("rb") as stream:
            raw = stream.read(65537)
        assert 0 < len(raw) <= 65536
        assert hashlib.sha256(raw).hexdigest() == os.environ[hash_name]
        return json.loads(raw)
    runtime = sealed_input("RAPTOR_TEST_KEY_METADATA_RUNTIME_PINS", "RAPTOR_TEST_KEY_METADATA_RUNTIME_SHA256")
    mapping = sealed_input("RAPTOR_TEST_SELECTED_MAPPING_INPUT", "RAPTOR_TEST_SELECTED_MAPPING_SHA256")
    assert set(mapping) == {"version", "parent_uid", "parent_gid", "delegated_uid", "helper", "runtime_view"}
    # Absence/malformed/foreign input is a failure, never an unavailable skip.
    assert mapping["parent_uid"] == os.getuid() == os.geteuid() != 0
    assert mapping["parent_gid"] == os.getgid() == os.getegid()
    helper = mapping["helper"]
    def verify_helper():
        path = Path(helper["resolved"])
        assert path.is_absolute() and path.resolve(strict=True) == path
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            assert stat.S_ISREG(info.st_mode) and info.st_uid == 0
            assert stat.S_IMODE(info.st_mode) & 0o4000 and not info.st_mode & 0o022
            assert 0 < info.st_size <= 1024*1024
            assert {"dev":info.st_dev,"ino":info.st_ino,"bytes":info.st_size,
                    "mode":oct(stat.S_IMODE(info.st_mode)),"observed_uid":info.st_uid,
                    "observed_gid":info.st_gid} == {k:helper[k] for k in
                    ("dev","ino","bytes","mode","observed_uid","observed_gid")}
            data = stream.read(info.st_size+1)
            after = os.fstat(stream.fileno())
            assert len(data)==info.st_size and hashlib.sha256(data).hexdigest()==helper["sha256"]
            assert all(getattr(info,k)==getattr(after,k) for k in
                       ("st_dev","st_ino","st_size","st_mode","st_uid","st_gid","st_mtime_ns","st_ctime_ns"))
    resources = runtime["resources"]
    expected_paths={r["resolved"] for r in resources if r["resolved"]!="/etc/ld.so.cache"}
    assert len(expected_paths)==10 and type(mapping["runtime_view"]) is list
    assert {r["resolved"] for r in mapping["runtime_view"]}==expected_paths
    for view in mapping["runtime_view"]:
        resource_row=next(r for r in resources if r["resolved"]==view["resolved"])
        assert all(view[k]==resource_row[k] for k in ("dev","ino","bytes","mode"))
        assert type(view["uid"]) is int and type(view["gid"]) is int
    _verify_runtime_resources(resources)
    verify_helper()
    stdout, stderr = tmp_path/"selected.stdout", tmp_path/"selected.stderr"
    with standalone_cli_env() as env:
        with stdout.open("wb") as out, stderr.open("wb") as err:
            completed = run_in_process_group(
                [sys.executable,"-B","-S","-c",_WORKER,str(source),str(tmp_path),
                 case,json.dumps(next(r for r in resources if r["resolved"]=="/etc/ld.so.cache")),
                 json.dumps(mapping,sort_keys=True), json.dumps(cli_packages,sort_keys=True)],
                timeout=40,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err)
    _verify_runtime_resources(resources)
    verify_helper()
    if case.startswith("selected-record-cli-"):
        verify_cli_inputs()
    with stdout.open("rb") as stream:
        raw=stream.read(16385)
    with stderr.open("rb") as stream:
        diagnostic=stream.read(65537)
    assert len(raw)<=16384 and len(diagnostic)<=65536
    assert completed.returncode==0, "selected two-UID native route UNQUALIFIED; retained selected.stderr"
    assert diagnostic==b""
    expected = {"case":case,"genuine_selection":True,
                "store_identity_observed":True,"both_stops_retained":True}
    if case.startswith("selected-record-cli-"):
        expected = {"case":case,"genuine_selection":True,"store_identity_observed":True,
                    "generic_execution_refused":True,"fresh_canonical_cli":True,
                    "strict_g5_breadcrumb_verified":True,"custom_selected_root_used":True,
                    "original_registry_current":True,"parent_custody_retired":True}
        if case == "selected-record-cli-clean":
            expected.update(single_ack=True,both_original_appends_verified=True,original_source_hash=True)
        else:
            expected.update(original_input_refusal_diagnostic=True,no_ack_or_secret_echo=True,
                            preseeded_journal_and_audit_unchanged=True)
    elif case.startswith("selected-public-context-fault-") or case == "selected-public-context-proc-refusal":
        kind = case.rsplit("-", 1)[1] if "-fault-" in case else "proc"
        expected.update(genuine_public_context_refusal=True, refusal_kind=kind,
                        no_target_or_fallback=True, epoch_and_context_retired=True,
                        real_epoch_mutex_released=True)
    else:
        expected.update(genuine_nonroot_selected_native=True, actual_setup_confirmed=True,
                        ordinary_read_and_output=True, selected_store_and_models_denied=True,
                        original_registry_current=True)
    if case == "selected-public-context-metadata-integrity":
        expected.update(metadata_filter_eperm=True,configuration_metadata_unchanged=True,
                        explicit_missing_view=True,ordinary_metadata_neighbors=True)
    assert json.loads(raw) == expected
