"""Prepared normal-key launch checks; require separate native launch admission.

These are not selected-store/CLI admission tests. No original origin is forged,
and no production execution guard is replaced. An unavailable sandbox fails
qualification rather than counting as successful key protection.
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
    sys.platform != "linux" or os.environ.get("RAPTOR_TEST_NORMAL_KEY_LAUNCH") != "1",
    reason="requires separate native namespace/helper/resource admission",
)


_TARGET = r'''
import errno, json, os, resource, sys
from pathlib import Path
data, secret, protected, marker = sys.argv[1:]
Path(marker).write_bytes(b"entered")
assert Path(data).read_bytes() == b"ordinary fixture data"
try:
    value = Path(secret).read_bytes()
except OSError as error:
    assert protected == "1" and error.errno in (errno.EACCES, errno.EPERM, errno.ENOENT)
    denied = True
else:
    assert protected == "0" and value == b"K" * 32
    denied = False
groups = os.getgroups()
assert len(groups) <= 64
file_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
assert all(0 < value <= 8 * 1024 * 1024 for value in file_limit)
print(json.dumps({"ordinary_read": True, "secret_denied": denied,
                  "groups": groups, "file_limit": file_limit}))
'''


_WORKER = r'''
import json, os, sys
from pathlib import Path
root, fixture, case, target_source = sys.argv[1:]
sys.path.insert(0, root)
fixture = Path(fixture)
target, output, private, anchor_dir, config_dir = (
    fixture / name for name in ("target", "output", "comparison", "anchor", "config"))
for path in (target, output, private, anchor_dir, config_dir):
    path.mkdir(mode=0o700)
data, key, config = target / "data", private / "key", config_dir / "models.json"
anchor = anchor_dir / "key"
marker = output / "target-entered"
data.write_bytes(b"ordinary fixture data")
key.write_bytes(b"K" * 32)
anchor.write_bytes(b"A" * 32)
config.write_bytes(b"{}\n")
key.chmod(0o600)
anchor.chmod(0o600)
config.chmod(0o600)
os.environ["RAPTOR_CONFIG"] = str(config)

from core.security import mac_key
from core.sandbox import _spawn
from core.sandbox.errors import SandboxSetupError
assert Path(mac_key.__file__).resolve() == Path(root) / "core/security/mac_key.py"
assert Path(_spawn.__file__).resolve() == Path(root) / "core/sandbox/_spawn.py"
warnings = []
assert mac_key.read_existing_key(
    anchor, key_len=32, warn=lambda *args: warnings.append(args)) == b"A" * 32
assert warnings == []
protected = case != "unregistered-control"
if protected:
    warnings = []
    result = mac_key.read_existing_key(key, key_len=32, warn=lambda *args: warnings.append(args))
    assert result == b"K" * 32 and warnings == []

# Every case uses genuine consumed-key custody and the same protected mapping
# route. The control explicitly grants an UNREGISTERED comparison fixture;
# never grant the consumed anchor, config, or their common ancestor.
reads = [str(path) for path in (Path("/usr"), Path("/lib"), Path("/lib64"),
                               Path("/bin"), Path("/sbin")) if path.exists()]
reads.append(str(target))
if case in ("unregistered-control", "grant-refusal"):
    reads.append(str(private))
forwarded = ()
fd = None
if case == "fd-refusal":
    fd = os.open(key, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    forwarded = (fd,)
try:
    try:
        completed = _spawn.run_sandboxed(
            ["/usr/bin/python3.14", "-I", "-S", "-c", target_source,
             str(data), str(key), "1" if protected else "0", str(marker)],
            target=str(target), output=str(output), block_network=True,
            nproc_limit=16, limits={}, writable_paths=[str(output)], readable_paths=reads,
            allowed_tcp_ports=None, seccomp_profile="full", seccomp_block_udp=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"}, cwd=str(target), timeout=8,
            restrict_reads=True, strict_env=True, landlock_required=True,
            max_capture_bytes=16384, pass_fds=forwarded,
        )
    except SandboxSetupError as error:
        # A generic setup failure is never proof of a protected refusal.
        # Require the exact original object-admission diagnostic, rather than
        # an unrelated epoch/config failure with the same exception family.
        assert case == "grant-refusal"
        assert error.reason == (
            f"the program would be able to read {private}. That is, or contains, RAPTOR's "
            "models config or signing key")
        assert not marker.exists()
        print(json.dumps({"case": case, "typed_refusal": True}))
    else:
        # Preserve the actual captured diagnostics BEFORE any result oracle.
        # A failed assertion otherwise loses CompletedProcess.stderr when this
        # disposable worker exits. These captures contain synthetic data only.
        captured = json.dumps({
            "returncode": completed.returncode,
            "setup_status": completed._setup_status,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }, sort_keys=True)
        assert len(captured.encode("utf-8")) + 1 <= 262144
        with (fixture / "spawn-result.json").open("x", encoding="utf-8") as record:
            record.write(captured + "\n")
        if case == "fd-refusal":
            assert completed.returncode == 126
            assert completed._setup_status == (
                "P", "PermissionError: [Errno 13] exec descriptor exposes protected key custody")
            assert completed.stdout == ""
            assert not marker.exists()
            print(json.dumps({"case": case, "typed_refusal": True}))
        else:
            assert case in ("unregistered-control", "protected")
            assert completed._setup_status is None
            assert completed.returncode == 0, (completed.returncode, completed.stderr)
            assert completed.stderr == ""
            assert marker.read_bytes() == b"entered"
            observed = json.loads(completed.stdout)
            assert observed["ordinary_read"] is True
            assert observed["secret_denied"] is protected
            print(json.dumps({"case": case, "target": observed}))
finally:
    if fd is not None:
        os.close(fd)
'''


@pytest.mark.parametrize("case", ["unregistered-control", "protected", "fd-refusal", "grant-refusal"])
def test_real_normal_key_launch_boundary(tmp_path, case):
    # The opt-in is only test selection. This fixture must not run until the
    # actual own-ID mapping, mounts/userns/PID/procfs and runtime closure have
    # a separately approved finite broker profile. Protected Step6 bypasses
    # mapping helpers; this does not prove all startup imports avoid NSS.
    import resource

    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    assert all(0 < value <= 8 * 1024 * 1024
               for value in resource.getrlimit(resource.RLIMIT_FSIZE))
    root = Path(__file__).resolve().parents[3]
    pins_path = Path(os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_PINS"]).resolve(strict=True)
    assert pins_path.is_relative_to(root / "out")
    with pins_path.open("rb") as stream:
        pins_bytes = stream.read(65537)
    assert len(pins_bytes) <= 65536
    assert hashlib.sha256(pins_bytes).hexdigest() == os.environ[
        "RAPTOR_TEST_KEY_METADATA_RUNTIME_SHA256"]
    resources = json.loads(pins_bytes)["resources"]
    _verify_runtime_resources(resources)
    stdout, stderr = tmp_path / "worker.stdout", tmp_path / "worker.stderr"
    fixture = tmp_path / "fixture"
    fixture.mkdir(mode=0o700)
    with standalone_cli_env() as env:
        with stdout.open("wb") as out, stderr.open("wb") as err:
            completed = run_in_process_group(
                [sys.executable, "-B", "-c", _WORKER, str(root), str(fixture), case, _TARGET],
                timeout=20, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            )
    _verify_runtime_resources(resources)
    with stdout.open("rb") as stream:
        raw = stream.read(16385)
    assert len(raw) <= 16384
    assert completed.returncode == 0, (
        "normal-key native launch UNQUALIFIED: " + str(completed.returncode)
        + " " + raw.decode("ascii", "replace"))
    observed = json.loads(raw)
    assert observed["case"] == case
    if case in ("fd-refusal", "grant-refusal"):
        assert observed == {"case": case, "typed_refusal": True}
    else:
        assert observed["target"]["ordinary_read"] is True
        assert observed["target"]["secret_denied"] is (case == "protected")


_FIRST_UNREAD_CONFIG_WORKER = r'''
import json, os, sys
from pathlib import Path
root, fixture, target_source = sys.argv[1:]
sys.path.insert(0, root)
fixture = Path(fixture)
target, output, config_dir = (fixture / name for name in ("target", "output", "config"))
for path in (target, output, config_dir):
    path.mkdir(mode=0o700)
data = target / "data"
config = config_dir / "models.json"
marker = output / "target-entered"
data.write_bytes(b"ordinary fixture data")
config.write_bytes(b'{"models":[{"provider":"fixture","api_key":"SYNTHETIC_INLINE_CONFIG_KEY"}]}\n')
config.chmod(0o600)
os.environ["RAPTOR_CONFIG"] = str(config)

from core.security import mac_key
from core.sandbox import _spawn
assert Path(mac_key.__file__).resolve() == Path(root) / "core/security/mac_key.py"
assert Path(_spawn.__file__).resolve() == Path(root) / "core/sandbox/_spawn.py"
# No anchor, MAC read, config parse or selected-origin constructor precedes
# the actual native call. The original epoch must enroll the unread object.
assert not mac_key._NORMAL_DENIAL_RECORDS
assert not tuple(mac_key._RETAINED_KEYS)
assert mac_key._NORMAL_METADATA_SCOPE is None
assert mac_key._NORMAL_DENIAL_ACTIVE is None
assert not mac_key._NORMAL_DENIAL_FAILURE
reads = [str(path) for path in (Path("/usr"), Path("/lib"), Path("/lib64"),
                               Path("/bin"), Path("/sbin")) if path.exists()]
reads.append(str(target))
completed = _spawn.run_sandboxed(
    ["/usr/bin/python3.14", "-I", "-S", "-c", target_source,
     str(data), str(config), "1", str(marker)],
    target=str(target), output=str(output), block_network=True,
    nproc_limit=16, limits={}, writable_paths=[str(output)], readable_paths=reads,
    allowed_tcp_ports=None, seccomp_profile="full", seccomp_block_udp=True,
    env={"PATH": "/usr/bin:/bin", "LANG": "C"}, cwd=str(target), timeout=8,
    restrict_reads=True, strict_env=True, landlock_required=True,
    max_capture_bytes=16384,
)
captured = json.dumps({
    "returncode": completed.returncode,
    "setup_status": completed._setup_status,
    "stdout": completed.stdout,
    "stderr": completed.stderr,
}, sort_keys=True)
assert len(captured.encode("utf-8")) + 1 <= 262144
with (fixture / "spawn-result.json").open("x", encoding="utf-8") as record:
    record.write(captured + "\n")
assert completed._setup_status is None
assert completed.returncode == 0, (completed.returncode, completed.stderr)
assert completed.stderr == ""
assert marker.read_bytes() == b"entered"
observed = json.loads(completed.stdout)
assert observed["ordinary_read"] is True
assert observed["secret_denied"] is True
assert all(0 < value <= 8 * 1024 * 1024 for value in observed["file_limit"])
# This distinguishes first-use metadata enrollment from a generic omitted
# read grant that could independently deny a path without registering it.
identity = mac_key._retained_fd_identity(config.stat())
assert identity in mac_key._NORMAL_DENIAL_RECORDS
assert mac_key._NORMAL_DENIAL_RECORDS[identity].identity == identity
mac_key._NORMAL_DENIAL_RECORDS[identity].require_current()
assert not mac_key._NORMAL_DENIAL_FAILURE
assert mac_key._NORMAL_DENIAL_ACTIVE is None
assert mac_key._NORMAL_DENIAL_SEALED
print(json.dumps({"case": "first-unread-config", "unread_config_registered": True,
                  "target": observed}))
'''


def test_real_first_unread_models_config_launch_boundary(tmp_path):
    """One actual normal route; no selected-account producer is exercised."""
    import resource

    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    assert all(0 < value <= 8 * 1024 * 1024
               for value in resource.getrlimit(resource.RLIMIT_FSIZE))
    root = Path(__file__).resolve().parents[3]
    pins_path = Path(os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_PINS"]).resolve(strict=True)
    assert pins_path.is_relative_to(root / "out")
    with pins_path.open("rb") as stream:
        pins_bytes = stream.read(65537)
    assert len(pins_bytes) <= 65536
    assert hashlib.sha256(pins_bytes).hexdigest() == os.environ[
        "RAPTOR_TEST_KEY_METADATA_RUNTIME_SHA256"]
    resources = json.loads(pins_bytes)["resources"]
    _verify_runtime_resources(resources)
    stdout, stderr = tmp_path / "worker.stdout", tmp_path / "worker.stderr"
    fixture = tmp_path / "fixture"
    fixture.mkdir(mode=0o700)
    with standalone_cli_env() as env:
        with stdout.open("wb") as out, stderr.open("wb") as err:
            completed = run_in_process_group(
                [sys.executable, "-B", "-c", _FIRST_UNREAD_CONFIG_WORKER,
                 str(root), str(fixture), _TARGET],
                timeout=20, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            )
    _verify_runtime_resources(resources)
    with stdout.open("rb") as stream:
        raw = stream.read(16385)
    assert len(raw) <= 16384
    assert completed.returncode == 0, (
        "first-unread-config native launch UNQUALIFIED: " + str(completed.returncode)
        + " " + raw.decode("ascii", "replace"))
    observed = json.loads(raw)
    assert observed["case"] == "first-unread-config"
    assert observed["unread_config_registered"] is True
    assert observed["target"]["ordinary_read"] is True
    assert observed["target"]["secret_denied"] is True
    assert all(0 < value <= 8 * 1024 * 1024
               for value in observed["target"]["file_limit"])


# Synthetic explicit environment qualification; no provider request or ambient values.
_EXPLICIT_SYNTHETIC_ENV_TARGET = r'''
import errno, json, os, resource, sys
from pathlib import Path
data, secret, protected, marker = sys.argv[1:]
Path(marker).write_bytes(b"entered")
assert Path(data).read_bytes() == b"ordinary fixture data"
try:
    value = Path(secret).read_bytes()
except OSError as error:
    assert protected == "1" and error.errno in (errno.EACCES, errno.EPERM, errno.ENOENT)
    denied = True
else:
    assert protected == "0" and value == b"K" * 32
    denied = False
groups = os.getgroups()
assert len(groups) <= 64
file_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
assert all(0 < value <= 8 * 1024 * 1024 for value in file_limit)
openai_present = "OPENAI_API_KEY" in os.environ
token_present = "LC_SYNTHETIC_API_TOKEN" in os.environ
ordinary_env_preserved = os.environ.get("LC_ALL") == "C"
assert not openai_present and not token_present
assert ordinary_env_preserved
print(json.dumps({"ordinary_read": True, "secret_denied": denied,
                  "groups": groups, "file_limit": file_limit,
                  "openai_key_present": openai_present,
                  "api_token_present": token_present,
                  "ordinary_env_preserved": ordinary_env_preserved}))
'''

_EXPLICIT_SYNTHETIC_ENV_WORKER = r'''
import json, os, sys
from pathlib import Path
root, fixture, target_source = sys.argv[1:]
sys.path.insert(0, root)
fixture = Path(fixture)
target, output, config_dir = (fixture / name for name in ("target", "output", "config"))
for path in (target, output, config_dir):
    path.mkdir(mode=0o700)
data = target / "data"
config = config_dir / "models.json"
marker = output / "target-entered"
data.write_bytes(b"ordinary fixture data")
config.write_bytes(b'{"models":[{"provider":"fixture","api_key":"SYNTHETIC_INLINE_CONFIG_KEY"}]}\n')
config.chmod(0o600)
os.environ["RAPTOR_CONFIG"] = str(config)

from core.security import mac_key
from core.sandbox import _spawn
assert Path(mac_key.__file__).resolve() == Path(root) / "core/security/mac_key.py"
assert Path(_spawn.__file__).resolve() == Path(root) / "core/sandbox/_spawn.py"
# No anchor, MAC read, config parse or selected-origin constructor precedes
# the actual native call. The original epoch must enroll the unread object.
assert not mac_key._NORMAL_DENIAL_RECORDS
assert not tuple(mac_key._RETAINED_KEYS)
assert mac_key._NORMAL_METADATA_SCOPE is None
assert mac_key._NORMAL_DENIAL_ACTIVE is None
assert not mac_key._NORMAL_DENIAL_FAILURE
reads = [str(path) for path in (Path("/usr"), Path("/lib"), Path("/lib64"),
                               Path("/bin"), Path("/sbin")) if path.exists()]
reads.append(str(target))
completed = _spawn.run_sandboxed(
    ["/usr/bin/python3.14", "-I", "-S", "-c", target_source,
     str(data), str(config), "1", str(marker)],
    target=str(target), output=str(output), block_network=True,
    nproc_limit=16, limits={}, writable_paths=[str(output)], readable_paths=reads,
    allowed_tcp_ports=None, seccomp_profile="full", seccomp_block_udp=True,
    env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
         "OPENAI_API_KEY": "SYNTHETIC-EXPLICIT-NOT-A-CREDENTIAL",
         "LC_SYNTHETIC_API_TOKEN": "SYNTHETIC-TOKEN-NOT-A-CREDENTIAL"},
    cwd=str(target), timeout=8,
    # The protected original owner must override caller False, not rely on
    # the caller asking for filtering. No ambient env dict is copied here.
    restrict_reads=True, strict_env=False, landlock_required=True,
    max_capture_bytes=16384,
)
captured = json.dumps({
    "returncode": completed.returncode,
    "setup_status": completed._setup_status,
    "stdout": completed.stdout,
    "stderr": completed.stderr,
}, sort_keys=True)
assert len(captured.encode("utf-8")) + 1 <= 262144
with (fixture / "spawn-result.json").open("x", encoding="utf-8") as record:
    record.write(captured + "\n")
assert completed._setup_status is None
assert completed.returncode == 0, (completed.returncode, completed.stderr)
assert completed.stderr == ""
assert marker.read_bytes() == b"entered"
observed = json.loads(completed.stdout)
assert observed["ordinary_read"] is True
assert observed["secret_denied"] is True
assert observed["openai_key_present"] is False
assert observed["api_token_present"] is False
assert observed["ordinary_env_preserved"] is True
assert all(0 < value <= 8 * 1024 * 1024 for value in observed["file_limit"])
# This distinguishes first-use metadata enrollment from a generic omitted
# read grant that could independently deny a path without registering it.
identity = mac_key._retained_fd_identity(config.stat())
assert identity in mac_key._NORMAL_DENIAL_RECORDS
assert mac_key._NORMAL_DENIAL_RECORDS[identity].identity == identity
mac_key._NORMAL_DENIAL_RECORDS[identity].require_current()
assert not mac_key._NORMAL_DENIAL_FAILURE
assert mac_key._NORMAL_DENIAL_ACTIVE is None
assert mac_key._NORMAL_DENIAL_SEALED
print(json.dumps({"case": "explicit-synthetic-environment", "unread_config_registered": True,
                  "target": observed}))
'''


def test_real_explicit_synthetic_credentials_are_filtered(tmp_path):
    """Protected original route overrides caller False; no ambient secrets."""
    import resource

    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    assert all(0 < value <= 8 * 1024 * 1024
               for value in resource.getrlimit(resource.RLIMIT_FSIZE))
    root = Path(__file__).resolve().parents[3]
    pins_path = Path(os.environ["RAPTOR_TEST_KEY_METADATA_RUNTIME_PINS"]).resolve(strict=True)
    assert pins_path.is_relative_to(root / "out")
    with pins_path.open("rb") as stream:
        pins_bytes = stream.read(65537)
    assert len(pins_bytes) <= 65536
    assert hashlib.sha256(pins_bytes).hexdigest() == os.environ[
        "RAPTOR_TEST_KEY_METADATA_RUNTIME_SHA256"]
    resources = json.loads(pins_bytes)["resources"]
    _verify_runtime_resources(resources)
    stdout, stderr = tmp_path / "worker.stdout", tmp_path / "worker.stderr"
    fixture = tmp_path / "fixture"
    fixture.mkdir(mode=0o700)
    with standalone_cli_env() as env:
        with stdout.open("wb") as out, stderr.open("wb") as err:
            completed = run_in_process_group(
                [sys.executable, "-B", "-c", _EXPLICIT_SYNTHETIC_ENV_WORKER,
                 str(root), str(fixture), _EXPLICIT_SYNTHETIC_ENV_TARGET],
                timeout=20, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            )
    _verify_runtime_resources(resources)
    with stdout.open("rb") as stream:
        raw = stream.read(16385)
    assert len(raw) <= 16384
    assert completed.returncode == 0, (
        "explicit synthetic credential filtering UNQUALIFIED: " + str(completed.returncode)
        + " " + raw.decode("ascii", "replace"))
    observed = json.loads(raw)
    assert observed["case"] == "explicit-synthetic-environment"
    assert observed["unread_config_registered"] is True
    assert observed["target"]["ordinary_read"] is True
    assert observed["target"]["secret_denied"] is True
    assert observed["target"]["openai_key_present"] is False
    assert observed["target"]["api_token_present"] is False
    assert observed["target"]["ordinary_env_preserved"] is True
    assert all(0 < value <= 8 * 1024 * 1024
               for value in observed["target"]["file_limit"])
