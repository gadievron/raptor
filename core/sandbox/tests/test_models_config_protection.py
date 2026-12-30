"""Active credential-file protection through real sandbox backends."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

from core.sandbox._protected_paths import models_config_read_paths
from core.sandbox import seatbelt


@pytest.mark.parametrize("spelling", ["default", "absolute", "relative", "symlink"])
def test_config_location_uses_parent_setup_without_loading_models(monkeypatch, tmp_path, spelling):
    home = tmp_path / "home"
    config = home / ".config/raptor/models.json"
    config.parent.mkdir(parents=True)
    config.write_bytes(b"not JSON; locating config must not parse it")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    if spelling == "default":
        monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
        lexical = str(config)
    else:
        value = str(config) if spelling == "absolute" else str(config.relative_to(tmp_path))
        if spelling == "symlink":
            link = tmp_path / "config-link"
            link.symlink_to(config)
            value = str(link)
        monkeypatch.setenv("RAPTOR_CONFIG", value)
        lexical = os.path.abspath(value)
    assert models_config_read_paths() == tuple(dict.fromkeys((lexical, str(config.resolve()))))
    assert os.environ["HOME"] == str(home)


def test_unresolvable_config_path_preserves_existing_policy(monkeypatch, caplog):
    from core.llm import detection

    monkeypatch.setattr(detection, "_models_config_path", Mock(side_effect=ValueError("bad path")))
    assert models_config_read_paths() == ()
    assert "existing read policy retained" in caplog.text


@pytest.mark.parametrize("audit_mode", [False, True])
def test_seatbelt_adds_overriding_data_deny_for_actual_config(monkeypatch, tmp_path, audit_mode):
    config = tmp_path / "credentials/models.json"
    config.parent.mkdir()
    config.write_text("dummy private data")
    link = tmp_path / "models-link.json"
    link.symlink_to(config)
    monkeypatch.setenv("RAPTOR_CONFIG", str(link))
    profile = seatbelt.build_profile(
        target=str(tmp_path), readable_paths=[str(tmp_path)],
        restrict_reads=True, audit_mode=audit_mode,
    )
    for path in (link, config):
        assert f"(deny file-read-data (literal {seatbelt._quote_sbpl(str(path))}))" in profile
    if audit_mode:
        assert "(allow file-read* (with report))" in profile
    else:
        assert f"(subpath {seatbelt._quote_sbpl(str(tmp_path))})" in profile


def test_read_unrestricted_profile_never_resolves_credentials(monkeypatch, tmp_path):
    from core.sandbox import _protected_paths

    resolver = Mock(side_effect=AssertionError("unrestricted helper resolved protected config"))
    monkeypatch.setattr(_protected_paths, "models_config_read_paths", resolver)
    seatbelt.build_profile(target=str(tmp_path), restrict_reads=False)
    resolver.assert_not_called()


@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux", reason="Linux bind views")
def test_protected_file_maps_to_all_pinned_directory_aliases(tmp_path):
    from core.sandbox.mount_ns import _protected_read_views

    config = str(tmp_path / "private/models.json")
    bindings = [(str(tmp_path / "private"), "/config-alias"),
                (str(tmp_path), "/second-alias"),
                (str(tmp_path / "private-neighbour"), "/unrelated")]
    views = _protected_read_views(iter([config]), bindings)
    assert config in views
    assert "/config-alias/models.json" in views
    assert "/second-alias/private/models.json" in views
    assert not any(path.startswith("/unrelated/") for path in views)


_CHILD = r'''
import json, sys
from pathlib import Path
secret, public = map(Path, sys.argv[1:])
try:
    private_bytes = secret.read_bytes()
except OSError:
    private_bytes = b""
print(json.dumps({"private_exposed": bool(private_bytes),
                  "public_readable": public.read_text() == "public fixture"}))
'''


def _fixture_paths(tmp_path, monkeypatch, placement):
    target, output, private = (tmp_path / name for name in ("target", "output", "private"))
    for directory in (target, output, private):
        directory.mkdir(mode=0o700)
    public = target / "public.txt"
    public.write_text("public fixture")
    config = (output if placement == "output" else target) / "models.json"
    readable = []
    child_path = config
    if placement in ("separate", "directory-alias", "exact-grant", "file-overlay"):
        config = private / "models.json"
        if placement == "directory-alias":
            directory_alias = tmp_path / "config-alias"
            directory_alias.symlink_to(private, target_is_directory=True)
            readable.append(str(directory_alias))
            child_path = directory_alias / config.name
        elif placement == "exact-grant":
            readable.append(str(config))
            child_path = config
        elif placement == "separate":
            child_path = config
        else:
            child_path = output / "presented-config.json"
    config.write_text("dummy-private-config")
    config.chmod(0o600)
    active_path = config
    if placement == "symlink-override":
        active_path = target / "models-link.json"
        active_path.symlink_to(config)
        child_path = active_path
    monkeypatch.setenv("RAPTOR_CONFIG", str(active_path))
    return target, output, config, child_path, public, readable


@pytest.mark.integration
@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux", reason="Linux mount-namespace enforcement")
@pytest.mark.fresh_process
def test_mount_namespace_hides_config_contents_but_keeps_public_file(monkeypatch, tmp_path):
    from core.sandbox import run
    from core.sandbox._spawn import mount_ns_available
    from core.sandbox.landlock import check_landlock_available

    if not mount_ns_available() or not check_landlock_available():
        pytest.skip("mount namespaces and Landlock required for actual denial proof")
    target, output, config, child_path, public, readable = _fixture_paths(tmp_path, monkeypatch, "separate")
    result = run(
        ["/usr/bin/python3", "-I", "-S", "-c", _CHILD, str(child_path), str(public)],
        target=str(target), output=str(output), restrict_reads=True,
        readable_paths=readable, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    if not result.sandbox_info.get("mount_ns_active"):
        pytest.skip("mount-namespace lane was not available for this invocation")
    # The native contract is denial and public-file access, not silence;
    # warning emission is checked by the focused mask tests below.
    assert json.loads(result.stdout) == {"private_exposed": False, "public_readable": True}
    assert config.read_text() == "dummy-private-config"
    assert config.stat().st_mode & 0o777 == 0o600


def _reasons(error):
    while error is not None:
        yield str(error)
        error = error.__cause__


@pytest.mark.integration
@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux", reason="Linux mount-namespace enforcement")
@pytest.mark.fresh_process
@pytest.mark.parametrize("placement,reason", [
    ("target", "contains, RAPTOR's models config or signing key"),
    ("symlink-override", "contains, RAPTOR's models config or signing key"),
    ("output", "would be able to write to"),
    ("directory-alias", "contains, RAPTOR's models config or signing key"),
    ("exact-grant", "contains, RAPTOR's models config or signing key"),
    ("file-overlay", "live keys cannot use unverified mount overlays"),
])
def test_launch_that_hands_out_the_config_is_refused(monkeypatch, tmp_path, placement, reason):
    """These folders or files lead to the config, so nothing is started at all."""
    from core.sandbox import SandboxSetupError, run
    from core.sandbox._spawn import mount_ns_available
    from core.sandbox.landlock import check_landlock_available

    if not mount_ns_available() or not check_landlock_available():
        pytest.skip("mount namespaces and Landlock required for actual denial proof")
    target, output, config, child_path, _public, readable = _fixture_paths(tmp_path, monkeypatch, placement)
    marker = output / "command-ran"
    with pytest.raises(SandboxSetupError) as refusal:
        run(["/usr/bin/touch", str(marker)],
            target=str(target), output=str(output), restrict_reads=True,
            readable_paths=readable, capture_output=True, text=True, timeout=60,
            etc_overlay={str(child_path): str(config)} if placement == "file-overlay" else None)
    assert any(reason in text for text in _reasons(refusal.value))
    if placement == "directory-alias":  # the user asked for the link and may not know where it leads
        said = f"able to read {readable[0]}, which leads to {config.parent}."
        assert any(said in text for text in _reasons(refusal.value))
    assert not marker.exists()
    assert config.read_text() == "dummy-private-config"


@pytest.mark.integration
@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux", reason="Linux unrestricted refusal")
@pytest.mark.fresh_process
def test_read_unrestricted_sandbox_is_refused_beside_the_config(monkeypatch, tmp_path):
    from core.sandbox import run
    from core.sandbox._spawn import mount_ns_available
    from core.sandbox.errors import LiveKeyModeRefused

    if not mount_ns_available():
        pytest.skip("mount namespaces required: another refusal would come first")
    target, output, config, _child_path, _public, _readable = _fixture_paths(tmp_path, monkeypatch, "target")
    marker = output / "command-ran"
    with pytest.raises(LiveKeyModeRefused, match="enforced read-restricted backend"):
        run(["/usr/bin/touch", str(marker)], target=str(target), output=str(output),
            restrict_reads=False, capture_output=True, text=True, timeout=60)
    assert not marker.exists()
    assert config.read_text() == "dummy-private-config"


@pytest.mark.integration
@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux", reason="Linux mountless refusal")
@pytest.mark.fresh_process
def test_mountless_lane_is_refused_beside_the_config(monkeypatch, tmp_path):
    """Without a mount view the read allowlist alone would expose the config."""
    from core.config import RaptorConfig
    from core.sandbox._spawn import run_sandboxed, mount_ns_available
    from core.sandbox.errors import SandboxSetupError
    from core.sandbox.landlock import check_landlock_available

    if not mount_ns_available() or not check_landlock_available():
        pytest.skip("existing namespace/Landlock backend required for mountless control")
    target, output, config, _child_path, _public, _readable = _fixture_paths(tmp_path, monkeypatch, "target")
    marker = output / "command-ran"
    with pytest.raises(SandboxSetupError, match="require a private filesystem view"):
        run_sandboxed(
            ["/usr/bin/touch", str(marker)],
            target=str(target), output=str(output), block_network=False,
            nproc_limit=1024, limits={}, writable_paths=[str(output)],
            readable_paths=["/usr", "/lib", "/lib64", "/etc", str(target)],
            allowed_tcp_ports=None, seccomp_profile="full", seccomp_block_udp=False,
            env=RaptorConfig.get_safe_env(), cwd=str(target), timeout=30,
            restrict_reads=True, skip_mount_ns=True,
        )
    assert not marker.exists()
    assert config.read_text() == "dummy-private-config"


@pytest.mark.integration
@pytest.mark.darwin_native
@pytest.mark.skipif(sys.platform != "darwin", reason="Native Seatbelt enforcement")
@pytest.mark.parametrize("audit_mode", [False, True])
def test_native_seatbelt_denies_config_through_broad_read_grant(monkeypatch, tmp_path, audit_mode):
    from core.sandbox import run
    from core.sandbox.probes import check_seatbelt_available

    if not check_seatbelt_available():
        pytest.skip("sandbox-exec unavailable on this Mac")
    streamers = []
    if audit_mode:
        from core.sandbox import seatbelt_audit

        original_start = seatbelt_audit.start_log_streamer

        def retain_streamer(*args, **kwargs):
            streamer = original_start(*args, **kwargs)
            streamers.append(streamer)
            return streamer

        monkeypatch.setattr(seatbelt_audit, "start_log_streamer", retain_streamer)
    target, output, config, child_path, public, _readable = _fixture_paths(tmp_path, monkeypatch, "symlink-override")
    result = run(
        [sys.executable, "-I", "-S", "-c", _CHILD, str(child_path), str(public)],
        target=str(target), output=str(output), restrict_reads=True,
        readable_paths=[str(tmp_path), sys.prefix, sys.base_prefix,
                        str(Path(sys.executable).resolve().parent)],
        audit=audit_mode, audit_required=audit_mode,
        audit_run_dir=str(output) if audit_mode else None,
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"private_exposed": False, "public_readable": True}
    assert config.read_text() == "dummy-private-config"
    if audit_mode:
        assert result.sandbox_info.get("audit_engaged") is True
        assert len(streamers) == 1
        streamer = streamers[0]
        assert streamer._producer_reaped is True
        assert streamer._stop_complete is True
        assert streamer._stopped.is_set()
        for thread in (streamer._reader, streamer._lineage_poller):
            assert thread is not None
            assert not thread.is_alive()
        assert streamer._proc is not None
        assert streamer._proc.returncode is not None
        assert streamer._stdout_closed is True
        assert streamer._proc.stdout is not None
        assert streamer._proc.stdout.closed


@pytest.mark.parametrize("state", ["absent", "masked", "directory", "mount-error"])
def test_config_mask_success_is_quiet_and_degradation_remains_visible(monkeypatch, tmp_path, state):
    from core.sandbox import mount_ns
    from types import SimpleNamespace

    # Model Linux's descriptor-only open without requiring its O_PATH flag
    # on the test host. The mount remains a controlled callable below;
    # real namespace and Seatbelt enforcement have separate tests.
    path_flag = 1 << 30
    path_opens = []

    def owned_open(path, flags, mode=0o777):
        if flags & path_flag:
            path_opens.append((path, flags))
            assert flags == path_flag | os.O_NOFOLLOW | os.O_CLOEXEC
            flags = (flags & ~path_flag) | os.O_RDONLY
        return os.open(path, flags, mode)

    monkeypatch.setattr(mount_ns, 'os', SimpleNamespace(
        open=owned_open, O_PATH=path_flag, O_CREAT=os.O_CREAT,
        O_EXCL=os.O_EXCL, O_RDONLY=os.O_RDONLY, O_NOFOLLOW=os.O_NOFOLLOW,
        O_CLOEXEC=os.O_CLOEXEC, fstat=os.fstat, close=os.close, unlink=os.unlink,
    ))

    (tmp_path / 'run').mkdir()
    config = tmp_path / 'models.json'
    if state == 'directory':
        config.mkdir()
    elif state != 'absent':
        config.write_bytes(b'owned dummy config')
    warnings = []
    mounts = []

    def mount(*args):
        mounts.append(args)
        if state == 'mount-error':
            raise PermissionError(13, 'owned mount refusal')

    monkeypatch.setattr(mount_ns, '_mount', mount)
    monkeypatch.setattr(mount_ns, 'warn_post_fork', warnings.append)
    mount_ns._mask_protected_read_files(str(tmp_path), ['/models.json'])
    assert len(path_opens) == 1
    assert len(mounts) == (1 if state in ('masked', 'mount-error') else 0)
    if state in ('absent', 'masked'):
        assert warnings == []
    else:
        assert b'unavailable=1' in warnings[-1]
        if state == 'mount-error':
            assert b'mask failed' in warnings[0]
    if config.is_file():
        assert config.read_bytes() == b'owned dummy config'
    assert not (tmp_path / 'run/.models-config-mask').exists()
