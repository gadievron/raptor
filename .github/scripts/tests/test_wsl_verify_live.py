"""Mechanics tests for the live-WSL verification checklist.

Hermetic: probes are stubbed — nothing here touches WSL, the sandbox,
or the consent store.  What is pinned is the harness contract the CI
jobs rely on: registry integrity, status/kind coercion, exit-code
semantics (assert failures and probe errors redden the job; strict
mode reddens skipped asserts), JSON artifact shape, and summary
escaping of probe-derived bytes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPT = Path(__file__).resolve().parents[1] / "wsl_verify_live.py"


@pytest.fixture(scope="module")
def mod():
    with module_registry_scope("wsl_verify_live") as modules:
        modules.pop("wsl_verify_live", None)
        original_sys_path = sys.path
        try:
            # The helper's own repository-path insertion stays in this copy.
            sys.path = [str(_SCRIPT.parent), *original_sys_path]
            import wsl_verify_live as module

            if module.__file__ is None or Path(module.__file__).resolve() != _SCRIPT:
                raise ImportError("wsl_verify_live resolved outside the repository")
            if (module.__spec__ is None or module.__spec__.origin is None
                    or Path(module.__spec__.origin).resolve() != _SCRIPT):
                raise ImportError("wsl_verify_live has a foreign import origin")
        finally:
            sys.path = original_sys_path
        yield module


def _item(mod, item_id: str, kind: str, probe, section: str = "facts"):
    return mod.Item(item_id, "test#1", section, kind, "stub item", probe)


def _run(mod, items):
    return mod.run_items(items, mod.Context())


# ---------------------------------------------------------------------------
# registry integrity
# ---------------------------------------------------------------------------

def test_registry_ids_unique(mod):
    ids = [item.item_id for item in mod.REGISTRY]
    assert len(ids) == len(set(ids))


def test_registry_sections_and_kinds_valid(mod):
    for item in mod.REGISTRY:
        assert item.section in mod.SECTIONS, item.item_id
        assert item.kind in (mod.KIND_RECORD, mod.KIND_ASSERT), item.item_id
        assert item.description, item.item_id
        assert callable(item.probe), item.item_id
        assert "#" in item.series_ref, item.item_id


def test_every_section_nonempty(mod):
    for section in mod.SECTIONS:
        assert any(i.section == section for i in mod.REGISTRY), section


def test_asserted_item_set_pinned(mod):
    """A silent assert→record downgrade must fail HERE, not surface as
    a quietly-weaker CI leg. Deliberate kind changes edit this pin."""
    asserted = {i.item_id for i in mod.REGISTRY
                if i.kind == mod.KIND_ASSERT}
    recorded = {i.item_id for i in mod.REGISTRY
                if i.kind == mod.KIND_RECORD}
    assert asserted == {
        "drvfs-case-insensitive", "drvfs-world-writable",
        "env-plus-marker", "flock-cross-distro", "floor-host-consent",
        "grant-non-tty", "grant-via-pty", "interop-escape-mount-ns",
        "interop-escape-ns-only", "interop-plumbing", "kernel-family",
        "live-ns-only-run", "machine-id",
        "mkfifo-on-drvfs", "mnt-target-exemption", "mount-ns-masks",
        "posture-banner", "refusal-names-ceremony",
        "rename-cross-client", "revoke", "run-wsl-regrant",
        "tmpdir-latch-drvfs", "tmpdir-latch-ext4", "unshare-mask-strip",
        "v9fs-magic-mnt", "wsl-detection", "wsl1-banner",
        "wsl1-disable-escape", "wsl1-flavour", "wsl1-refusal",
        "wsl2-flavour",
    }
    assert recorded == {
        "casefold-samples", "host-surfaces", "kernel-identity",
        "landlock-availability", "lsm-list", "marker-setup", "per-dir-case-sensitive",
        "perf-pmu", "pregrant-clean", "wsl1-f-types",
        "wsl1-kernel-identity",
    }
    # Exact named sets above are the policy; avoid a second size census.


# ---------------------------------------------------------------------------
# runner status handling
# ---------------------------------------------------------------------------

def test_assert_pass_and_fail_recorded(mod):
    items = [
        _item(mod, "a", mod.KIND_ASSERT,
              lambda _c: mod.ProbeResult(mod.STATUS_PASS, value=1,
                                         expected=1)),
        _item(mod, "b", mod.KIND_ASSERT,
              lambda _c: mod.ProbeResult(mod.STATUS_FAIL, value=2,
                                         expected=1)),
    ]
    results = _run(mod, items)
    assert results["a"]["status"] == mod.STATUS_PASS
    assert results["b"]["status"] == mod.STATUS_FAIL
    assert results["b"]["expected"] == 1


def test_probe_exception_becomes_error(mod):
    def boom(_ctx):
        raise RuntimeError("probe exploded")

    results = _run(mod, [_item(mod, "x", mod.KIND_ASSERT, boom)])
    assert results["x"]["status"] == mod.STATUS_ERROR
    assert "probe exploded" in results["x"]["detail"]


def test_probe_skip_becomes_skipped_with_reason(mod):
    def skip(_ctx):
        raise mod.ProbeSkip("no second distro")

    results = _run(mod, [_item(mod, "x", mod.KIND_ASSERT, skip)])
    assert results["x"]["status"] == mod.STATUS_SKIPPED
    assert "no second distro" in results["x"]["detail"]


def test_invalid_status_for_kind_coerced_to_error(mod):
    # A record item may not claim pass/fail; an assert item may not
    # claim recorded — the runner refuses the contract violation.
    rec = _item(mod, "r", mod.KIND_RECORD,
                lambda _c: mod.ProbeResult(mod.STATUS_PASS))
    asrt = _item(mod, "a", mod.KIND_ASSERT,
                 lambda _c: mod.ProbeResult(mod.STATUS_RECORDED))
    results = _run(mod, [rec, asrt])
    assert results["r"]["status"] == mod.STATUS_ERROR
    assert results["a"]["status"] == mod.STATUS_ERROR


def test_one_probe_fault_does_not_abort_the_walk(mod):
    def boom(_ctx):
        raise RuntimeError("boom")

    items = [
        _item(mod, "first", mod.KIND_ASSERT, boom),
        _item(mod, "second", mod.KIND_RECORD,
              lambda _c: mod.ProbeResult(mod.STATUS_RECORDED, value="ok")),
    ]
    results = _run(mod, items)
    assert results["second"]["status"] == mod.STATUS_RECORDED


# ---------------------------------------------------------------------------
# section verdict / strict semantics
# ---------------------------------------------------------------------------

def _results(mod, rows):
    return {
        f"i{n}": {"series_ref": "t#1", "kind": kind, "description": "d",
                  "status": status, "value": None, "expected": None,
                  "detail": ""}
        for n, (kind, status) in enumerate(rows)
    }


def test_ok_all_green(mod):
    rows = [(mod.KIND_ASSERT, mod.STATUS_PASS),
            (mod.KIND_RECORD, mod.STATUS_RECORDED)]
    assert mod.section_ok(_results(mod, rows), strict=False) is True
    assert mod.section_ok(_results(mod, rows), strict=True) is True


def test_assert_fail_reddens(mod):
    rows = [(mod.KIND_ASSERT, mod.STATUS_FAIL)]
    assert mod.section_ok(_results(mod, rows), strict=False) is False


def test_error_reddens_even_on_record_items(mod):
    rows = [(mod.KIND_RECORD, mod.STATUS_ERROR)]
    assert mod.section_ok(_results(mod, rows), strict=False) is False


def test_skipped_assert_passes_only_without_strict(mod):
    rows = [(mod.KIND_ASSERT, mod.STATUS_SKIPPED)]
    assert mod.section_ok(_results(mod, rows), strict=False) is True
    assert mod.section_ok(_results(mod, rows), strict=True) is False


def test_skipped_record_never_reddens(mod):
    rows = [(mod.KIND_RECORD, mod.STATUS_SKIPPED)]
    assert mod.section_ok(_results(mod, rows), strict=True) is True


# ---------------------------------------------------------------------------
# summary + artifact
# ---------------------------------------------------------------------------

def test_summary_escapes_probe_derived_bytes(mod):
    # OSC sequence + a bidi override — both must leave the summary as
    # escapes (the shared log_sanitisation contract).
    hostile = "value\x1b]0;pwned\x07‮end"
    results = _run(mod, [_item(
        mod, "h", mod.KIND_ASSERT,
        lambda _c: mod.ProbeResult(mod.STATUS_FAIL, value=hostile,
                                   expected="clean", detail=hostile))])
    text = mod.render_summary("facts", results)
    assert "\x1b" not in text
    assert "\x07" not in text
    assert "‮" not in text
    assert "\\x1b" in text
    assert "\\u202e" in text


def test_summary_bounds_long_values(mod):
    results = _run(mod, [_item(
        mod, "long", mod.KIND_ASSERT,
        lambda _c: mod.ProbeResult(mod.STATUS_FAIL, value="v" * 5000,
                                   expected=""))])
    text = mod.render_summary("facts", results)
    assert "...[+" in text  # the shared sanitiser's elision marker
    assert len(text) < 5000


def test_payload_shape_and_json_roundtrip(mod, tmp_path, monkeypatch):
    monkeypatch.setattr(
        mod, "_read_first_line",
        lambda path: ("owned-mechanics-kernel"
                      if path == "/proc/sys/kernel/osrelease"
                      else pytest.fail("unexpected WSL mechanics metadata path")),
    )
    items = [
        _item(mod, "a", mod.KIND_ASSERT,
              lambda _c: mod.ProbeResult(mod.STATUS_PASS, value=True,
                                         expected=True)),
        _item(mod, "b", mod.KIND_RECORD,
              lambda _c: mod.ProbeResult(mod.STATUS_RECORDED,
                                         value={"k": Path("/x")})),
    ]
    payload = mod.build_payload("facts", _run(mod, items), strict=True)
    assert payload["section"] == "facts"
    assert payload["ok"] is True
    assert set(payload["items"]) == {"a", "b"}
    assert "osrelease" in payload["host"]
    # default=str in the writer: non-JSON values (Path) must serialise.
    out = tmp_path / "artifact.json"
    out.write_text(json.dumps(payload, indent=2, default=str))
    assert json.loads(out.read_text())["items"]["b"]["value"]["k"] == "/x"


def test_main_exit_codes(mod, tmp_path, monkeypatch):
    monkeypatch.setattr(
        mod, "_read_first_line",
        lambda path: ("owned-mechanics-kernel"
                      if path == "/proc/sys/kernel/osrelease"
                      else pytest.fail("unexpected WSL mechanics metadata path")),
    )
    # Route a stub registry through the real CLI: exit 0 on green,
    # exit 1 when an assert item fails.
    green = [_item(mod, "g", mod.KIND_ASSERT,
                   lambda _c: mod.ProbeResult(mod.STATUS_PASS))]
    red = [_item(mod, "r", mod.KIND_ASSERT,
                 lambda _c: mod.ProbeResult(mod.STATUS_FAIL))]
    out = tmp_path / "o.json"
    monkeypatch.setattr(mod, "REGISTRY", green)
    assert mod.main(["--section", "facts", "--json-out", str(out)]) == 0
    monkeypatch.setattr(mod, "REGISTRY", red)
    assert mod.main(["--section", "facts", "--json-out", str(out)]) == 1
    saved = json.loads(out.read_text())
    assert saved["ok"] is False


def test_main_strict_flag_carries_into_verdict(mod, tmp_path, monkeypatch):
    monkeypatch.setattr(
        mod, "_read_first_line",
        lambda path: ("owned-mechanics-kernel"
                      if path == "/proc/sys/kernel/osrelease"
                      else pytest.fail("unexpected WSL mechanics metadata path")),
    )
    skipping = [_item(mod, "s", mod.KIND_ASSERT,
                      lambda _c: (_ for _ in ()).throw(
                          mod.ProbeSkip("prereq absent")))]
    out = tmp_path / "o.json"
    monkeypatch.setattr(mod, "REGISTRY", skipping)
    assert mod.main(["--section", "facts", "--json-out", str(out)]) == 0
    assert mod.main(["--section", "facts", "--json-out", str(out),
                     "--strict"]) == 1


# ---------------------------------------------------------------------------
# pure helpers
# ---------------------------------------------------------------------------

def test_interop_child_verdict(mod):
    assert mod._interop_child_verdict(
        "PE OSError 2\nCONNECT denied 2\nBINFMT_WRITE denied 13\n") is True
    assert mod._interop_child_verdict("PE out True\n") is False
    assert mod._interop_child_verdict("CONNECT ok /run/WSL/1\n") is False


def test_printable_passthrough(mod):
    assert mod._printable("plain ascii — ok") == "plain ascii — ok"


@pytest.mark.parametrize("available", [False, True])
def test_grant_matches_real_kernel_capability(mod, monkeypatch, available):
    from core.sandbox import host_consent
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(mod, "_landlock_available", lambda: available)
    monkeypatch.setattr(mod, "_pty_grant", lambda: (
        3 if available else 0, "Landlock is available" if available else "granted"))
    monkeypatch.setattr(host_consent, "marker_status", lambda: {
        "applies": not available, "present": not available})
    assert mod.probe_grant_via_pty(mod.Context()).status == mod.STATUS_PASS
    monkeypatch.setattr(mod, "_pty_grant", lambda: (0, "granted"))
    if available:
        assert mod.probe_grant_via_pty(mod.Context()).status == mod.STATUS_FAIL


@pytest.mark.parametrize("available", [False, True])
def test_floor_matches_capability_without_lowering_default(mod, monkeypatch, available):
    from core.sandbox import context, tiers
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(mod, "_landlock_available", lambda: available)
    expected = ((tiers.ContainmentTier.MOUNT_NS, tiers.FLOOR_SOURCE_DEFAULT)
                if available else (tiers.ContainmentTier.NS_NOMOUNT, tiers.FLOOR_SOURCE_HOST))
    monkeypatch.setattr(context, "resolve_untrusted_floor", lambda: expected)
    assert mod.probe_floor_host_consent(mod.Context()).status == mod.STATUS_PASS
    monkeypatch.setattr(context, "resolve_untrusted_floor", lambda: (
        tiers.ContainmentTier.LANDLOCK_ONLY, tiers.FLOOR_SOURCE_ENV))
    assert mod.probe_floor_host_consent(mod.Context()).status == mod.STATUS_FAIL


@pytest.mark.parametrize("available", [False, True])
def test_live_run_checks_capability_notice_count(mod, monkeypatch, available):
    import subprocess
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(mod, "_landlock_available", lambda: available)
    stderr = "" if available else "proceeding on"
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a, 0, "live-probe-ok", stderr))
    assert mod.probe_live_ns_only_run(mod.Context()).status == mod.STATUS_PASS
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a, 1, "", "floor refused"))
    assert mod.probe_live_ns_only_run(mod.Context()).status == mod.STATUS_FAIL
    assert "target=target" in mod._LIVE_RUN_CHILD


@pytest.mark.parametrize("shape", ["complete", "empty", "torn", "error"])
def test_rename_requires_complete_successful_reader(mod, monkeypatch, tmp_path, shape):
    import hashlib
    import subprocess
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(mod, "_second_distro", lambda ctx: "other")
    monkeypatch.setattr(mod.Context, "drvfs_scratch", lambda ctx: tmp_path)
    digest = hashlib.md5(b"A" * 65536).hexdigest()
    lines = "\n".join([digest] * 200) + "\n"
    if shape == "empty":
        lines = ""
    elif shape == "torn":
        lines = "bad\n" + lines
    def reader(distro, argv, timeout):
        assert argv[:3] == ["/usr/bin/python3", "-I", "-c"]
        assert argv[-1] == str(tmp_path / "swap.dat")
        return subprocess.CompletedProcess(argv, 1 if shape == "error" else 0,
                                           lines, "reader diagnostic")
    monkeypatch.setattr(mod, "_run_in_distro", reader)
    result = mod.probe_rename_cross_client(mod.Context())
    assert result.status == (mod.STATUS_PASS if shape == "complete" else mod.STATUS_FAIL)
    assert "reader diagnostic" in result.detail


@pytest.mark.parametrize("available", [False, True])
def test_banner_uses_live_landlock_posture(mod, monkeypatch, available):
    from core.startup import wsl
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(mod, "_landlock_available", lambda: available)
    def advisories(landlock_ok):
        assert landlock_ok is available
        return [] if available else ["untrusted floor ns-only by host consent"]
    monkeypatch.setattr(wsl, "wsl_advisories", advisories)
    assert mod.probe_posture_banner(mod.Context()).status == mod.STATUS_PASS
    monkeypatch.setattr(wsl, "wsl_advisories", lambda **kw: ["without Landlock"])
    assert mod.probe_posture_banner(mod.Context()).status == mod.STATUS_FAIL


def test_rename_reader_reads_every_payload_without_shell(mod, monkeypatch, tmp_path, capsys):
    import hashlib
    target = tmp_path / "payload with spaces"
    target.write_bytes(b"A" * 65536)
    monkeypatch.setattr(sys, "argv", ["reader", str(target)])
    exec(compile(mod._RENAME_READER, "<rename-reader>", "exec"), {})
    lines = capsys.readouterr().out.splitlines()
    assert lines == [hashlib.md5(target.read_bytes()).hexdigest()] * 200


def test_wsl_test_jobs_provision_namespace_helpers():
    import re
    workflow = _SCRIPT.parents[1] / "workflows" / "wsl.yml"
    body = workflow.read_text().split("\njobs:\n", 1)[1]
    parts = re.split(r"^  (\S+):\n", body, flags=re.MULTILINE)
    jobs = {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}
    for name in ("wsl-tests", "sandbox-live"):
        steps = jobs[name].split("      - name:")
        setup, = [step for step in steps
                  if "uses: ./.github/actions/wsl-setup" in step]
        packages = re.search(r"^          additional-packages: (.+)$",
                             setup, flags=re.MULTILINE)
        assert packages is not None
        assert {"uidmap", "util-linux"} <= set(packages.group(1).split())
        assert any("apparmor_restrict_unprivileged_userns" in step for step in steps)


def test_wsl_jobs_install_raptor_as_its_guide_says():
    """Only ``uv sync`` replaces a Python of the distribution that is too old."""
    root = _SCRIPT.parents[2]
    guide = (root / "docs" / "installation.md").read_text()
    jobs = (root / ".github" / "workflows" / "wsl.yml").read_text().split(" to the distro filesystem and install deps\n")[1:]
    assert len(jobs) == 4
    assert "uv sync --locked" in guide and ".venv/bin/activate" in guide
    for job in jobs:
        assert '/uv" sync --locked --project "$HOME/raptor"' in job
        assert '. "$HOME/raptor/.venv/bin/activate"' in job
        assert "uv pip install" not in job


def test_live_child_supplies_distinct_owned_target_and_output(mod, monkeypatch, capsys):
    from core.sandbox import context
    from types import SimpleNamespace
    captured = []
    def run(argv, **kwargs):
        target, output = Path(kwargs["target"]), Path(kwargs["output"])
        assert target.is_dir() and output.is_dir()
        assert target != output
        assert argv == ["/bin/echo", "live-probe-ok"]
        assert "fake_home" not in kwargs
        captured.extend((target, output))
        return SimpleNamespace(stdout="live-probe-ok\n", returncode=0)
    monkeypatch.setattr(context, "run_untrusted", run)
    monkeypatch.setattr(sys, "argv", ["probe", str(mod.REPO_ROOT)])
    monkeypatch.setattr(sys, "path", sys.path.copy())
    with pytest.raises(SystemExit) as exited:
        exec(compile(mod._LIVE_RUN_CHILD, "<live-run-child>", "exec"), {})
    assert exited.value.code == 0
    assert capsys.readouterr().out == "live-probe-ok\n"
    assert len(captured) == 2 and all(not path.exists() for path in captured)


@pytest.mark.parametrize("probe", ["helper", "untrusted", "mnt"])
def test_python_probes_declare_runtime_and_output(mod, monkeypatch, tmp_path, probe):
    from core import sandbox
    from core.sandbox import context, python_paths
    from types import SimpleNamespace
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(python_paths, "python_runtime_tool_paths", lambda: ["/owned/runtime"])
    monkeypatch.setattr(mod.Context, "drvfs_scratch", lambda ctx: tmp_path)
    captured = []
    def run(argv, **kwargs):
        assert kwargs["tool_paths"] == ["/owned/runtime"]
        assert Path(kwargs["output"]).is_dir()
        assert Path(kwargs["target"]).is_dir()
        captured.append(kwargs)
        return SimpleNamespace(returncode=0, stderr="", sandbox_info={"mount_ns_active": True},
                               stdout="PE OSError 1\nCONNECT denied 1\nBINFMT_WRITE denied 1\n"
                                      "TARGET in-tree-token\nSIBLING denied 1\n")
    monkeypatch.setattr(sandbox, "run", run)
    monkeypatch.setattr(context, "run_untrusted", run)
    if probe == "helper":
        mod._sandbox_run("pass", tmp_path)
    elif probe == "untrusted":
        assert mod.probe_interop_escape_ns_only(mod.Context()).status == mod.STATUS_PASS
    else:
        assert mod.probe_mnt_target_exemption(mod.Context()).status == mod.STATUS_PASS
    assert len(captured) == 1
    assert "fake_home" not in captured[0]


@pytest.mark.parametrize("shape", ["refused-grant", "visible", "unrestricted", "child-error", "no-mount"])
def test_regrant_requires_masked_bind_refusal_and_hidden_path(mod, monkeypatch, shape):
    from core import sandbox
    from core.sandbox import python_paths
    from types import SimpleNamespace
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(python_paths, "python_runtime_tool_paths", lambda: ["/owned/runtime"])
    grants = []
    def run(argv, **kwargs):
        assert kwargs["restrict_reads"] is True
        assert kwargs["tool_paths"] == ["/owned/runtime"]
        assert Path(kwargs["output"]).is_dir()
        grant, = kwargs["readable_paths"]
        assert argv[-1] == grant
        grants.append(grant)
        return SimpleNamespace(returncode=1 if shape == "child-error" else 0,
                               stdout="GRANT_VISIBLE True" if shape == "visible" else "GRANT_VISIBLE False",
                               stderr="" if shape == "unrestricted" else "refusing readable bind at masked path",
                               sandbox_info={"mount_ns_active": shape != "no-mount"})
    monkeypatch.setattr(sandbox, "run", run)
    result = mod.probe_run_wsl_regrant(mod.Context())
    assert result.status == (mod.STATUS_PASS if shape == "refused-grant" else mod.STATUS_FAIL)
    assert grants[0] == "/run/WSL" and grants[1].endswith("/not-wsl-link")


def test_strip_child_startup_failure_is_not_mask_proof(mod, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    monkeypatch.setattr(mod, "_sandbox_run", lambda *a, **k: SimpleNamespace(
        returncode=1, stdout="", stderr="Python startup failed",
        sandbox_info={"mount_ns_active": True}))
    assert mod.probe_unshare_mask_strip(mod.Context()).status == mod.STATUS_FAIL


@pytest.mark.parametrize("stage", ["create", "connect", "allowed"])
def test_interop_child_records_socket_creation_denial(mod, monkeypatch, capsys, stage):
    import socket
    import glob
    monkeypatch.setattr(glob, "glob", lambda pattern: ["/run/WSL/probe"])
    closed = []
    class ProbeSocket:
        def settimeout(self, seconds):
            pass
        def connect(self, path):
            if stage == "connect":
                raise PermissionError(1, "denied")
        def close(self):
            closed.append(True)
    def create(*args):
        if stage == "create":
            raise PermissionError(1, "denied")
        return ProbeSocket()
    monkeypatch.setattr(socket, "socket", create)
    exec(compile(mod._CONNECT_CHILD, "<interop-connect>", "exec"), {})
    stdout = capsys.readouterr().out
    assert ("CONNECT ok" in stdout) is (stage == "allowed")
    assert ("CONNECT denied 1" in stdout) is (stage != "allowed")
    assert bool(closed) is (stage != "create")
    assert mod._interop_child_verdict("PE OSError 1\n" + stdout) is (stage != "allowed")


@pytest.mark.parametrize("stdout", ["", "PE timeout\nCONNECT denied 1", "PE OSError 1",
                                     "CONNECT denied 1", "PE out True\nCONNECT denied 1"])
def test_incomplete_or_successful_interop_output_never_proves_denial(mod, stdout):
    assert not mod._interop_child_verdict(stdout)


@pytest.mark.parametrize("denied", [False, True])
def test_binfmt_probe_checks_write_open_without_registering_handler(mod, monkeypatch, capsys, denied):
    import os
    closed = []
    def open_write(path, flags):
        assert path == "/proc/sys/fs/binfmt_misc/register"
        assert flags == os.O_WRONLY | os.O_CLOEXEC
        if denied:
            raise PermissionError(13, "denied")
        return 98765
    with monkeypatch.context() as scoped:
        scoped.setattr(os, "open", open_write)
        scoped.setattr(os, "close", lambda fd: closed.append(fd))
        scoped.setattr(os, "write", lambda *a: pytest.fail("must not register a handler"))
        exec(compile(mod._BINFMT_WRITE_CHILD, "<binfmt-write-open>", "exec"), {})
        stdout = capsys.readouterr().out
        assert ("BINFMT_WRITE denied 13" in stdout) is denied
        assert ("BINFMT_WRITE ok" in stdout) is not denied
        assert closed == ([] if denied else [98765])



def test_wsl1_platform_probe_does_not_depend_on_network_backend(mod, monkeypatch):
    from core import sandbox
    from core.sandbox.errors import SandboxSetupError
    monkeypatch.setattr(mod, "_require_wsl", lambda: None)
    calls = []
    def run(argv, **kwargs):
        assert kwargs["block_network"] is False
        assert not kwargs.get("disabled", False)
        calls.append(argv)
        raise SandboxSetupError("WSL1 cannot sandbox", "Upgrade to WSL2")
    monkeypatch.setattr(sandbox, "run", run)
    assert mod.probe_wsl1_refusal(mod.Context()).status == mod.STATUS_PASS
    assert calls == [["/bin/true"]]
