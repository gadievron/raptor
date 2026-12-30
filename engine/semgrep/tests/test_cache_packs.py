"""Tests for the airgap pack-cache tool's bounded registry fetch."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

_TOOL_PATH = Path(__file__).resolve().parents[1] / "tools" / "cache-packs.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("cache_packs", _TOOL_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(mod)
    return mod


class _FakeResponse:
    """urlopen() stand-in whose read() honours the amount argument."""

    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self, amt: int | None = None) -> bytes:
        if amt is None:
            return self._payload
        return self._payload[:amt]

    def close(self) -> None:
        pass


def test_fetch_pack_normal_response_normalised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_tool()
    payload = b'{"rules": [{"id": "r1"}]}'
    monkeypatch.setattr(
        mod, "urlopen", lambda req, timeout: _FakeResponse(payload),
    )
    out = mod.fetch_pack("security-audit")
    assert out == b'{"rules":[{"id":"r1"}]}'


def test_fetch_pack_socket_error_reported_per_pack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A socket-level error from read() (timeout, reset) is the same
    per-pack failure as a URLError — a FAILED line, not a traceback."""
    mod = _load_tool()

    class _Resets:
        def read(self, amt: int | None = None) -> bytes:
            raise TimeoutError("timed out")

        def close(self) -> None:
            pass

    monkeypatch.setattr(mod, "urlopen", lambda req, timeout: _Resets())
    with pytest.raises(SystemExit, match=r"FAILED: security-audit"):
        mod.fetch_pack("security-audit")


def test_fetch_pack_oversize_response_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A response past the cap is refused at the socket read — only
    cap+1 bytes are ever buffered, and the failure names the cap."""
    mod = _load_tool()
    buffered: list[int] = []

    class _Huge:
        def read(self, amt: int | None = None) -> bytes:
            assert amt is not None, "unbounded read() reintroduced"
            buffered.append(amt)
            return b"x" * amt

        def close(self) -> None:
            pass

    monkeypatch.setattr(mod, "urlopen", lambda req, timeout: _Huge())
    with pytest.raises(SystemExit, match=rf"{mod.MAX_PACK_BYTES}-byte cap"):
        mod.fetch_pack("security-audit")
    assert buffered == [mod.MAX_PACK_BYTES + 1]


# --- cmd_import hardening ---------------------------------------------------


import argparse
import io
import zipfile


def _make_bundle(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _run_import(tmp_path: Path, mod, members: dict[str, bytes]):
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(_make_bundle(members))
    mod.CACHE_DIR = tmp_path / "cache"
    mod.cmd_import(argparse.Namespace(zipfile=str(bundle)))


def test_import_rejects_traversal_shaped_names(tmp_path: Path) -> None:
    """Separator / '..' member names are skipped (flat-namespace
    contract) — never joined onto the cache dir, never a crash."""
    mod = _load_tool()
    # Stepping-stone dir that made the escape land outside CACHE_DIR.
    (tmp_path / "cache" / "c.p.sub").mkdir(parents=True)
    _run_import(tmp_path, mod, {
        "c.p.sub/../../escaped.json": b"{}",
        "c.p.sub/../evil.json": b"{}",
        "c.p..dotdot..json": b"{}",  # '..' anywhere is rejected
        "c.p.good.json": b'{"rules": []}',
    })
    assert (tmp_path / "cache" / "c.p.good.json").exists()
    assert not (tmp_path / "escaped.json").exists()
    assert not (tmp_path / "cache" / "evil.json").exists()
    # Only the good member landed as a file.
    files = [p for p in (tmp_path / "cache").rglob("*") if p.is_file()]
    assert files == [tmp_path / "cache" / "c.p.good.json"]


def test_import_caps_member_decompressed_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A member inflating past MAX_PACK_BYTES is skipped, bounding
    memory — the fetch-side cap previously had no import-side twin."""
    mod = _load_tool()
    monkeypatch.setattr(mod, "MAX_PACK_BYTES", 1024)
    big = b'{"pad": "' + b"a" * 4096 + b'"}'
    _run_import(tmp_path, mod, {
        "c.p.big.json": big,
        "c.p.small.json": b'{"rules": []}',
    })
    assert not (tmp_path / "cache" / "c.p.big.json").exists()
    assert (tmp_path / "cache" / "c.p.small.json").exists()


def test_import_valid_members_unchanged(tmp_path: Path) -> None:
    """Two-direction: a normal bundle still imports every pack."""
    mod = _load_tool()
    _run_import(tmp_path, mod, {
        "c.p.security-audit.json": b'{"rules": [{"id": "r1"}]}',
        "c.p.secrets.json": b'{"rules": []}',
        "manifest.json": b'{"fetched_utc": "2026-01-01"}',
    })
    cache = tmp_path / "cache"
    assert (cache / "c.p.security-audit.json").read_bytes() == b'{"rules": [{"id": "r1"}]}'
    assert (cache / "c.p.secrets.json").exists()
    assert not (cache / "manifest.json").exists()


# --- pack-id validation (the direct update/fetch side) ----------------------


def test_parse_pack_ids_rejects_separator_shaped_ids() -> None:
    """The pack id is spliced into both the registry URL and the cache
    filename — a separator or '..'-leading id must die at parse, never
    reach `CACHE_DIR / cache_filename(pid)`."""
    mod = _load_tool()
    for hostile in (
        "../../x", "a/b", "a\\b", "..", ".hidden", "-flag",
        "UPPER", "sp ace", "",
    ):
        with pytest.raises(SystemExit, match="invalid pack id"):
            mod.parse_pack_ids(hostile)


def test_parse_pack_ids_accepts_registry_names() -> None:
    mod = _load_tool()
    assert mod.parse_pack_ids("security-audit,p/owasp-top-ten, jwt") == [
        "security-audit", "owasp-top-ten", "jwt",
    ]
    # Interior dots stay within the flat cache namespace
    # (c.p.<pid>.json has no separators to escape with).
    assert mod.parse_pack_ids("r2c.internal") == ["r2c.internal"]


def test_cmd_update_refuses_hostile_pack_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: a traversal-shaped --packs id aborts update before
    any fetch or filesystem write."""
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path / "cache"

    def _no_fetch(pid):  # pragma: no cover - must not be reached
        raise AssertionError("fetch_pack reached with unvalidated id")

    monkeypatch.setattr(mod, "fetch_pack", _no_fetch)
    with pytest.raises(SystemExit, match="invalid pack id"):
        mod.cmd_update(argparse.Namespace(packs="../../etc/passwd"))
    assert not (tmp_path / "cache").exists()


# --- DEFAULT_PACKS stays in sync with every pack-requesting layer -----------


def test_default_packs_match_every_pack_source() -> None:
    """DEFAULT_PACKS is intentionally duplicated so the tool stays
    standalone on the connected machine; this is the sync oracle the
    duplication comment promises, over EVERY layer that can request a
    registry pack at scan time: RaptorConfig's baseline and
    policy-group maps, plus the target-type catalog's semgrep_packs
    lists (a matched catalog entry's default packs REPLACE the config
    baseline in the scanner's resolver, so a catalog-only pack missing
    from the bundle is a coverage loss on exactly those target types).
    Drift in the harmful direction — any layer gains a pack the airgap
    bundle lacks — fails here instead of surfacing as a missing pack
    on the airgapped side."""
    pytest.importorskip("yaml")
    from core.config import RaptorConfig
    from core.run import target_types

    mod = _load_tool()
    expected = {
        pack.removeprefix("p/")
        for _, pack in RaptorConfig.BASELINE_SEMGREP_PACKS
    } | {
        pack.removeprefix("p/")
        for _, pack in RaptorConfig.POLICY_GROUP_TO_SEMGREP_PACK.values()
    }
    for entry in target_types.all_entries():
        # Optional packs are cached too: they are catalog-declared
        # requestables, and a bundle that lacks one degrades the run
        # that opts in.
        for pack in (*entry.semgrep_packs_default,
                     *entry.semgrep_packs_optional):
            expected.add(pack.removeprefix("p/"))
    assert len(expected) >= 8, "pack-source derivation looks broken"
    assert set(mod.DEFAULT_PACKS) == expected
    # Every default id must satisfy the tool's own grammar.
    assert mod.parse_pack_ids(",".join(mod.DEFAULT_PACKS)) == list(
        mod.DEFAULT_PACKS,
    )


# --- YAML→JSON normalisation stays inside the per-pack contract -------------


def test_fetch_pack_yaml_date_scalar_normalised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """yaml.safe_load turns unquoted ISO dates (routine in semgrep rule
    metadata:) into datetime.date; the JSON normalisation must render
    them as strings — the shape a JSON registry response carries —
    instead of letting a serialisation TypeError escape fetch_pack and
    abort the whole fetch/update on pack 1 of N."""
    pytest.importorskip("yaml")
    mod = _load_tool()
    payload = (
        b"rules:\n- id: r1\n  metadata:\n    updated: 2024-01-01\n"
    )
    monkeypatch.setattr(
        mod, "urlopen", lambda req, timeout: _FakeResponse(payload),
    )
    out = mod.fetch_pack("security-audit")
    assert b'"updated":"2024-01-01"' in out


def test_fetch_pack_unserialisable_yaml_fails_per_pack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A YAML shape json.dumps cannot serialise even with default=str
    (a non-string mapping KEY) is that one pack's failure — the FAILED
    line, never an escaping traceback (per-pack contract)."""
    pytest.importorskip("yaml")
    mod = _load_tool()
    payload = b"rules:\n- id: r1\n  metadata:\n    2024-01-01: seen\n"
    monkeypatch.setattr(
        mod, "urlopen", lambda req, timeout: _FakeResponse(payload),
    )
    with pytest.raises(SystemExit, match=r"FAILED: security-audit"):
        mod.fetch_pack("security-audit")


# --- incomplete update/fetch exit non-zero ----------------------------------


def test_update_all_failed_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    """An update that wrote 0/N packs must not exit 0 — operators and
    CI key off the exit code, and a silent zero leaves the cache
    stale."""
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path / "cache"

    def _down(req, timeout):
        raise OSError("registry unreachable")

    monkeypatch.setattr(mod, "urlopen", _down)
    with pytest.raises(SystemExit) as ei:
        mod.cmd_update(argparse.Namespace(packs="security-audit,jwt"))
    assert ei.value.code == 1
    assert "0/2" in capsys.readouterr().out


def test_update_complete_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path / "cache"
    monkeypatch.setattr(
        mod, "urlopen",
        lambda req, timeout: _FakeResponse(b'{"rules": []}'),
    )
    # No SystemExit: both packs written.
    mod.cmd_update(argparse.Namespace(packs="security-audit,jwt"))
    assert (tmp_path / "cache" / "c.p.jwt.json").exists()


def test_fetch_partial_failure_writes_bundle_but_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    """A partial fetch still writes the bundle (the fetched packs are
    useful) but must exit non-zero and say the bundle is incomplete —
    an airgap build that silently lacks packs is a coverage loss on
    the far side."""
    mod = _load_tool()

    def _flaky(req, timeout):
        if "jwt" in req.full_url:
            raise OSError("registry reset")
        return _FakeResponse(b'{"rules": []}')

    monkeypatch.setattr(mod, "urlopen", _flaky)
    out_zip = tmp_path / "bundle.zip"
    with pytest.raises(SystemExit) as ei:
        mod.cmd_fetch(argparse.Namespace(
            packs="security-audit,jwt", output=str(out_zip),
        ))
    assert ei.value.code == 1
    assert out_zip.exists()
    with zipfile.ZipFile(out_zip) as zf:
        assert "c.p.security-audit.json" in zf.namelist()
        assert "c.p.jwt.json" not in zf.namelist()
    assert "INCOMPLETE" in capsys.readouterr().out


# --- resource hygiene: response close, atomic cache writes, bounded list ----


def test_fetch_pack_closes_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_tool()
    closed: list[bool] = []

    class _Tracked(_FakeResponse):
        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(
        mod, "urlopen",
        lambda req, timeout: _Tracked(b'{"rules": []}'),
    )
    mod.fetch_pack("security-audit")
    assert closed == [True]


def test_update_write_is_atomic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cache writes go through tempfile + rename (repo idiom): when
    the rename step fails, the previous pack content stays intact and
    no temp file leaks — a concurrent scan never sees a torn pack."""
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path / "cache"
    mod.CACHE_DIR.mkdir(parents=True)
    dest = mod.CACHE_DIR / mod.cache_filename("jwt")
    dest.write_bytes(b'{"rules": ["OLD"]}')
    monkeypatch.setattr(
        mod, "urlopen",
        lambda req, timeout: _FakeResponse(b'{"rules": []}'),
    )

    def _no_replace(src, dst):
        raise OSError("simulated rename failure")

    monkeypatch.setattr(mod.os, "replace", _no_replace)
    with pytest.raises(OSError, match="simulated rename failure"):
        mod.cmd_update(argparse.Namespace(packs="jwt"))
    assert dest.read_bytes() == b'{"rules": ["OLD"]}'
    leftovers = [p for p in mod.CACHE_DIR.iterdir() if p != dest]
    assert leftovers == []


def test_import_write_is_atomic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_tool()

    def _no_replace(src, dst):
        raise OSError("simulated rename failure")

    monkeypatch.setattr(mod.os, "replace", _no_replace)
    with pytest.raises(OSError, match="simulated rename failure"):
        _run_import(tmp_path, mod, {"c.p.good.json": b'{"rules": []}'})
    assert not (tmp_path / "cache" / "c.p.good.json").exists()
    leftovers = list((tmp_path / "cache").iterdir())
    assert leftovers == []


def test_cmd_list_bounds_cache_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    """cmd_list must not buffer an unbounded cache file — an oversize
    entry is reported as such, mirroring the fetch/import caps."""
    mod = _load_tool()
    monkeypatch.setattr(mod, "MAX_PACK_BYTES", 1024)
    mod.CACHE_DIR = tmp_path / "cache"
    mod.CACHE_DIR.mkdir(parents=True)
    big = b'{"rules": [{"id": "' + b"a" * 4096 + b'"}]}'
    (mod.CACHE_DIR / mod.cache_filename("jwt")).write_bytes(big)
    mod.cmd_list(argparse.Namespace())
    out = capsys.readouterr().out
    jwt_row = next(line for line in out.splitlines() if "p/jwt" in line)
    assert "oversize" in jwt_row
    assert "1 rules" not in jwt_row


def _verified_bundle(tmp_path, mod, monkeypatch):
    import hashlib
    monkeypatch.setattr(mod, 'fetch_pack', lambda pid: b'{"rules":[{"id":"r"}]}')
    bundle = tmp_path / 'kit.zip'
    mod.cmd_fetch(argparse.Namespace(packs='secrets,jwt', output=str(bundle)))
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    mod.CACHE_DIR = tmp_path / 'cache'
    return bundle, digest


def test_verified_fetch_import_roundtrip(tmp_path, monkeypatch):
    mod = _load_tool()
    bundle, digest = _verified_bundle(tmp_path, mod, monkeypatch)
    mod.cmd_import(argparse.Namespace(zipfile=str(bundle), sha256=digest))
    assert sorted(p.name for p in mod.CACHE_DIR.iterdir()) == ['c.p.jwt.json', 'c.p.secrets.json']


@pytest.mark.parametrize('mutation', ['checksum', 'incomplete', 'digest', 'duplicate', 'unexpected', 'empty'])
def test_verified_import_rejects_before_writing(tmp_path, monkeypatch, mutation):
    import hashlib
    import json
    mod = _load_tool()
    bundle, digest = _verified_bundle(tmp_path, mod, monkeypatch)
    if mutation == 'checksum':
        digest = '0' * 64
    else:
        with zipfile.ZipFile(bundle) as zf:
            members = {n: zf.read(n) for n in zf.namelist()}
        manifest = json.loads(members['manifest.json'])
        if mutation == 'incomplete':
            del members['c.p.jwt.json']
        elif mutation == 'digest':
            members['c.p.jwt.json'] = b'{"rules":[{"id":"changed"}]}'
        elif mutation == 'unexpected':
            members['../outside.json'] = b'{}'
        elif mutation == 'empty':
            members['c.p.jwt.json'] = b'{"rules":[]}'
            manifest['files']['c.p.jwt.json'] = {
                'size': len(members['c.p.jwt.json']),
                'sha256': hashlib.sha256(members['c.p.jwt.json']).hexdigest()}
            members['manifest.json'] = json.dumps(manifest).encode()
        bundle.write_bytes(_make_bundle(members))
        if mutation == 'duplicate':
            with zipfile.ZipFile(bundle, 'a') as zf:
                with pytest.warns(UserWarning, match=r"^Duplicate name: 'c\.p\.jwt\.json'$"):
                    zf.writestr('c.p.jwt.json', members['c.p.jwt.json'])
        digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    with pytest.raises(SystemExit):
        mod.cmd_import(argparse.Namespace(zipfile=str(bundle), sha256=digest))
    assert not mod.CACHE_DIR.exists()


def test_registry_fetch_disabled_offline(monkeypatch):
    mod = _load_tool()
    monkeypatch.setenv('RAPTOR_SEMGREP_OFFLINE', '1')
    monkeypatch.setattr(mod, 'urlopen', lambda *a, **kw: pytest.fail('network attempted'))
    with pytest.raises(SystemExit, match='disabled'):
        mod.fetch_pack('secrets')


def test_check_is_strict_local_scan_with_network_denied(tmp_path, monkeypatch):
    import shutil
    from types import SimpleNamespace

    from core import sandbox
    monkeypatch.setattr(shutil, 'which', lambda name: '/usr/bin/semgrep')
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path / 'cache'
    mod.CACHE_DIR.mkdir()
    (mod.CACHE_DIR / mod.cache_filename('secrets')).write_text('{"rules":[{"id":"r"}]}')
    calls = []
    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout='{"errors":[]}', stderr='')
    monkeypatch.setattr(sandbox, 'run', run)
    with patch.object(sys, "path", sys.path.copy()):
        mod.cmd_check(argparse.Namespace(packs='secrets'))
    cmd, policy = calls[0]
    assert '--strict' in cmd and '--validate' not in cmd
    assert 'p/secrets' not in cmd
    assert policy['block_network'] is True
    assert policy['fake_home'] is True
    assert policy['restrict_reads'] is True
    assert str(mod.CACHE_DIR) in policy['tool_paths']


@pytest.mark.fresh_process
def test_check_starts_semgrep_beside_a_models_config(tmp_path, monkeypatch):
    """A stand-in for Semgrep reads the cached rules in the real sandbox."""
    assert Path(os.environ['RAPTOR_CONFIG']).is_file()
    tool = tmp_path / 'semgrep-dist' / 'semgrep'
    tool.parent.mkdir()
    tool.write_text('#!/bin/sh\nfor a in "$@"; do case $a in *.json) cat "$a" >/dev/null || exit 9;; esac; done\n'
                    f'if [ -r "{os.environ["RAPTOR_CONFIG"]}" ]; then exit 8; fi\n'
                    'echo \'{"errors":[]}\'\n')
    tool.chmod(0o755)
    monkeypatch.setenv('PATH', f'{tool.parent}{os.pathsep}/usr/bin{os.pathsep}/bin')
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path / 'cache'
    mod.CACHE_DIR.mkdir()
    (mod.CACHE_DIR / mod.cache_filename('secrets')).write_text('{"rules":[{"id":"r"}]}')
    with patch.object(sys, "path", sys.path.copy()):
        mod.cmd_check(argparse.Namespace(packs='secrets'))


def test_check_says_why_semgrep_was_not_started(tmp_path, monkeypatch):
    import shutil

    from core import sandbox
    monkeypatch.setattr(shutil, 'which', lambda name: '/usr/bin/semgrep')
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path
    (tmp_path / mod.cache_filename('secrets')).write_text('{"rules":[{"id":"r"}]}')

    def refuse(*args, **kwargs):
        raise sandbox.SandboxSetupError('no private view here')
    monkeypatch.setattr(sandbox, 'run', refuse)
    with pytest.raises(SystemExit, match='could not be started.*no private view here'):
        with patch.object(sys, "path", sys.path.copy()):
            mod.cmd_check(argparse.Namespace(packs='secrets'))


def test_check_refuses_rule_errors_even_with_zero_exit(tmp_path, monkeypatch):
    import shutil
    from types import SimpleNamespace

    from core import sandbox
    monkeypatch.setattr(shutil, 'which', lambda name: '/usr/bin/semgrep')
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path
    (tmp_path / mod.cache_filename('secrets')).write_text('{"rules":[{"id":"r"}]}')
    monkeypatch.setattr(sandbox, 'run', lambda *a, **kw: SimpleNamespace(
        returncode=0, stdout='{"errors":[{"message":"invalid rule"}]}', stderr=''))
    with pytest.raises(SystemExit, match='rule errors'):
        with patch.object(sys, "path", sys.path.copy()):
            mod.cmd_check(argparse.Namespace(packs='secrets'))


def test_check_refuses_missing_semgrep(tmp_path, monkeypatch):
    import shutil

    from core import sandbox
    mod = _load_tool()
    mod.CACHE_DIR = tmp_path
    monkeypatch.setattr(shutil, 'which', lambda name: None)
    monkeypatch.setattr(sandbox, 'run', lambda *a, **kw: pytest.fail('missing binary must not execute'))
    with pytest.raises(SystemExit, match='Install Semgrep'):
        with patch.object(sys, "path", sys.path.copy()):
            mod.cmd_check(argparse.Namespace(packs='secrets'))


# --- bundle-level archive caps -----------------------------------------------


def _forge_bomb_eocd(path: Path) -> None:
    """Patch the bundle's EOCD into bomb shape: a forged 60 000-entry
    count backed by a 2 GiB central-directory claim — the construction
    cost ZipFile.__init__ pays before any per-member check runs."""
    import struct
    data = bytearray(path.read_bytes())
    eocd = data.rindex(b"PK\x05\x06")
    struct.pack_into("<HHI", data, eocd + 8, 60_000, 60_000, 0x7FFF_FFFF)
    path.write_bytes(data)


def test_import_refuses_bomb_shaped_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The unverified lane pre-flights the EOCD before ZipFile()."""
    import types
    mod = _load_tool()
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(_make_bundle({"c.p.good.json": b'{"rules": []}'}))
    _forge_bomb_eocd(bundle)
    mod.CACHE_DIR = tmp_path / "cache"
    monkeypatch.setattr(mod, "zipfile", types.SimpleNamespace(
        ZipFile=lambda *a, **k: pytest.fail(
            "ZipFile constructed over a bomb-shaped bundle"),
        BadZipFile=zipfile.BadZipFile,
    ))
    with pytest.raises(SystemExit, match="Refusing bundle"):
        mod.cmd_import(argparse.Namespace(zipfile=str(bundle)))
    assert not (tmp_path / "cache").exists()


def test_import_caps_bundle_file_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_tool()
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(_make_bundle({"c.p.good.json": b'{"rules": []}'}))
    monkeypatch.setattr(mod, "MAX_BUNDLE_BYTES", 16)
    mod.CACHE_DIR = tmp_path / "cache"
    with pytest.raises(SystemExit, match="Bundle exceeds"):
        mod.cmd_import(argparse.Namespace(zipfile=str(bundle)))


def test_import_caps_cumulative_extracted_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """N members each under the per-member cap must still be bounded in
    aggregate — DEFLATE makes the on-disk bundle tiny."""
    mod = _load_tool()
    members = {
        f"c.p.p{i}.json": b'{"pad": "' + b"a" * 4000 + b'"}'
        for i in range(4)
    }
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(_make_bundle(members))
    monkeypatch.setattr(mod, "MAX_BUNDLE_BYTES", 8000)
    mod.CACHE_DIR = tmp_path / "cache"
    with pytest.raises(SystemExit, match="Cumulative extracted bytes"):
        mod.cmd_import(argparse.Namespace(zipfile=str(bundle)))


def test_verified_import_refuses_bomb_shaped_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A matching retained hash does not prove the archive well-shaped —
    the verified lane pre-flights the snapshot too."""
    import hashlib
    mod = _load_tool()
    bundle, _digest = _verified_bundle(tmp_path, mod, monkeypatch)
    _forge_bomb_eocd(bundle)
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    with pytest.raises(SystemExit, match="Refusing bundle"):
        mod.cmd_import(argparse.Namespace(zipfile=str(bundle), sha256=digest))
    assert not mod.CACHE_DIR.exists()
