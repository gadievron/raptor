"""I/O hygiene of ``libexec/raptor-build-checklist``'s binary route.

Run artifacts must be written atomically (a crash mid-write leaves a
torn checklist.json that every downstream stage half-reads or refuses)
and run-dir JSON reads must be bounded (the shared 64MB artifact
ceiling; an unbounded read is an OOM lever).
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import sys
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

from core.testing.standalone_cli import run_standalone_cli

pytestmark = pytest.mark.fresh_process(whole_file=True)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "libexec" / "raptor-build-checklist"


@pytest.fixture(scope="module")
def script_mod() -> ModuleType:
    prior = os.environ.get("_RAPTOR_TRUSTED")
    os.environ["_RAPTOR_TRUSTED"] = "1"
    try:
        loader = importlib.machinery.SourceFileLoader(
            "raptor_build_checklist", str(SCRIPT),
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", sys.path.copy()):
            loader.exec_module(mod)
        return mod
    finally:
        if prior is None:
            os.environ.pop("_RAPTOR_TRUSTED", None)
        else:
            os.environ["_RAPTOR_TRUSTED"] = prior


class _FakeDb:
    metadata: dict = {}

    def to_dict(self) -> dict:
        return {"functions": []}


def _drive_binary_route(script_mod, monkeypatch, tmp_path: Path,
                        context_map_text: str | None = None) -> dict:
    """Run _build_binary_checklist with the import chain stubbed out."""
    import core.audit.binary_context as binary_context
    import core.inventory.binary_builder as binary_builder

    out = tmp_path / "out"
    out.mkdir(exist_ok=True)   # tests may pre-populate the out dir
    target = tmp_path / "prog"
    target.write_bytes(b"\x7fELF" + b"\0" * 12)

    if context_map_text is not None:
        (out / "context-map.json").write_text(
            context_map_text, encoding="utf-8")

    redb = out / "re-database.json"
    monkeypatch.setattr(binary_context, "find_redb", lambda o, t: redb)
    monkeypatch.setattr(binary_context, "load_redb", lambda p: _FakeDb())

    captured: dict = {}

    def fake_build(db, *, binary_path, include_auto_named, context_map):
        captured["context_map"] = context_map
        return {"total_items": 0, "binary_stats": {}}

    monkeypatch.setattr(
        binary_builder, "build_binary_checklist", fake_build)

    script_mod._build_binary_checklist(target, out)
    captured["out"] = out
    return captured


class TestChecklistWriteAtomic:
    def test_checklist_written_via_accessor(
            self, script_mod, monkeypatch, tmp_path: Path):
        # The binary route writes through save_checklist (atomic +
        # flocked + retires a superseded sharded layout) — pin the
        # accessor call and the on-disk result.
        import core.inventory as inv
        calls: list[Path] = []
        real = inv.save_checklist

        def recording_save(output_dir, data):
            calls.append(Path(output_dir))
            return real(output_dir, data)

        monkeypatch.setattr(inv, "save_checklist", recording_save)
        captured = _drive_binary_route(script_mod, monkeypatch, tmp_path)
        assert captured["out"] in calls
        loaded = json.loads(
            (captured["out"] / "checklist.json").read_text())
        assert loaded["total_items"] == 0

    def test_write_retires_stale_sharded_layout(
            self, script_mod, monkeypatch, tmp_path: Path):
        # A leftover sharded checklist/ dir must not shadow the fresh
        # binary inventory via the index.json discriminator.
        import hashlib
        out = tmp_path / "out"
        out.mkdir()
        shard_dir = out / "checklist"
        shard_dir.mkdir()
        content = b'{"files":[]}\n'
        (shard_dir / "shard-stale-000.json").write_bytes(content)
        (shard_dir / "index.json").write_text(json.dumps({
            "schema_version": 1, "meta": {"target_path": "/stale"},
            "shards": [{"path": "shard-stale-000.json",
                        "file_count": 0, "item_count": 0, "sloc": 0,
                        "bytes": len(content),
                        "sha256": hashlib.sha256(content).hexdigest()}],
        }))
        _drive_binary_route(script_mod, monkeypatch, tmp_path)
        assert not (shard_dir / "index.json").exists()
        from core.inventory import read_checklist
        assert read_checklist(out)["total_items"] == 0


class TestFallbackWriterStamps:
    def test_fallback_import_stamps_binary_sha256(
            self, script_mod, monkeypatch, tmp_path: Path):
        """The r2/objdump fallback writer stamps the analysed
        binary's content hash into the document it writes, so later
        cache hits are hash-validatable by find_redb's identity
        gate."""
        import core.inventory.binary_builder as binary_builder
        import packages.ghidra.objdump_import as objdump_import
        import packages.ghidra.r2_import as r2_import
        from core.hash import sha256_file
        from packages.ghidra.model import REDatabase, REFunction

        out = tmp_path / "out"
        out.mkdir()
        target = tmp_path / "prog"
        target.write_bytes(b"\x7fELF" + b"\0" * 12)
        # Hermetic candidate chain: point RAPTOR_DIR at an empty tmp
        # install so the stem-keyed slot probe never hits a real cache
        # (find_redb's RAPTOR_DIR lookup is hard — KeyError when unset).
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path / "raptor-install"))

        db = REDatabase(
            source_tool="objdump", binary_path=str(target),
            architecture="x86:64",
            functions=[REFunction(name="main", address=0x1000, size=16)],
        )
        monkeypatch.setattr(r2_import, "r2_available", lambda: False)
        monkeypatch.setattr(
            objdump_import, "import_binary_objdump", lambda b: db)
        monkeypatch.setattr(
            binary_builder, "build_binary_checklist",
            lambda db, *, binary_path, include_auto_named, context_map:
            {"total_items": 0, "binary_stats": {}})

        script_mod._build_binary_checklist(target, out)
        written = json.loads((out / "re-database.json").read_text())
        assert written["metadata"]["binary_sha256"] == sha256_file(target)


class TestPlantedCacheShapes:
    def test_wrong_typed_cache_reimports_without_native_tool(
            self, script_mod, tmp_path: Path, monkeypatch):
        from core.hash import sha256_file
        from packages.ghidra.model import REDatabase
        import core.inventory.binary_builder as binary_builder
        import packages.ghidra.objdump_import as objdump_import
        import packages.ghidra.r2_import as r2_import

        # Hermetic: empty tmp install, so the stem-keyed slot probe
        # never hits a real cache (hard RAPTOR_DIR lookup in find_redb).
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path / "raptor-install"))
        out = tmp_path / "out"
        out.mkdir()
        target = tmp_path / "prog"
        target.write_bytes(b"\x7fELF" + b"\0" * 12)
        cached = out / "re-database.json"
        cached.write_text(json.dumps({
            "source_tool": "r2", "binary_path": 12345,
            "functions": [], "metadata": {},
        }))
        fresh = REDatabase(source_tool="objdump", binary_path=str(target))
        imported = []

        def import_owned_binary(path):
            imported.append(path)
            return fresh

        def build_owned_checklist(db, *, binary_path, include_auto_named, context_map):
            assert db is fresh
            assert binary_path == target
            return {"total_items": 0, "binary_stats": {}}

        # The cache identity check and script I/O are real; native analysis
        # belongs to the end-to-end slow case below.
        monkeypatch.setattr(r2_import, "r2_available", lambda: False)
        monkeypatch.setattr(objdump_import, "import_binary_objdump", import_owned_binary)
        monkeypatch.setattr(binary_builder, "build_binary_checklist", build_owned_checklist)
        script_mod._build_binary_checklist(target, out)
        assert imported == [target]
        written = json.loads(cached.read_text())
        assert written["binary_path"] == str(target)
        assert written["metadata"]["binary_sha256"] == sha256_file(target)
        assert json.loads((out / "checklist.json").read_text())["total_items"] == 0

    @pytest.mark.slow
    @pytest.mark.parametrize("stale_launch", [False, True])
    def test_wrong_typed_binary_path_doc_completes(self, tmp_path: Path, monkeypatch, stale_launch):
        """End to end: a planted cache with a wrong-TYPED binary_path
        must degrade per the identity gate's contract — the CLI
        completes instead of dying rc=1 on an uncaught TypeError."""
        import sys

        out = tmp_path / "out"
        out.mkdir()
        target = tmp_path / "prog"
        target.write_bytes(b"\x7fELF" + b"\0" * 12)
        (out / "re-database.json").write_text(json.dumps({
            "source_tool": "r2", "binary_path": 12345,
            "functions": [], "metadata": {},
        }))

        if stale_launch:
            monkeypatch.setenv("TMPDIR", str(tmp_path / "missing-launch-scratch"))
            monkeypatch.setenv("_RAPTOR_SCRATCH_AUTH", "invalid-launch-authorization")
            monkeypatch.setenv("RAPTOR_SESSION_PID", "999999")
            monkeypatch.setenv("RAPTOR_SESSION_TOKEN", "invalid-launch-token")
        env = dict(os.environ)
        # Hermetic candidate chain: point RAPTOR_DIR at an empty tmp
        # install so the child's hard find_redb lookup resolves but
        # never hits a real install's cache.
        env["RAPTOR_DIR"] = str(tmp_path / "raptor-install")
        env["_RAPTOR_TRUSTED"] = "1"
        cp = run_standalone_cli(
            [sys.executable, str(SCRIPT), str(target), str(out)],
            capture_output=True, text=True, env=env, timeout=120,
        )
        assert cp.returncode == 0, cp.stderr
        assert (out / "checklist.json").is_file()


class TestContextMapRead:
    def test_read_is_bounded(self, script_mod, monkeypatch,
                             tmp_path: Path):
        seen: dict = {}
        real = script_mod.load_json

        def recording_load(path, *a, **kw):
            seen[Path(path).name] = kw.get("max_bytes")
            return real(path, *a, **kw)

        monkeypatch.setattr(script_mod, "load_json", recording_load)
        captured = _drive_binary_route(
            script_mod, monkeypatch, tmp_path,
            context_map_text=json.dumps({"entry_points": []}),
        )
        assert captured["context_map"] == {"entry_points": []}
        assert seen.get("context-map.json") == 64 * 1024 * 1024

    def test_torn_context_map_skipped(self, script_mod, monkeypatch,
                                      tmp_path: Path):
        captured = _drive_binary_route(
            script_mod, monkeypatch, tmp_path,
            context_map_text='{"entry_points": [',
        )
        assert captured["context_map"] is None
