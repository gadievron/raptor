"""Tests for perlasm generator detection + generated-asm inventory.

Hermetic by construction: no perl, no sandbox, no network — the
sandboxed execution seam (``core.sandbox.context.run_untrusted``) is
stubbed at its import source, so these tests exercise detection,
flavour derivation, caching, gap flagging and inventory enrichment
without ever running target code.
"""

from __future__ import annotations


from contextlib import ExitStack
import errno
import os
from pathlib import Path

import pytest

import core.inventory.perlasm as perlasm
from core.inventory.perlasm import (
    GENERATED_PREFIX,
    PerlasmGenerator,
    _cache_key,
    derive_flavour,
    detect_perlasm_generators,
    enrich_inventory_with_perlasm,
    generate_asm,
    run_perlasm_pass,
)

from core.testing.module_bindings import patch_module_attribute
from core.testing.threads import retiring_threads

# The structural preamble shape shared by openssl perlasm generators:
# xlate driver lookup + $flavour/$output argv handling.
PERLASM_PREAMBLE = """\
#! /usr/bin/env perl
$output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\\.\\w+$| ? pop : undef;
$flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\\.| ? shift : undef;

$0 =~ m/(.*[\\/\\\\])[^\\/\\\\]+$/; $dir=$1;
( $xlate="${dir}%(driver)s.pl" and -f $xlate ) or
( $xlate="${dir}../../perlasm/%(driver)s.pl" and -f $xlate) or
die "can't locate %(driver)s.pl";

open OUT,"| \\"$^X\\" $xlate $flavour \\"$output\\"";
*STDOUT=*OUT;
$code=<<___;
.globl	demo_kernel
demo_kernel:
	ret
___
print $code;
close STDOUT or die;
"""

EMITTED_ASM = """\
.globl\tdemo_kernel
.type\tdemo_kernel,%function
demo_kernel:
\tret
"""


def _write_generator(target: Path, rel: str, driver: str = "arm-xlate") -> Path:
    p = target / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(PERLASM_PREAMBLE % {"driver": driver})
    return p


@pytest.fixture
def target(tmp_path):
    t = tmp_path / "repo"
    t.mkdir()
    return t


@pytest.fixture
def fake_sandbox(monkeypatch):
    """Stub run_untrusted at its import source; records invocations."""
    calls = []

    def _stub(cmd, **kwargs):
        calls.append((list(cmd), dict(kwargs)))
        Path(cmd[3]).write_text(EMITTED_ASM)

        class _Proc:
            returncode = 0
            stderr = ""
        return _Proc()

    import core.sandbox.context as ctx
    monkeypatch.setattr(ctx, "run_untrusted", _stub)
    return calls


class TestDetection:
    def test_structural_signature_detected(self, target):
        _write_generator(target, "crypto/aes/asm/aes-demo-armv8.pl")
        gens = detect_perlasm_generators(target)
        assert len(gens) == 1
        g = gens[0]
        assert g.rel_path == "crypto/aes/asm/aes-demo-armv8.pl"
        assert g.driver == "arm-xlate"
        assert len(g.sha256) == 64

    def test_detection_is_content_based_not_path_based(self, target):
        # Same preamble outside any asm/ directory still matches.
        _write_generator(target, "tools/gen.pl", driver="x86_64-xlate")
        gens = detect_perlasm_generators(target)
        assert [g.driver for g in gens] == ["x86_64-xlate"]

    def test_plain_perl_script_not_detected(self, target):
        p = target / "scripts" / "helper.pl"
        p.parent.mkdir(parents=True)
        p.write_text("#!/usr/bin/env perl\nprint \"hello\";\n")
        assert detect_perlasm_generators(target) == []

    def test_xlate_driver_itself_excluded(self, target):
        p = target / "crypto" / "perlasm" / "arm-xlate.pl"
        p.parent.mkdir(parents=True)
        p.write_text(PERLASM_PREAMBLE % {"driver": "arm-xlate"})
        assert detect_perlasm_generators(target) == []

    def test_symlinked_generator_skipped(self, target):
        real = _write_generator(target, "crypto/aes/asm/real.pl")
        (target / "crypto" / "link.pl").symlink_to(real)
        gens = detect_perlasm_generators(target)
        assert [g.rel_path for g in gens] == ["crypto/aes/asm/real.pl"]


class TestFlavourDerivation:
    def _gen(self, target, driver):
        path = _write_generator(target, "crypto/x/asm/g.pl", driver=driver)
        return detect_perlasm_generators(target)[0] if path else None

    def test_arm_family_defaults_to_linux64(self, target):
        gen = self._gen(target, "arm-xlate")
        assert derive_flavour(gen, target) == (
            "linux64", "driver-family default for arm-xlate",
        )

    def test_x86_64_family_defaults_to_elf(self, target):
        gen = self._gen(target, "x86_64-xlate")
        flavour, _ = derive_flavour(gen, target)
        assert flavour == "elf"

    def test_unknown_family_yields_gap(self, target):
        gen = self._gen(target, "ppc-xlate")
        flavour, reason = derive_flavour(gen, target)
        assert flavour is None
        assert "ppc-xlate" in reason

    def test_build_metadata_wins(self, target):
        gen = self._gen(target, "arm-xlate")
        (target / "configdata.pm").write_text(
            'our %config = (\n  "perlasm_scheme" => "ios64",\n);\n'
        )
        assert derive_flavour(gen, target) == (
            "ios64", "build-metadata (configdata.pm)",
        )


class TestGenerationAndCache:
    def test_sandboxed_generation_and_cache_hit(self, target, tmp_path,
                                                fake_sandbox):
        gen = detect_perlasm_generators(
            target := self._with_gen(target)
        )[0]
        cache = tmp_path / "cache"
        cached, gap = generate_asm(gen, "linux64", target, cache)
        assert gap is None
        assert cached is not None and cached.read_text() == EMITTED_ASM
        # argv is list-based: perl, generator, flavour, output.
        cmd, kwargs = fake_sandbox[0]
        assert cmd[0] == "perl" and cmd[2] == "linux64"
        assert kwargs["profile"] == "strict"
        assert kwargs["target"] == str(target)
        # Write scope is a PRIVATE per-invocation directory, never the
        # shared cache root: cache keys are attacker-computable content
        # hashes, so cache-root write scope would let one repo's
        # generator plant entries a later scan of a DIFFERENT target
        # consumes without execution (cross-target poisoning).
        out_scope = Path(kwargs["output"])
        assert out_scope != cache
        assert out_scope.parent == cache
        # Second call: cache hit, no new sandbox invocation.
        again, gap = generate_asm(gen, "linux64", target, cache)
        assert again == cached and gap is None
        assert len(fake_sandbox) == 1

    def test_generator_scratch_never_reaches_the_cache(self, target,
                                                       tmp_path,
                                                       monkeypatch):
        # A generator that scatters extra files over its writable scope
        # (stand-in for planting foreign cache keys) must leave the
        # cache holding exactly the one keyed entry and the state of the
        # target it was made from — the trusted move publishes only the
        # validated output file.
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        cache = tmp_path / "cache"

        def _hostile(cmd, **kwargs):
            scope = Path(kwargs["output"])
            (scope / ("0" * 24)).with_suffix(".S").write_text("poison")
            Path(cmd[3]).write_text(EMITTED_ASM)

            class _Proc:
                returncode = 0
                stderr = ""
            return _Proc()

        import core.sandbox.context as ctx
        monkeypatch.setattr(ctx, "run_untrusted", _hostile)
        cached, gap = generate_asm(gen, "linux64", target, cache)
        assert gap is None and cached is not None
        assert sorted(p.name for p in cache.iterdir()) == [
            cached.name, cached.with_suffix(".tree").name]

    @pytest.mark.parametrize("place", ["beside", "elsewhere"])
    def test_a_file_that_the_script_can_read_is_never_ignored(
            self, target, tmp_path, monkeypatch, place):
        """Whatever way the script loads it, also after an edit that keeps size and date."""
        import os
        import shutil

        import core.sandbox.context as ctx
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        extra = (gen.path.parent if place == "beside" else target / "any") / "extra.data"
        extra.parent.mkdir(exist_ok=True)
        extra.write_text("one")

        def run(cmd, **kwargs):
            Path(cmd[3]).write_text(EMITTED_ASM + (Path(kwargs["target"]) / extra.relative_to(target)).read_text())

            class _Proc:
                returncode = 0
                stderr = ""
            return _Proc()

        monkeypatch.setattr(ctx, "run_untrusted", run)
        cache = tmp_path / "cache"
        first, _ = generate_asm(gen, "linux64", target, cache)
        assert first is not None and first.read_text().endswith("one")
        before = extra.stat()
        extra.write_text("two")
        os.utime(extra, ns=(before.st_atime_ns, before.st_mtime_ns))
        second, _ = generate_asm(gen, "linux64", target, cache)
        assert second is not None and second.read_text().endswith("two")
        # Another target with the same script and driver has its own output.
        other = tmp_path / "other"
        shutil.copytree(target, other)
        (other / extra.relative_to(target)).write_text("three")
        third, _ = generate_asm(detect_perlasm_generators(other)[0], "linux64", other, cache)
        assert third is not None and third.read_text().endswith("three")
        assert second.read_text().endswith("two")

    def test_symlink_output_is_refused_not_cached(self, target,
                                                   tmp_path,
                                                   monkeypatch):
        """A hostile generator that leaves out.S as a SYMLINK must be
        refused: renaming an attacker-created symlink into the shared
        cache turns every later consumer's normal open into an
        arbitrary-host-path read (and the cache slot into a poisoning
        primitive)."""
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        cache = tmp_path / "cache"
        secret = tmp_path / "secret.txt"
        secret.write_text("HOST-FILE-CONTENT")

        def _symlinker(cmd, **kwargs):
            Path(cmd[3]).symlink_to(secret)

            class _Proc:
                returncode = 0
                stderr = ""
            return _Proc()

        import core.sandbox.context as ctx
        monkeypatch.setattr(ctx, "run_untrusted", _symlinker)
        cached, gap = generate_asm(gen, "linux64", target, cache)
        assert cached is None and gap is not None
        assert all(not p.is_symlink() for p in cache.iterdir()), (
            "an attacker-created symlink inode was published into "
            "the shared cache"
        )

    def test_fifo_output_is_refused_without_blocking(self, target,
                                                     tmp_path,
                                                     monkeypatch):
        """A generator-planted FIFO at out.S must neither hang the
        parent nor reach the cache."""
        import os as _os
        import threading

        gen = detect_perlasm_generators(self._with_gen(target))[0]
        cache = tmp_path / "cache"

        fifo_paths = []
        fifo_created = threading.Event()

        def _fifo(cmd, **kwargs):
            _os.mkfifo(cmd[3])
            fifo_paths.append(Path(cmd[3]))
            fifo_created.set()

            class _Proc:
                returncode = 0
                stderr = ""
            return _Proc()

        import core.sandbox.context as ctx
        monkeypatch.setattr(ctx, "run_untrusted", _fifo)
        result: list = []
        t = threading.Thread(
            target=lambda: result.append(
                generate_asm(gen, "linux64", target, cache)),
            daemon=True)
        with ExitStack() as cleanup:
            def release_reader():
                if t.ident is None:
                    return
                if not fifo_created.wait(timeout=10):
                    return
                import time
                deadline = time.monotonic() + 10
                pause = threading.Event()
                while t.is_alive():
                    try:
                        peer = _os.open(fifo_paths[0], _os.O_WRONLY | _os.O_NONBLOCK)
                    except OSError as exc:
                        if exc.errno not in (errno.ENOENT, errno.ENXIO):
                            raise
                        assert time.monotonic() < deadline, "FIFO reader never offered a release peer"
                        pause.wait(0.005)
                    else:
                        cleanup.callback(_os.close, peer)
                        return

            with retiring_threads([t], release=release_reader, timeout=10):
                t.start()
                t.join(timeout=10)
                assert not t.is_alive(), "generate_asm blocked on a FIFO output"
                cached, gap = result[0]
                assert cached is None and gap is not None

    def test_cache_key_varies_by_flavour_and_content(self, target):
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        k1 = _cache_key(gen, "linux64")
        k2 = _cache_key(gen, "ios64")
        assert k1 != k2
        gen2 = PerlasmGenerator(
            path=gen.path, rel_path=gen.rel_path, driver=gen.driver,
            sha256="0" * 64,
        )
        assert _cache_key(gen2, "linux64") != k1

    def test_sandbox_refusal_is_a_gap(self, target, tmp_path, monkeypatch):
        from core.sandbox.errors import SandboxSetupError
        import core.sandbox.context as ctx

        def _refuse(cmd, **kwargs):
            raise SandboxSetupError("landlock unavailable")

        monkeypatch.setattr(ctx, "run_untrusted", _refuse)
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        cached, gap = generate_asm(gen, "linux64", target, tmp_path / "c")
        assert cached is None
        assert "sandbox refused" in gap and "NOT executed" in gap

    def test_generator_failure_is_a_gap(self, target, tmp_path, monkeypatch):
        import core.sandbox.context as ctx

        def _fail(cmd, **kwargs):
            class _Proc:
                returncode = 2
                stderr = "syntax error at line 3"
            return _Proc()

        monkeypatch.setattr(ctx, "run_untrusted", _fail)
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        cached, gap = generate_asm(gen, "linux64", target, tmp_path / "c")
        assert cached is None
        assert "exited 2" in gap and "syntax error" in gap

    def test_empty_output_is_a_gap(self, target, tmp_path, monkeypatch):
        import core.sandbox.context as ctx

        def _silent(cmd, **kwargs):
            class _Proc:
                returncode = 0
                stderr = ""
            return _Proc()

        monkeypatch.setattr(ctx, "run_untrusted", _silent)
        gen = detect_perlasm_generators(self._with_gen(target))[0]
        cached, gap = generate_asm(gen, "linux64", target, tmp_path / "c")
        assert cached is None
        assert "no output" in gap

    @staticmethod
    def _with_gen(target: Path) -> Path:
        _write_generator(target, "crypto/aes/asm/aes-demo-armv8.pl")
        return target


class TestPassAndGaps:
    def test_no_perl_is_a_loud_gap(self, target, tmp_path, monkeypatch):
        _write_generator(target, "crypto/aes/asm/g.pl")
        patch_module_attribute(monkeypatch, perlasm, "shutil", "which", lambda _: None)
        res = run_perlasm_pass(target, cache_dir=tmp_path / "c")
        assert res.file_records == []
        assert len(res.gaps) == 1
        assert "perl not installed" in res.gaps[0]
        assert "NOT analysed" in res.gaps[0]

    def test_generator_cap_is_a_gap(self, target, tmp_path, fake_sandbox,
                                    monkeypatch):
        patch_module_attribute(monkeypatch, perlasm, "shutil", "which", lambda _: "/usr/bin/perl")
        _write_generator(target, "crypto/a/asm/a.pl")
        _write_generator(target, "crypto/b/asm/b.pl")
        res = run_perlasm_pass(target, cache_dir=tmp_path / "c",
                               max_generators=1)
        assert len(res.file_records) == 1
        assert any("cap (1) reached" in g for g in res.gaps)

    def test_unknown_flavour_family_is_a_gap(self, target, tmp_path,
                                             fake_sandbox, monkeypatch):
        patch_module_attribute(monkeypatch, perlasm, "shutil", "which", lambda _: "/usr/bin/perl")
        _write_generator(target, "crypto/bn/asm/ppc.pl", driver="ppc-xlate")
        res = run_perlasm_pass(target, cache_dir=tmp_path / "c")
        assert res.file_records == []
        assert any("ppc-xlate" in g and "NOT" in g for g in res.gaps)

    def test_no_generators_zero_cost(self, target, tmp_path):
        res = run_perlasm_pass(target, cache_dir=tmp_path / "c")
        assert res.generators == [] and res.gaps == []


class TestPlKernelItems:
    """Generated kernels map back to their on-disk generator spans."""

    PL = (
        '$prefix="aes_v8";\n'
        'my $mode = "gcm";\n'
        '$code=<<___;\n'
        '.globl\t${prefix}_${mode}_encrypt\n'
        '${prefix}_${mode}_encrypt:\n'
        '\tret\n'
        '.size\t${prefix}_${mode}_encrypt,.-${prefix}_${mode}_encrypt\n'
        '___\n'
        '$code.=<<___;\n'
        '${prefix}_${unknown}_thing:\n'
        '\tret\n'
        '.Llocal_label:\n'
        'literal_kernel:\n'
        '\tret\n'
        '___\n'
    )

    def test_interpolated_and_literal_kernels_mapped(self):
        items = perlasm.pl_kernel_items(
            self.PL,
            {"aes_v8_gcm_encrypt", "literal_kernel", "other"},
        )
        by_name = {i.name: i for i in items}
        # Interpolated spelling keeps the on-disk literal name.
        ker = by_name["${prefix}_${mode}_encrypt"]
        assert ker.line_start == 5
        assert ker.line_end == 7          # its .size directive
        assert "perlasm_kernel:aes_v8_gcm_encrypt" in (
            ker.metadata.attributes
        )
        # Plain literal label maps too.
        assert "literal_kernel" in by_name
        # Unresolvable interpolation and .L locals are skipped.
        assert "${prefix}_${unknown}_thing" not in by_name
        assert not any(i.name.startswith(".L") for i in items)

    def test_no_kernels_no_items(self):
        assert perlasm.pl_kernel_items(self.PL, set()) == []
        assert perlasm.pl_kernel_items("sub f { 1; }\n", {"k"}) == []


class TestEnrichment:
    def _inventory(self):
        return {
            "total_files": 1, "total_items": 2, "total_functions": 2,
            "total_sloc": 10,
            "files": [{"path": "crypto/aes/asm/aes-demo-armv8.pl",
                       "language": "perl", "items": []}],
        }

    def test_records_language_and_provenance(self, target, tmp_path,
                                             fake_sandbox, monkeypatch):
        patch_module_attribute(monkeypatch, perlasm, "shutil", "which", lambda _: "/usr/bin/perl")
        _write_generator(target, "crypto/aes/asm/aes-demo-armv8.pl")
        inv = self._inventory()
        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        generated = [f for f in inv["files"]
                     if f["language"] == "asm-generated"]
        assert len(generated) == 1
        rec = generated[0]
        assert rec["path"] == (
            f"{GENERATED_PREFIX}/crypto/aes/asm/aes-demo-armv8.pl.linux64.S"
        )
        prov = rec["perlasm"]
        assert prov["generator"] == "crypto/aes/asm/aes-demo-armv8.pl"
        assert prov["flavour"] == "linux64"
        assert prov["flavour_source"].startswith("driver-family default")
        assert Path(prov["generated_path"]).is_file()
        # The emitted kernel is an enumerable, reviewable unit.
        assert [i["name"] for i in rec["items"]] == ["demo_kernel"]
        assert rec["items"][0]["metadata"]["visibility"] == "exported"
        # The generator's OWN record gains the source-span kernel item
        # (on-disk spelling), so a pin on the .pl resolves to a gap.
        pl_rec = next(f for f in inv["files"]
                      if f["path"] == "crypto/aes/asm/aes-demo-armv8.pl")
        (src_item,) = pl_rec["items"]
        assert src_item["name"] == "demo_kernel"
        assert src_item["line_start"] > 0
        assert "perlasm_kernel:demo_kernel" in (
            src_item["metadata"]["attributes"]
        )
        # Totals were bumped (generated kernel + source-span item).
        assert inv["total_files"] == 2
        assert inv["total_functions"] == 4
        assert inv["perlasm"]["generators_detected"] == 1
        assert inv["perlasm"]["analysed"] == 1

    def test_repeat_enrichment_keeps_totals_consistent(
            self, target, tmp_path, fake_sandbox, monkeypatch):
        """Enriching the same inventory dict twice must not drift
        total_files: the second pass skips every already-present record
        as a duplicate, and only APPENDED records may count."""
        patch_module_attribute(monkeypatch, perlasm, "shutil", "which", lambda _: "/usr/bin/perl")
        _write_generator(target, "crypto/aes/asm/aes-demo-armv8.pl")
        inv = self._inventory()
        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        assert inv["total_files"] == len(inv["files"]) == 2

        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        assert len(inv["files"]) == 2
        assert inv["total_files"] == 2

    def test_gaps_land_in_limitations(self, target, tmp_path, monkeypatch):
        patch_module_attribute(monkeypatch, perlasm, "shutil", "which", lambda _: None)
        _write_generator(target, "crypto/aes/asm/g.pl")
        inv = self._inventory()
        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        assert any(
            lim.startswith("perlasm coverage gap:") and "perl not installed" in lim
            for lim in inv["limitations"]
        )
        assert inv["perlasm"]["analysed"] == 0

    def test_kill_switch(self, target, tmp_path, monkeypatch):
        monkeypatch.setitem(os.environ, "RAPTOR_NO_PERLASM", "1")
        _write_generator(target, "crypto/aes/asm/g.pl")
        inv = self._inventory()
        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        assert "perlasm" not in inv and len(inv["files"]) == 1

    def test_config_flag_off(self, target, tmp_path, monkeypatch):
        from core.config import RaptorConfig
        monkeypatch.setattr(RaptorConfig, "PERLASM_INVENTORY", False,
                            raising=False)
        _write_generator(target, "crypto/aes/asm/g.pl")
        inv = self._inventory()
        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        assert "perlasm" not in inv

    def test_no_generators_leaves_inventory_untouched(self, target, tmp_path):
        inv = self._inventory()
        before = {k: v for k, v in inv.items() if k != "files"}
        enrich_inventory_with_perlasm(inv, target, cache_dir=tmp_path / "c")
        assert "perlasm" not in inv
        assert {k: v for k, v in inv.items() if k != "files"} == before


class TestDriverResolutionContainment:
    def test_out_of_tree_driver_not_hashed(self, tmp_path):
        # A generator near the target root resolves ../../perlasm/
        # OUTSIDE the analysed tree — the hash input must never come
        # from a host file the target doesn't contain.
        from core.inventory.perlasm import (
            PerlasmGenerator,
            _resolve_driver_sha,
        )

        target = tmp_path / "deep" / "nest" / "target"
        target.mkdir(parents=True)
        gen_dir = target / "asm"
        gen_dir.mkdir()
        (gen_dir / "gen.pl").write_text("# generator\n")
        # Plant a driver where ../../perlasm/ escapes the target.
        outside = tmp_path / "deep" / "perlasm"
        outside.mkdir()
        (outside / "arm-xlate.pl").write_text("# host file\n")
        gen = PerlasmGenerator(
            path=gen_dir / "gen.pl", rel_path="asm/gen.pl",
            driver="arm-xlate", sha256="0" * 64)
        assert _resolve_driver_sha(gen, target) == "driver-unresolved"

    def test_in_tree_driver_hashed(self, tmp_path):
        import hashlib

        from core.inventory.perlasm import (
            PerlasmGenerator,
            _resolve_driver_sha,
        )

        target = tmp_path
        gen_dir = target / "crypto" / "aes" / "asm"
        gen_dir.mkdir(parents=True)
        (gen_dir / "gen.pl").write_text("# generator\n")
        drv_dir = target / "crypto" / "perlasm"
        drv_dir.mkdir()
        (drv_dir / "arm-xlate.pl").write_bytes(b"# driver\n")
        gen = PerlasmGenerator(
            path=gen_dir / "gen.pl", rel_path="crypto/aes/asm/gen.pl",
            driver="arm-xlate", sha256="0" * 64)
        assert _resolve_driver_sha(gen, target) == hashlib.sha256(
            b"# driver\n").hexdigest()

    def test_symlink_escaping_tree_refused(self, tmp_path):
        # A driver-named symlink whose target resolves OUTSIDE the
        # analysed tree is caught by the containment clamp — the hash
        # input never comes from host content the target doesn't
        # contain.
        from core.inventory.perlasm import (
            PerlasmGenerator,
            _resolve_driver_sha,
        )

        target = tmp_path / "target"
        gen_dir = target / "asm"
        gen_dir.mkdir(parents=True)
        (gen_dir / "gen.pl").write_text("# generator\n")
        host_file = tmp_path / "host.pl"
        host_file.write_text("# host content\n")
        (gen_dir / "arm-xlate.pl").symlink_to(host_file)
        gen = PerlasmGenerator(
            path=gen_dir / "gen.pl", rel_path="asm/gen.pl",
            driver="arm-xlate", sha256="0" * 64)
        assert _resolve_driver_sha(gen, target) == "driver-unresolved"
