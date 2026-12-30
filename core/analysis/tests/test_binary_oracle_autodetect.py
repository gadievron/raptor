"""Tests for the binary_oracle auto-detect heuristic (Phase 4)."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from core.analysis.binary_oracle_autodetect import (
    detect_binaries,
    _classify_candidate,
    _has_dwarf,
)

pytestmark = pytest.mark.fresh_process(whole_file=True)

_GC_SECTIONS = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"

# readelf joins the compiler: every consumer of a compiled fixture in
# this module probes DWARF via ``_has_dwarf``, which fail-closes when
# readelf is missing — the assertion would FAIL instead of skipping.
_needs_gcc = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("gcc", "readelf")),
    reason="gcc/readelf not available",
)


@pytest.fixture(scope="module")
def _compiled_tree(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A target tree shaped like a real autotools / CMake build.
    Synthesises ELF binaries with DWARF via a tiny compile."""
    if not all(shutil.which(t) for t in ("gcc", "readelf")):
        pytest.skip("gcc/readelf not available")
    import subprocess as _sp

    tmp_path = tmp_path_factory.mktemp("autodetect_binaries")

    # Source file shared by all binaries.
    src = tmp_path / "x.c"
    src.write_text("int f(int x){return x+1;}\nint main(void){return f(0);}\n")

    # Top-level executable (autotools-style: binary in source root)
    _sp.run(["gcc", "-g", str(src), "-o", str(tmp_path / "example")],
            check=True)
    # Top-level library
    lib_src = tmp_path / "lib.c"
    lib_src.write_text("int lib_fn(int x){return x*2;}\n")
    _sp.run(["gcc", "-g", "-shared", "-fPIC", str(lib_src),
             "-o", str(tmp_path / "libfoo.so")], check=True)
    # build/ subdir with another executable
    (tmp_path / "build").mkdir()
    _sp.run(["gcc", "-g", str(src),
             "-o", str(tmp_path / "build" / "build_exe")], check=True)
    # Stripped binary — should be filtered out
    _sp.run(["gcc", str(src), "-s",
             "-o", str(tmp_path / "stripped_no_dwarf")], check=True)
    # A shell script — should be filtered out even though executable
    (tmp_path / "script.sh").write_text("#!/bin/sh\necho hi\n")
    os.chmod(tmp_path / "script.sh", 0o755)

    return tmp_path


@pytest.fixture
def build_tree(tmp_path: Path, _compiled_tree: Path) -> Path:
    """Give each discovery test its own writable copy of real binaries."""
    return shutil.copytree(_compiled_tree, tmp_path / "target")


def test_detect_hybrid_returns_both_libs_and_exes(build_tree: Path) -> None:
    paths = detect_binaries(build_tree, "hybrid")
    names = sorted(p.name for p in paths)
    assert "libfoo.so" in names
    assert "example" in names
    assert "build_exe" in names
    # Stripped binary excluded (no .debug_info)
    assert "stripped_no_dwarf" not in names
    # Shell script excluded
    assert "script.sh" not in names


def test_detect_library_filters_to_libs_only(build_tree: Path) -> None:
    paths = detect_binaries(build_tree, "library")
    names = sorted(p.name for p in paths)
    assert names == ["libfoo.so"]


def test_detect_application_filters_to_exes_only(build_tree: Path) -> None:
    paths = detect_binaries(build_tree, "application")
    names = sorted(p.name for p in paths)
    assert "libfoo.so" not in names
    assert "example" in names
    assert "build_exe" in names


def test_detect_returns_libraries_first(build_tree: Path) -> None:
    """Libraries before executables — they're typically the deployed
    surface, so they sort first in the displayed list."""
    paths = detect_binaries(build_tree, "hybrid")
    # First entry should be a library
    assert paths[0].name.startswith("lib")


def test_detect_caps_results(build_tree: Path) -> None:
    """Capped at max_results so an operator pointing at a large
    test-binary tree doesn't trigger a 30-second classification."""
    paths = detect_binaries(build_tree, "hybrid", max_results=2)
    assert len(paths) <= 2


def test_detect_missing_root_returns_empty(tmp_path: Path) -> None:
    """Defensive: nonexistent target → empty list, no crash."""
    assert detect_binaries(tmp_path / "does-not-exist", "auto") == []


def test_detect_skips_dotted_dirs(build_tree: Path) -> None:
    """``.git``, ``.cache``, etc. — skip walking them."""
    import subprocess as _sp
    src = build_tree / "x.c"
    git_dir = build_tree / "build" / ".git"
    git_dir.mkdir(parents=True, exist_ok=True)
    _sp.run(["gcc", "-g", str(src),
             "-o", str(git_dir / "should_be_skipped")], check=True)
    paths = detect_binaries(build_tree, "hybrid")
    names = [p.name for p in paths]
    assert "should_be_skipped" not in names


def test_classify_candidate_picks_library_extension() -> None:
    shared = _classify_candidate(Path("libfoo.so"))
    assert shared is not None
    assert shared.kind == "library"
    archive = _classify_candidate(Path("libfoo.a"))
    assert archive is not None
    assert archive.kind == "library"
    versioned = _classify_candidate(Path("libfoo.so.1.3.1"))
    assert versioned is not None
    assert versioned.kind == "library"
    # Non-lib dotfile patterns aren't libraries.
    assert _classify_candidate(Path("notlib.txt")) is None


def test_classify_candidate_rejects_split_debug_and_templates(
    tmp_path: Path,
) -> None:
    """Adversarial review P0-D-3: the library-name regex must reject
    split-debug companion files (``.so.debug``, ``.dwo``, ``.dwp``),
    autoconf templates (``.so.in``), build artefacts (``.so.tmpl``)
    and backups. The prior contains-check (``".so" in name``) matched
    all of these, feeding companion files into the classifier as
    though they were the shipped artefact."""
    # Create real files so the executable-bit fallback path doesn't
    # accidentally classify them as executables.
    for name in (
        "libfoo.so.debug",
        "libfoo.so.in",
        "libfoo.so.tmpl",
        "libfoo.so.bak",
        "libfoo.dwo",
        "libfoo.dwp",
        "libsomething.tar.gz",
    ):
        (tmp_path / name).write_text("not a binary")
        # No executable bit → also fails the executable path.
        result = _classify_candidate(tmp_path / name)
        assert result is None, (
            f"{name} should NOT be classified as a library "
            f"(got kind={result.kind if result else None})")


def test_path_filter_runs_before_dwarf_probe(
    tmp_path: Path, monkeypatch,
) -> None:
    """The provenance gate must fire BEFORE readelf ever sees a
    candidate — a repo-committed (possibly attacker-planted) ELF is
    dropped without being parsed."""
    import core.analysis.binary_oracle_autodetect as _ad

    planted = tmp_path / "planted"
    planted.write_bytes(b"\x7fELF" + b"\x00" * 12)
    os.chmod(planted, 0o755)
    fresh = tmp_path / "fresh"
    fresh.write_bytes(b"\x7fELF" + b"\x00" * 12)
    os.chmod(fresh, 0o755)

    probed: list[Path] = []

    def _fake_has_dwarf(path: Path) -> bool:
        probed.append(path)
        return True

    monkeypatch.setattr(_ad, "_has_dwarf", _fake_has_dwarf)
    result = _ad.detect_binaries(
        tmp_path, "auto",
        path_filter=lambda paths: [p for p in paths if p.name != "planted"],
    )
    assert [p.name for p in result] == ["fresh"]
    assert planted not in probed, (
        "filtered-out candidate must never reach the DWARF probe")


def test_non_elf_executable_never_probed(
    tmp_path: Path, monkeypatch,
) -> None:
    """A +x file without ELF magic (suffix-less script, ld linker
    script named lib*.so) is rejected by the 4-byte magic check —
    no readelf subprocess, no provenance-gate noise."""
    import core.analysis.binary_oracle_autodetect as _ad

    script = tmp_path / "install-helper"
    script.write_text("#!/bin/sh\necho hi\n")
    os.chmod(script, 0o755)

    probed: list[Path] = []
    filtered: list[Path] = []

    def _fake_has_dwarf(path: Path) -> bool:
        probed.append(path)
        return True

    monkeypatch.setattr(_ad, "_has_dwarf", _fake_has_dwarf)

    def _filter(paths):
        filtered.extend(paths)
        return paths

    result = _ad.detect_binaries(tmp_path, "auto", path_filter=_filter)
    assert result == []
    assert script not in probed
    assert script not in filtered


@_needs_gcc
@pytest.mark.slow
def test_has_dwarf_distinguishes_stripped(tmp_path: Path) -> None:
    import subprocess as _sp
    # Inspection admits the binary parent; keep it separate from case config.
    input_dir = tmp_path / "elf-inputs"
    input_dir.mkdir()
    src = input_dir / "x.c"
    src.write_text("int main(void){return 0;}\n")
    debug = input_dir / "with_dwarf"
    stripped = input_dir / "stripped"
    _sp.run(["gcc", "-g", str(src), "-o", str(debug)], check=True)
    _sp.run(["gcc", str(src), "-s", "-o", str(stripped)], check=True)
    assert _has_dwarf(debug) is True
    assert _has_dwarf(stripped) is False


@_needs_gcc
@pytest.mark.slow
@pytest.mark.skipif(
    not all(shutil.which(t) for t in ("make", "nm", "readelf")),
    reason="make/nm/readelf not available",
)
def test_detect_finds_makefile_built_binary(tmp_path: Path) -> None:
    """A target with a Makefile that builds into build/ — autodetect
    must find the resulting debug binary after ``make`` runs. This is
    the scenario that makes post-CodeQL autodetect valuable: CodeQL
    compiles the target via the real build system, leaving artefacts
    that the binary oracle can consume."""
    import subprocess as _sp

    src = tmp_path / "vuln.c"
    src.write_text(
        '#include <string.h>\n'
        '#include <stdio.h>\n'
        'void dead_function(void) { printf("never called\\n"); }\n'
        'int main(int argc, char **argv) {\n'
        '    char buf[64];\n'
        '    if (argc > 1) strcpy(buf, argv[1]);\n'
        '    return 0;\n'
        '}\n'
    )
    makefile = tmp_path / "Makefile"
    makefile.write_text(
        "CC ?= gcc\n"
        "CFLAGS ?= -g -O2 -ffunction-sections -fdata-sections\n"
        f"LDFLAGS ?= {_GC_SECTIONS}\n"
        "\n"
        "all: build/vuln\n"
        "\n"
        "build/vuln: vuln.c\n"
        "\tmkdir -p build\n"
        "\t$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<\n"
        "\n"
        "clean:\n"
        "\trm -rf build\n"
    )

    # Before build: no binaries to find.
    pre = detect_binaries(tmp_path, "auto")
    assert pre == [], f"expected no binaries before build, got {pre}"

    # Build the target (simulates what CodeQL does with a real build system).
    result = _sp.run(
        ["make", "-C", str(tmp_path)],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, f"make failed: {result.stderr}"

    # After build: autodetect must find the debug binary in build/.
    post = detect_binaries(tmp_path, "auto")
    names = [p.name for p in post]
    assert "vuln" in names, (
        f"autodetect should find build/vuln after make; got {names}"
    )
    assert _has_dwarf(post[0]), "built binary should have DWARF info"

    # The binary was built with -ffunction-sections + --gc-sections,
    # so dead_function (never called) should be absent from the symbol
    # table — exactly the case the binary oracle suppresses.
    import subprocess as _sp2
    nm = _sp2.run(
        ["nm", str(post[0])], capture_output=True, text=True,
    )
    assert "dead_function" not in nm.stdout, (
        "dead_function should be DCE'd by --gc-sections"
    )
    assert "main" in nm.stdout, "main should survive in the binary"
