"""regex (rust-lang/regex) corpus driver — Rust precision corpus.

First Rust integration. Validates the classifier end-to-end on Rust
mangling (predominantly v0; some legacy ``_ZN...``) and Rust release-
profile DWARF.

Methodology mirrors the snappy LLVM-cov driver: single ``cargo build``
with ``-C instrument-coverage -C debuginfo=2``, run the unit test
binary, merge ``.profraw`` → ``.profdata``, ``llvm-cov export`` for
ground truth. Same -O level (release) is both instrumented and
classified — no O0/O2 differential.

Notable Rust quirks:

  * ``cargo build`` strips DWARF by default in release; we set
    ``-C debuginfo=2`` via RUSTFLAGS to keep it.
  * llvm-cov function names are mangled (Rust v0 ``_RNv...`` for
    Rust 1.93's default, some legacy ``_ZN...``). ``c++filt --format
    =auto`` handles v0; legacy ``_ZN...`` Rust names aren't recognised
    by c++filt — we build a ``nm --demangle``-derived map first
    (nm's libiberty handles both) and fall back to c++filt only for
    names absent from the binary's symbol table (inlined-only DIEs).
  * Cargo reports the integration executable through its JSON artifact
    stream. We retain it as ``target/integration`` for cache reuse; Cargo
    build-directory internals differ between toolchain versions.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import stat
from pathlib import Path
from dataclasses import dataclass
from typing import Any, Literal

from core.analysis.binary_oracle import (
    _qualified_from_demangled,
    _strip_impl_block_brackets,  # noqa: F401  (re-export for tests)
    _strip_rust_crate_hash,
)
from core.inventory.binary_oracle_corpora._cache import prepared_corpus

from core.inventory.binary_oracle_corpora._sandbox_exec import (
    run_build_step,
    run_tool,
    staged_output,
)

from .snappy import (
    _LLVM_COV_CANDIDATES,
    _LLVM_PROFDATA_CANDIDATES,
    _resolve,
)

_rust_sysroot_llvm_bin_cache: str | None | bool = False


def _rust_sysroot_llvm_bin() -> str | None:
    """Return the Rust toolchain's bundled LLVM bin directory, or None.

    Rust ships its own LLVM whose profraw format version matches the
    compiler's.  System llvm-profdata/llvm-cov may lag behind (e.g.
    llvm-profdata-21 expects format v10 but rustc's LLVM emits v11),
    so the sysroot tools must be tried first for Rust corpus builds.
    """
    global _rust_sysroot_llvm_bin_cache  # noqa: PLW0603
    if _rust_sysroot_llvm_bin_cache is not False:
        return _rust_sysroot_llvm_bin_cache  # type: ignore[return-value]
    try:
        proc = subprocess.run(
            ["rustc", "--print", "sysroot"],
            capture_output=True, text=True, timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            _rust_sysroot_llvm_bin_cache = None
            return None
        import platform
        sysroot = proc.stdout.strip()
        host = platform.machine() + "-unknown-linux-gnu"
        bindir = os.path.join(sysroot, "lib", "rustlib", host, "bin")
        if os.path.isdir(bindir):
            _rust_sysroot_llvm_bin_cache = bindir
            return bindir
    except (OSError, subprocess.TimeoutExpired):
        pass
    _rust_sysroot_llvm_bin_cache = None
    return None

logger = logging.getLogger(__name__)


def _rust_profdata_candidates() -> tuple[str, ...]:
    """Profdata candidates with the Rust sysroot's tool first."""
    bindir = _rust_sysroot_llvm_bin()
    if bindir:
        sysroot_tool = os.path.join(bindir, "llvm-profdata")
        if os.path.isfile(sysroot_tool):
            return (sysroot_tool, *_LLVM_PROFDATA_CANDIDATES)
    return _LLVM_PROFDATA_CANDIDATES


def _rust_tool_paths(tool: str) -> list[Path]:
    """The Rust sysroot when *tool* comes from it, else nothing.

    rustup keeps the sysroot under the operator's home. Its LLVM tools
    load libLLVM from there, so the bin directory alone is not enough.
    """
    # Only sysroot candidates are paths: <sysroot>/lib/rustlib/<host>/bin/<tool>
    if not os.path.isabs(tool):
        return []
    from core.sandbox.tool_folders import is_shared_folder
    sysroot = Path(tool).parents[4]
    # A toolchain installed into a shared folder such as ~/.local.
    return [sysroot / "lib/rustlib"] if is_shared_folder(sysroot) else [sysroot]


def _home_toolchain() -> Path | None:
    """The Rust toolchain in use if it lies outside the system directories.

    rustup's own `cargo` only starts the one in the toolchain, from
    settings in the home folder, which the sandbox does not show. The
    build therefore uses the toolchain's programs directly.
    """
    try:
        proc = subprocess.run(["rustc", "--print", "sysroot"],
                              capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    sysroot = Path((proc.stdout or "").strip() or "/usr").resolve()
    if proc.returncode or sysroot.is_relative_to("/usr") or not (sysroot / "bin/cargo").is_file():
        return None
    from core.sandbox.tool_folders import is_shared_folder
    return None if is_shared_folder(sysroot) else sysroot


def _rust_cov_candidates() -> tuple[str, ...]:
    """Cov candidates with the Rust sysroot's tool first."""
    bindir = _rust_sysroot_llvm_bin()
    if bindir:
        sysroot_tool = os.path.join(bindir, "llvm-cov")
        if os.path.isfile(sysroot_tool):
            return (sysroot_tool, *_LLVM_COV_CANDIDATES)
    return _LLVM_COV_CANDIDATES

REGEX_URL = "https://github.com/rust-lang/regex.git"
REGEX_TAG = "1.10.6"
#: The index of crates.io and the crates themselves.
CRATE_HOSTS = ("index.crates.io", "static.crates.io")
CACHE_VERSION = "3"


@dataclass
class _RegexRustDriver:
    name: str = "regex-rust"
    description: str = (
        "rust-lang/regex 1.10.6 — Rust ~30k LOC. cargo + -C "
        "instrument-coverage; first Rust corpus.")
    mode: Literal["gcov"] = "gcov"

    def prepare(self, work_dir: Path) -> dict[str, Any]:
        work_dir = work_dir.resolve()
        tag_dir = work_dir / REGEX_TAG
        target_dir = tag_dir / "target"
        profdata = tag_dir / "merged.profdata"

        with prepared_corpus(
            tag_dir, version=CACHE_VERSION, build=lambda: _build_and_run(tag_dir, target_dir, profdata),
            persistent=(target_dir, profdata), required=(profdata,),
            transient=(tag_dir / "src", tag_dir / "cargo-home"), profile_pattern="cov-*.profraw",
            ready=lambda: bool(_test_binaries(target_dir)),
        ):
            # The retained executable is independent of Cargo build layouts.
            candidates = _test_binaries(target_dir)
            if not candidates:
                msg = f"regex-rust: no retained test binary at {target_dir}/integration"
                raise RuntimeError(msg)
            test_bin = candidates[-1]

            live, candidates_set = _liveness_from_llvm_cov(test_bin, profdata)
            return {
                "o2_binary":            test_bin,
                "candidate_functions":  sorted(candidates_set),
                "live_set":             live,
            }


def _valid_test_binary(path: Path, target_dir: Path) -> bool:
    try:
        info = path.lstat()
        return (stat.S_ISDIR(target_dir.lstat().st_mode)
                and stat.S_ISREG(info.st_mode) and info.st_size > 0
                and os.access(path, os.X_OK)
                and path.resolve().is_relative_to(target_dir.resolve()))
    except (OSError, RuntimeError, ValueError):
        return False


def _test_binaries(target_dir: Path) -> list[Path]:
    retained = target_dir / "integration"
    return [retained] if _valid_test_binary(retained, target_dir) else []


def _cargo_test_binary(output: str, src: Path, target_dir: Path) -> Path | None:
    """Read Cargo's public artifact protocol, never its private layout."""
    candidates = set()
    for line in output.splitlines():
        try:
            artifact = json.loads(line)
        except (ValueError, RecursionError):
            continue  # Build tools may interleave non-JSON stdout.
        if (not isinstance(artifact, dict)
                or artifact.get("reason") != "compiler-artifact"
                or artifact.get("manifest_path") != str(src / "Cargo.toml")):
            continue
        target = artifact.get("target")
        profile = artifact.get("profile")
        if (not isinstance(target, dict) or target.get("name") != "integration"
                or target.get("kind") != ["test"]
                or not isinstance(profile, dict) or profile.get("test") is not True):
            continue
        executable = artifact.get("executable")
        if not isinstance(executable, str):
            return None
        path = Path(executable)
        if not path.is_absolute() or not _valid_test_binary(path, target_dir):
            return None
        candidates.add(path)
    return next(iter(candidates)) if len(candidates) == 1 else None


def _missing_binary_diagnostics(target_dir: Path, build: subprocess.CompletedProcess) -> str:
    """Retain bounded Cargo output and directory facts before cache cleanup."""
    from itertools import islice

    from core.security.log_sanitisation import sanitise_for_terminal

    details = []
    for label, directory in (
        ("target", target_dir),
        ("deps", target_dir / "release/deps"),
        ("default-deps", target_dir.parent / "src/target/release/deps"),
    ):
        entries: list[str] = []
        try:
            if not directory.resolve(strict=True).is_relative_to(target_dir.parent.resolve()):
                details.append(f"{label}=outside cache")
                continue
            with os.scandir(directory) as scan:
                for entry in islice(scan, 21):
                    if len(entries) == 20:
                        entries.append("<more entries>")
                        break
                    info = entry.stat(follow_symlinks=False)
                    entries.append(
                        f"{sanitise_for_terminal(entry.name, max_len=160)} "
                        f"mode={info.st_mode:o} size={info.st_size}")
            details.append(f"{label}=[{'; '.join(entries)}]")
        except OSError as exc:
            details.append(f"{label}=unavailable(errno={exc.errno})")
    for label, output in (("cargo stdout", build.stdout), ("cargo stderr", build.stderr)):
        text = output if isinstance(output, str) else "<not captured as text>"
        details.append(f"{label} tail={sanitise_for_terminal(text[-2000:], max_len=4000)}")
    return "; ".join(details)


def _build_and_run(tag_dir: Path, target_dir: Path, profdata: Path) -> None:
    """Clone → cargo build with coverage + DWARF → run test binary →
    merge profraw."""
    tag_dir.mkdir(parents=True, exist_ok=True)
    src = tag_dir / "src"

    from core.git import clone_repository, get_safe_git_env
    from core.git.clone import safe_git_command

    logger.info("regex-rust: cloning %s (tag %s) → %s",
                REGEX_URL, REGEX_TAG, src)
    if not clone_repository(REGEX_URL, src, depth=1):
        msg = f"regex-rust: clone failed for {REGEX_URL}"
        raise RuntimeError(msg)
    subprocess.run(
        safe_git_command("-C", str(src), "fetch", "--depth", "1",
                         "origin", REGEX_TAG, hooks_checked=True),
        # Dials origin outside the sandbox egress proxy — keep the
        # operator proxy vars (get_safe_git_env contract).
        env=get_safe_git_env(preserve_proxy=True), check=True, timeout=60,
    )
    subprocess.run(
        safe_git_command("-C", str(src), "checkout", "FETCH_HEAD",
                         hooks_checked=True),
        env=get_safe_git_env(), check=True, timeout=60,
    )

    target_dir.mkdir(parents=True)
    target_identity = target_dir.lstat()

    # Rust release profile strips DWARF + LLVM coverage instrumentation
    # by default; restore both via RUSTFLAGS. Single codegen unit so the
    # binary's DWARF references are stable across re-runs.
    build_env = {
        "RUSTFLAGS": ("-C instrument-coverage -C debuginfo=2 "
                      "-C codegen-units=1 -C lto=off"),
        "CARGO_TARGET_DIR": str(target_dir),
    }
    # cargo executes the fetched crate's build machinery (build.rs,
    # proc-macros) — sandboxed like every other fetched build system.
    # proxy_hosts: this is the package-manager fetch step (crates.io).
    # scope=tag_dir: CARGO_TARGET_DIR is a SIBLING of src/ — under
    # mount-ns isolation it is invisible unless the sandbox root spans
    # both. CARGO_HOME lives under tag_dir for the same reason (the
    # operator's ~/.cargo would be invisible in the mount-ns view);
    # the registry download re-runs per cold corpus build and the
    # sentinel cache absorbs it afterwards.
    build_env["CARGO_HOME"] = str(tag_dir / "cargo-home")
    toolchain = _home_toolchain()
    if toolchain:
        build_env["PATH"] = f"{toolchain / 'bin'}:/usr/local/bin:/usr/bin:/bin"
    build = run_build_step(
        ["cargo", "build", "--release", "--test", "integration", "--message-format=json"],
        cwd=src, scope=tag_dir, extra_env=build_env,
        proxy_hosts=CRATE_HOSTS, tool_paths=[toolchain] if toolchain else (),
        timeout=1800,
    )

    # Integration executables moved out of release/deps in Cargo 1.100.
    # Match the pinned root crate's target in the public artifact stream,
    # then retain one stable path before source/build-cache pruning.
    current = target_dir.lstat()
    if (not stat.S_ISDIR(current.st_mode)
            or (current.st_dev, current.st_ino) != (target_identity.st_dev, target_identity.st_ino)):
        raise RuntimeError("regex-rust: Cargo target directory changed during build")
    test_bin = _cargo_test_binary(build.stdout, src, target_dir)
    if test_bin is None:
        msg = (f"regex-rust: no integration test binary reported under {target_dir}; "
               f"{_missing_binary_diagnostics(target_dir, build)}")
        raise RuntimeError(msg)
    retained = target_dir / "integration"
    test_bin.replace(retained)
    test_bin = retained

    profraw_pattern = str(tag_dir / "cov-%p-%m.profraw")
    # The built test binary is untrusted-origin code — run it inside
    # the sandbox (network removed, writes confined to tag_dir).
    run_build_step(
        [str(test_bin), "--test-threads=1"],
        cwd=tag_dir,
        extra_env={**build_env, "LLVM_PROFILE_FILE": profraw_pattern},
        timeout=600,
    )

    profraw = list(tag_dir.glob("cov-*.profraw"))
    if not profraw:
        msg = (
            f"regex-rust: no profraw at {profraw_pattern}; coverage "
            f"instrumentation may be broken"
        )
        raise RuntimeError(msg)

    profdata_tool = _resolve(_rust_profdata_candidates())
    with staged_output(profdata) as staged:
        run_tool(
            [profdata_tool, "merge", "-sparse", *(str(p) for p in profraw),
             "-o", str(staged)],
            reads=profraw, output=staged.parent,
            tool_paths=_rust_tool_paths(profdata_tool), timeout=120,
        )



# NB: ``_strip_rust_crate_hash`` was promoted to ``binary_oracle``
# (alongside ``_qualified_from_demangled`` and
# ``_strip_impl_block_brackets``) so every future Rust corpus +
# operator-supplied Rust binary gets it automatically. The local alias
# is retained for backwards compatibility with tests that still
# import ``_strip_crate_hash`` by the old name.
_strip_crate_hash = _strip_rust_crate_hash


# NB: ``_strip_impl_block_brackets`` was promoted to ``binary_oracle``
# (alongside ``_qualified_from_demangled``) so every future Rust corpus
# + operator-supplied Rust binary gets it automatically; the symbol is
# re-exported above for any external importer of this driver.


def _build_demangle_map(binary: Path) -> dict[str, str]:
    """Return mangled → demangled for every text symbol in the binary.
    ``nm --demangle`` (libiberty) handles BOTH Rust v0 (``_RNv...``)
    and legacy (``_ZN...17h<hash>E``) — c++filt's auto mode only
    handles v0, so we prefer the nm-derived map. Returns ``{}`` if
    nm fails."""
    out_mangled = run_tool(
        ["nm", str(binary)], reads=[binary], check=False, timeout=60,
    ).stdout
    out_demangled = run_tool(
        ["nm", "--demangle", str(binary)], reads=[binary],
        check=False, timeout=60,
    ).stdout
    mangled = [line.split(None, 2) for line in out_mangled.splitlines()
               if line.strip()]
    demangled = [line.split(None, 2) for line in out_demangled.splitlines()
                 if line.strip()]
    mapping: dict[str, str] = {}
    for m, d in zip(mangled, demangled, strict=True):
        if len(m) >= 3 and len(d) >= 3 and m[1] == d[1] and m[1] in "tTwW":
            mapping[m[2]] = d[2]
    return mapping


def _filt_names(names: set[str]) -> dict[str, str]:
    """Demangle *names* with one c++filt call; empty if that fails."""
    ordered = sorted(names)
    if not ordered:
        return {}
    try:
        proc = run_tool(["c++filt"], reads=(), input_text="\n".join(ordered) + "\n",
                        check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("regex-rust: c++filt failed: %s", exc)
        return {}
    lines = proc.stdout.split("\n")[:-1]
    if proc.returncode != 0 or len(lines) != len(ordered):
        logger.warning("regex-rust: c++filt returned %d names for %d", len(lines), len(ordered))
        return {}
    return {name: line.strip() or name for name, line in zip(ordered, lines, strict=True)}


def _liveness_from_llvm_cov(
    binary: Path, profdata: Path,
) -> tuple[set[str], set[str]]:
    """Run ``llvm-cov export`` → JSON, demangle Rust names via nm-map
    (covers v0 + legacy) with c++filt as fallback, reduce to qualified-
    no-args form, filter to regex's surface."""
    cov_tool = _resolve(_rust_cov_candidates())
    proc = run_tool(
        [cov_tool, "export", f"--instr-profile={profdata}", str(binary)],
        reads=[binary, profdata], tool_paths=_rust_tool_paths(cov_tool),
        check=False, timeout=300,
    )
    if proc.returncode != 0 or not proc.stdout:
        logger.warning("regex-rust: llvm-cov export failed: %s",
                       proc.stderr[:300])
        return set(), set()
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        logger.warning("regex-rust: llvm-cov JSON parse failed: %s", e)
        return set(), set()

    blocks = data.get("data") or []
    if not blocks:
        return set(), set()

    fns = blocks[0].get("functions") or []
    demangle_map = _build_demangle_map(binary)
    # c++filt for what nm did not catch (auto-mode handles v0).
    demangle_map.update(_filt_names(
        {fn.get("name") or "" for fn in fns} - demangle_map.keys() - {""}))

    live: set[str] = set()
    candidates: set[str] = set()
    for fn in fns:
        mangled = fn.get("name") or ""
        if not mangled:
            continue
        demangled = demangle_map.get(mangled) or mangled
        # ``_qualified_from_demangled`` now applies BOTH the Rust
        # impl-block bracket strip AND the crate-hash strip internally
        # (both promoted from this driver after the Inc 3g regex
        # measurement); no explicit pre-pass needed.
        qualified = _qualified_from_demangled(demangled)
        if not qualified:
            continue
        # Scope to regex's own surface (drop std::, core::, alloc::,
        # gimli::, etc. that get pulled in by the test binary).
        if not qualified.startswith("regex"):
            continue
        candidates.add(qualified)
        if fn.get("count", 0) > 0:
            live.add(qualified)
    return live, candidates


driver = _RegexRustDriver()
