"""Corpus drivers read the same results from host tools beside a models config.

The tools parse artifacts of fetched third-party builds, so each launch may
read only what its caller declares. These run the drivers' own functions over
small local builds; nothing is fetched.
"""

from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_C_SOURCE = (
    "int never(int x) {\n  return x + 1;\n}\n"
    "int used(int x) {\n  return x * 2;\n}\n")
_C_MAIN = "int used(int);\nint main(void) {\n  return used(0);\n}\n"
_CXX_SOURCE = "".join(
    f"namespace {name} {{\n"
    "__attribute__((noinline)) int never(int x) { return x + 1; }\n"
    "__attribute__((noinline)) int used(int x) { return x * 2; }\n"
    "}\n" for name in ("snappy", "leveldb", "regex")) + (
    "int main(int c, char **) {\n"
    "  if (c > 5) return snappy::never(c) + leveldb::never(c) + regex::never(c);\n"
    "  return (snappy::used(c) + leveldb::used(c) + regex::used(c)) == 0;\n}\n")

_GCOV_WORKER = r'''
import json, sys
from pathlib import Path
from core.inventory.binary_oracle_corpora import libsodium, zlib, zstd_holdout
root = Path(sys.argv[1])
print(json.dumps({
    module.__name__.rpartition(".")[2]: [
        sorted(module._collect_gcov_liveness(root / name)),
        module._enumerate_candidates(root / name)]
    for module, name in ((zlib, "zlib"), (libsodium, "libsodium"), (zstd_holdout, "zstd"))}))
'''

# Only the fetch and the fetched build are replaced; the merge launch is real.
_LLVM_WORKER = r'''
import hashlib, json, os, shutil, sys
from pathlib import Path
from types import SimpleNamespace
import core.git
from core.inventory.binary_oracle_corpora import leveldb, regex_rust, snappy
binary, raw, toolchain, work = map(Path, sys.argv[1:5])
selected = sys.argv[5]
work = work / ("beside" if Path(os.environ["RAPTOR_CONFIG"]).exists() else "without")
bindir = toolchain / "lib/rustlib/host/bin"
regex_rust._rust_sysroot_llvm_bin_cache = str(bindir) if bindir.is_dir() else None
regex_rust._home_toolchain = lambda: None
core.git.clone_repository = lambda url, src, **kwargs: src.mkdir() or True
leveldb._patch_drop_benchmark = leveldb._patch_hidden_values_setup = lambda path: None
report = {}
for module, pattern in ((snappy, "snappy_1"), (leveldb, "leveldb_1"), (regex_rust, "cov-1")):
    name = module.__name__.rpartition(".")[2]
    if name != selected:
        continue
    root = work / name
    root.mkdir(parents=True)
    def build(command, **kwargs):
        shutil.copy(raw, root / f"{pattern}.profraw")
        return SimpleNamespace(stdout="", stderr="")
    def reported(output, src, target):
        return Path(shutil.copy(binary, target / "reported"))
    module.run_build_step = build
    module.subprocess = SimpleNamespace(run=lambda *args, **kwargs: None)
    if module is regex_rust:
        module._cargo_test_binary = reported
    merged = root / "merged.profdata"
    module._build_and_run(root, root / "build", merged)
    live, candidates = module._liveness_from_llvm_cov(binary, merged)
    report[name] = [sorted(live), sorted(candidates),
                    hashlib.sha256(merged.read_bytes()).hexdigest(),
                    sorted(path.name for path in root.iterdir())]
if selected == "demangled":
    report["demangled"] = [name for name in regex_rust._build_demangle_map(binary).values()
                           if name.startswith("regex")]
print(json.dumps(report))
'''

_LIMITS_WORKER = r'''
import json, socket, sys
from pathlib import Path
from core.inventory.binary_oracle_corpora._sandbox_exec import run_tool
listener = socket.create_server(("127.0.0.1", 0))
address = f"/dev/tcp/127.0.0.1/{listener.getsockname()[1]}"
root = Path(sys.argv[1])
declared, hidden, out = root / "declared", root / "hidden", root / "out"
def launch(*command, **kwargs):
    done = run_tool(list(command), timeout=60, check=False, **kwargs)
    return [done.returncode == 0, done.stdout]
print(json.dumps({
    "declared": launch("cat", str(declared), reads=[declared]),
    "undeclared": launch("cat", str(hidden), reads=[declared]),
    "stdin_only": launch("cat", reads=(), input_text="typed"),
    "write_input": launch("sh", "-c", 'echo changed > "$1"', "sh", str(declared), reads=[declared]),
    "write_output": launch("sh", "-c", 'echo made > "$1"', "sh", str(out / "made"), reads=(), output=out),
    "network": launch("bash", "-c", f"exec 3<>{address}", reads=()),
}))
'''


def _require(*tools):
    if sys.platform != "linux":
        pytest.skip("Linux sandbox lane")
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    missing = [tool for tool in tools if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"requires {', '.join(missing)}")


def _gcov_build(build: Path, objects: str, archive: str) -> None:
    """One instrumented build with the object and archive layout of a driver."""
    (build / objects).mkdir(parents=True, exist_ok=True)
    (build / archive).parent.mkdir(parents=True, exist_ok=True)
    (build / "lib.c").write_text(_C_SOURCE)
    (build / "main.c").write_text(_C_MAIN)
    compiled = f"{objects}/lib.o"
    for command in (
        ["gcc", "-O0", "-g", "--coverage", "-c", "lib.c", "-o", compiled],
        ["ar", "rcs", archive, compiled],
        ["gcc", "--coverage", "-o", "app", "main.c", compiled],
        ["./app"],
    ):
        subprocess.run(command, cwd=build, check=True)


def _gcov_builds(root: Path) -> Path:
    _gcov_build(root / "zlib", ".", "libz.a")
    _gcov_build(root / "libsodium", "src/libsodium/codecs/.libs",
                "src/libsodium/.libs/libsodium.a")
    _gcov_build(root / "zstd", "programs/obj/conf_1", "lib/libzstd.a")
    return root


def test_gcov_and_nm_beside_config(tmp_path):
    _require("gcc", "gcov", "nm", "ar")
    builds = _gcov_builds(tmp_path / "builds")
    beside, without = reports_with_and_without_config(
        _GCOV_WORKER, tmp_path, str(builds), together=True)
    assert beside == without
    for name, (live, candidates) in beside.items():
        assert "used" in live and "never" not in live, (name, live)
        assert {"used", "never"} <= set(candidates), (name, candidates)
    assert not list(builds.rglob("*.gcov"))


@pytest.mark.wall_budget(30)  # Compiles nine programs and starts real gcov, nm and ar.
def test_archive_link_cannot_reach_an_undeclared_file(tmp_path):
    _require("gcc", "gcov", "nm", "ar")
    builds = _gcov_builds(tmp_path / "builds")
    for archive in ("zlib/libz.a", "libsodium/src/libsodium/.libs/libsodium.a",
                    "zstd/lib/libzstd.a"):
        outside = tmp_path / "operator.a"
        shutil.copy(builds / archive, outside)
        (builds / archive).unlink()
        (builds / archive).symlink_to(outside)
    beside, without = reports_with_and_without_config(
        _GCOV_WORKER, tmp_path, str(builds), together=True)
    assert beside == without
    assert {name: found[1] for name, found in beside.items()} == {
        "zlib": [], "libsodium": [], "zstd_holdout": []}


@pytest.mark.wall_budget(30)  # Compiles a program and starts real LLVM tools.
@pytest.mark.parametrize("corpus,namespace", [
    ("snappy", "snappy"), ("leveldb", "leveldb"), ("regex_rust", "regex")])
@pytest.mark.parametrize("private_toolchain", [False, True])
def test_llvm_tools_beside_config(tmp_path, private_toolchain, corpus, namespace):
    beside = _llvm_report(tmp_path, private_toolchain, corpus)
    live, candidates, _digest, entries = beside[corpus]
    assert live == [f"{namespace}::used"]
    assert candidates == [f"{namespace}::never", f"{namespace}::used"]
    assert not [entry for entry in entries if entry.startswith(".")]


@pytest.mark.wall_budget(30)  # Compiles a program and starts real LLVM tools.
@pytest.mark.parametrize("private_toolchain", [False, True])
def test_rust_names_are_readable_beside_config(tmp_path, private_toolchain):
    beside = _llvm_report(tmp_path, private_toolchain, "demangled")
    assert sorted(beside["demangled"]) == ["regex::never(int)", "regex::used(int)"]


def _llvm_report(tmp_path, private_toolchain, selected):
    """One selected report, equal with and without a configuration file."""
    from core.inventory.binary_oracle_corpora import snappy
    _require("clang++", "nm", "c++filt")
    try:
        tools = {"llvm-profdata": snappy._resolve(snappy._LLVM_PROFDATA_CANDIDATES),
                 "llvm-cov": snappy._resolve(snappy._LLVM_COV_CANDIDATES)}
    except RuntimeError as exc:
        pytest.skip(str(exc))
    toolchain = tmp_path / "toolchain"
    if private_toolchain:
        # rustup keeps its LLVM tools below the operator's home.
        bindir = toolchain / "lib/rustlib/host/bin"
        bindir.mkdir(parents=True)
        for name, tool in tools.items():
            shutil.copy(Path(shutil.which(tool)).resolve(), bindir / name)
            if subprocess.run([bindir / name, "--version"], capture_output=True).returncode:
                pytest.skip(f"{tool} does not run from another directory")
    source, binary, raw = (tmp_path / name for name in ("app.cc", "app", "app.profraw"))
    source.write_text(_CXX_SOURCE)
    subprocess.run(["clang++", "-O1", "-g", "-fprofile-instr-generate",
                    "-fcoverage-mapping", "-o", binary, source], check=True)
    subprocess.run([binary], check=True, env={"LLVM_PROFILE_FILE": str(raw)})
    beside, without = reports_with_and_without_config(
        _LLVM_WORKER, tmp_path, str(binary), str(raw), str(toolchain),
        str(tmp_path / "work"), selected, together=True)
    assert beside == without
    return beside


def test_tool_sees_only_declared_paths(tmp_path):
    _require("cat", "sh", "bash")
    (tmp_path / "declared").write_text("declared text")
    (tmp_path / "hidden").write_text("hidden text")
    (tmp_path / "out").mkdir()
    beside, without = reports_with_and_without_config(
        _LIMITS_WORKER, tmp_path, str(tmp_path))
    assert beside == without
    assert beside["declared"] == [True, "declared text"]
    assert beside["undeclared"] == [False, ""]
    assert beside["stdin_only"] == [True, "typed"]
    assert beside["write_input"][0] is False
    assert (tmp_path / "declared").read_text() == "declared text"
    assert beside["write_output"][0] is True
    assert (tmp_path / "out/made").read_text() == "made\n"
    assert beside["network"][0] is False
