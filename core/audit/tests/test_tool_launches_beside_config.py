"""Audit tool launches give the same answers with and without a models config."""

import shutil
import subprocess
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

pytestmark = pytest.mark.wall_budget(60)  # Real tools, started with and without a config.

_COMPILERS = r'''
import json, sys
from pathlib import Path
from core.audit.compile_probe import _compile_tu
from core.audit.compiler_sweep import run_compiler_analyzer_sweep
from core.audit.preprocessor_view import expand_translation_unit
import importlib.util
from core.sandbox.context import run
spec = importlib.util.spec_from_file_location("owned_scan", "packages/static-analysis/compiler_scan.py")
scan = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = scan
spec.loader.exec_module(scan)
repo, work = Path(sys.argv[1]), Path(sys.argv[2])
include = [str(repo / "include")]
compiled = [_compile_tu(text, work, "gcc", "c", include, repo)[0]
            for text in ('#include "size.h"\nint a[SIZE];\n', "int broken(\n")]
view = expand_translation_unit(target_path=repo, file_path="clean.c")
sweep = run_compiler_analyzer_sweep(
    target_path=repo, file_path="clean.c", function_name="clean",
    hypothesis="use after free", cwe="CWE-416", line_start=1, line_end=9)
vet = [scan._suppression_vet("gcc", "gcc", ["-I" + include[0]], repo, repo / name, work, run)
       for name in ("clean.c", "missing_header.c")]
print(json.dumps([compiled, view.ok, sweep.outcome, sweep.errors, vet]))
'''

_BINUTILS = r'''
import json, sys
from pathlib import Path
from core.audit.capabilities import _has_dwarf
from core.audit.disasm_xcheck import _run_objdump
from packages.ghidra.objdump_import import _run_binutil
debug, plain = map(Path, sys.argv[1:])
symbols = _run_binutil(["nm", str(debug)], debug)
print(json.dumps([_has_dwarf(debug), _has_dwarf(plain),
                  _run_objdump(debug, 0, 2**63 - 1), symbols.returncode, symbols.stdout]))
'''


@pytest.fixture
def ready():
    from core.sandbox import check_landlock_available, check_mount_available
    if sys.platform != "linux" or not (
            check_mount_available() and check_landlock_available()):
        pytest.skip("requires Linux mount namespaces and Landlock")
    if shutil.which("gcc") is None or shutil.which("objdump") is None:
        pytest.skip("requires gcc and binutils")


def test_compiler_launches_beside_config(tmp_path, ready):
    repo, work = tmp_path / "repo", tmp_path / "work"
    (repo / "include").mkdir(parents=True)
    work.mkdir()
    (repo / "include/size.h").write_text("#define SIZE 4\n")
    (repo / "clean.c").write_text(
        '#include "include/size.h"\nint clean(int x) {\n  return x + SIZE;\n}\n')
    (repo / "missing_header.c").write_text('#include "absent.h"\nint y;\n')
    beside, without = reports_with_and_without_config(
        _COMPILERS, tmp_path, str(repo), str(work))
    assert beside == without
    compiled, view_ok, outcome, errors, vet = beside
    assert compiled == [True, False] and view_ok is True
    assert (outcome, errors) == ("refuted", [])
    assert vet[0] == ["", ""] and vet[1][1] == "preprocessor exited 1"


def test_binutils_launches_beside_config(tmp_path, ready):
    source = tmp_path / "bin" / "owned.c"
    source.parent.mkdir()
    source.write_text("int owned_symbol(void) { return 7; }\n")
    debug, plain = source.with_suffix(".debug.o"), source.with_suffix(".o")
    subprocess.run(["gcc", "-g", "-c", str(source), "-o", str(debug)], check=True)
    subprocess.run(["gcc", "-c", str(source), "-o", str(plain)], check=True)
    beside, without = reports_with_and_without_config(
        _BINUTILS, tmp_path, str(debug), str(plain))
    assert beside == without
    assert beside[:2] == [True, False]
    assert "owned_symbol" in beside[2][0] and beside[2][1] is True
    assert beside[3] == 0 and "owned_symbol" in beside[4]
