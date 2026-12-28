"""A real libFuzzer campaign tells a clean harness from a faulty one."""

import shutil
import subprocess
import sys

import pytest

from packages.fuzzing.libfuzzer_runner import LibFuzzerRunner

pytestmark = [
    pytest.mark.fresh_process,
    pytest.mark.slow,
    pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane"),
]

_SOURCE = """
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    volatile char *block = malloc(4);
    if (FAULTY && size > 3) block[size] = data[0];
    free((void *)block);
    return 0;
}
"""


@pytest.mark.parametrize("faulty", [False, True], ids=["clean", "overflow"])
def test_only_the_faulty_harness_has_a_crash(tmp_path, faulty):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    compiler = shutil.which("clang")
    if compiler is None:
        pytest.skip("requires clang")
    source = tmp_path / "harness.c"
    source.write_text(_SOURCE)
    folder = tmp_path / "bin"
    folder.mkdir()
    harness = folder / "harness"
    built = subprocess.run(
        [compiler, "-g", "-O1", "-fsanitize=fuzzer,address", f"-DFAULTY={int(faulty)}",
         str(source), "-o", str(harness)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if built.returncode:
        pytest.skip(f"clang has no libFuzzer runtime: {built.stderr[-200:]}")
    result = LibFuzzerRunner(harness, output_dir=tmp_path / "out", max_total_time=3).run()
    log = (tmp_path / "out" / "stderr.log").read_text(errors="replace")
    assert "INITED" in log, log
    if faulty:
        assert "AddressSanitizer: heap-buffer-overflow" in log
        assert result.crashes
    else:
        assert (result.returncode, result.crashes) == (0, []), log
