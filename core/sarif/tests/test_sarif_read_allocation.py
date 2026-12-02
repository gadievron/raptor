"""Tiny SARIF reports must fit within actual free memory, not the file cap."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.sarif import parser


@pytest.mark.skipif(sys.platform != "linux", reason="uses Linux virtual-memory accounting")
def test_tiny_sarif_loads_with_less_headroom_than_maximum_report(tmp_path):
    path = tmp_path / "tiny.sarif"
    raw = b'{"version":"2.1.0","runs":[]}'
    path.write_bytes(raw)
    code = r"""
import json, os, resource, sys
from pathlib import Path
from core.sarif.parser import load_sarif
pages = int(Path('/proc/self/statm').read_text().split()[0])
current = pages * os.sysconf('SC_PAGE_SIZE')
soft, hard = resource.getrlimit(resource.RLIMIT_AS)
ceiling = current + 16 * 1024 * 1024
if hard != resource.RLIM_INFINITY:
    ceiling = min(ceiling, hard)
resource.setrlimit(resource.RLIMIT_AS, (ceiling, hard))
metadata = {}
value = load_sarif(Path(sys.argv[1]), metadata=metadata)
assert value == {'version':'2.1.0','runs':[]}, value
print(json.dumps(metadata))
"""
    result = subprocess.run([sys.executable, "-B", "-c", code, str(path)],
                            cwd=Path(parser.__file__).resolve().parents[2],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    import json
    assert json.loads(result.stdout) == {"sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}


def test_read_growth_still_refuses_report_over_open_descriptor_cap(tmp_path, monkeypatch):
    path = tmp_path / "growing.sarif"
    path.write_text("{}")
    original = os.fdopen
    def wrap(*args, **kwargs):
        stream = original(*args, **kwargs)
        class Growing:
            def __enter__(self):
                stream.__enter__()
                return self
            def __exit__(self, *exc):
                return stream.__exit__(*exc)
            def read(self, size):
                path.write_text("{}" + " " * 64)
                return stream.read(size)
            def close(self):
                return stream.close()
        return Growing()
    monkeypatch.setattr(parser, "SARIF_MAX_BYTES", 32)
    monkeypatch.setattr(parser.os, "fdopen", wrap)
    metadata = {}
    assert parser.load_sarif(path, metadata=metadata) is None
    assert metadata == {}
