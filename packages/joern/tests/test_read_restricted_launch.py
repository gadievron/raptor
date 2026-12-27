"""Joern's one-shot launches read their inputs and nothing else.

The launches are real sandbox launches beside the session's models config; only
the Joern program itself is a small shell script.
"""

import os
from pathlib import Path

import pytest

from core.sandbox.tests.capability import requires_landlock, requires_mount
from packages.joern import prereqs
from packages.joern.models import JoernCPG
from packages.joern.runner import build_cpg, run_query

# The refusal these tests guard against marks the process.
pytestmark = pytest.mark.fresh_process

_PROBE = """#!/bin/sh
for f in "{secret}" "{config}" "{source}"; do
    if cat "$f" >/dev/null 2>&1; then echo "read $f"; else echo "denied $f"; fi
done > "$TMPDIR/probe.txt"
cat "$TMPDIR/probe.txt"
(echo x > "{source}.new") 2>/dev/null && echo "wrote source"
exit 0
"""


@pytest.fixture
def joern(tmp_path, monkeypatch):
    config = Path(os.environ["RAPTOR_CONFIG"])
    assert config.is_file(), "the session runs beside a models config"
    source = tmp_path / "src" / "a.c"
    source.parent.mkdir()
    source.write_text("int main(void) { return 0; }\n")
    secret = tmp_path / "home" / "credentials"
    secret.parent.mkdir()
    secret.write_text("dummy")
    launcher = tmp_path / "install" / "joern"
    launcher.parent.mkdir()
    launcher.write_text(_PROBE.format(secret=secret, config=config, source=source))
    launcher.chmod(0o755)
    monkeypatch.setattr(prereqs, "_joern_path", lambda: str(launcher))
    monkeypatch.setattr("packages.joern.runner._joern_path", lambda: str(launcher))
    monkeypatch.setattr("packages.joern.runner._joern_parse_path", lambda: str(launcher))
    monkeypatch.setattr(prereqs, "_joern_parse_path", lambda: str(launcher))
    monkeypatch.setattr(prereqs, "_java_path", lambda: None)
    return source, secret, config


@requires_landlock
@requires_mount
def test_graph_build_reads_only_the_target(joern, tmp_path):
    source, secret, config = joern
    output = tmp_path / "graph"
    output.mkdir()
    build_cpg(source.parent, output_dir=output, languages=("c",), timeout=60)
    assert (output / "probe.txt").read_text().splitlines() == [
        f"denied {secret}", f"denied {config}", f"read {source}"]
    assert sorted(path.name for path in source.parent.iterdir()) == ["a.c"]


@requires_landlock
@requires_mount
def test_query_reads_only_the_graph_copy(joern, tmp_path):
    source, secret, config = joern
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")
    result = run_query(JoernCPG(path=graph, target=source.parent, languages=["c"]),
                       "cpg.method.l", timeout=60, heap_mb=256)
    assert result.errors == []
    assert result.raw_output.splitlines() == [
        f"denied {secret}", f"denied {config}", f"denied {source}"]
