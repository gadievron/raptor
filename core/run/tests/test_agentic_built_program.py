"""What the user's own built program contains reaches the analysis prompt."""
import argparse
import shutil
import subprocess

import pytest

import raptor_agentic
from core.config import RaptorConfig
from core.inventory import read_checklist
from packages.llm_analysis import agent
from packages.llm_analysis.prompts.analysis import _format_reachability_block

SOURCE = """#include <stdio.h>
static int left_out(int x) {
    return x * 3;
}
int used(int x) {
    return x + 1;
}
int main(int argc, char **argv) {
    printf("%d\\n", used(argc));
    return 0;
}
"""
pytestmark = pytest.mark.fresh_process  # Reads the program with sandboxed tools.
NOTE = "no symbol or inlined instance was found in the analysed binary"


@pytest.fixture
def project(tmp_path, monkeypatch):
    for tool in ("gcc", "git", "nm"):
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} is not installed")
    for name in ("PATHS", "NO_SUPPRESS", "DECLARED", "IDENTITY_PINS", "EDGES"):
        monkeypatch.setattr(RaptorConfig, f"BINARY_ORACLE_{name}", getattr(RaptorConfig, f"BINARY_ORACLE_{name}"))
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    (target / "main.c").write_text(SOURCE)
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    raptor_agentic._prepare_file_list(target, out)
    (target / "build").mkdir()
    subprocess.run(["gcc", "-g", "-O2", "-o", str(target / "build/app"), str(target / "main.c")], check=True)
    return target, out


def _block(target, out, line):
    finding = {"file_path": "main.c", "start_line": line}
    agent._enrich_finding_context(finding, read_checklist(out), target, None)
    return _format_reachability_block(finding["metadata"])


@pytest.mark.slow  # Searches for the program and reads it with several sandboxed tools.
def test_a_program_found_after_the_file_list_is_noted_for_the_analysis_only(project):
    target, out = project
    before = (out / "checklist.json").read_bytes()
    folder = raptor_agentic._use_built_program(argparse.Namespace(), target, out)
    assert RaptorConfig.BINARY_ORACLE_PATHS
    assert NOTE in _block(target, folder, 3)
    assert NOTE not in _block(target, folder, 6)
    assert (out / "checklist.json").read_bytes() == before


@pytest.mark.slow  # Makes the file list three times and reads the program with sandboxed tools.
def test_a_later_list_without_the_program_drops_the_note(project):
    target, out = project
    RaptorConfig.BINARY_ORACLE_PATHS = (str(target / "build/app"),)
    raptor_agentic._prepare_file_list(target, out)
    assert NOTE in _block(target, out, 3)
    assert "binary_oracle" in read_checklist(out)
    RaptorConfig.BINARY_ORACLE_PATHS = ()
    raptor_agentic._prepare_file_list(target, out)
    assert NOTE not in _block(target, out, 3)
    assert "binary_oracle" not in read_checklist(out)


def test_without_a_program_the_analysis_uses_the_list_of_the_run(project):
    target, out = project
    (target / "build/app").unlink()
    assert raptor_agentic._use_built_program(argparse.Namespace(), target, out) is None
