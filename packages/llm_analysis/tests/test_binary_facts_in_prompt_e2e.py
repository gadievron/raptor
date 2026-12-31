"""End-to-end: compile a small C program, inspect it, build a prompt.

Verifies that the analysis prompt of a finding contains the program's
protections and, when edges are present, its call edges.  A real gcc
build produces ELF facts that the prompt builder consumes — no mocks.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

pytestmark = [
    pytest.mark.skipif(
        not shutil.which("gcc"),
        reason="gcc not available",
    ),
    pytest.mark.slow,
    pytest.mark.fresh_process(whole_file=True),
]


@pytest.fixture(scope="module")
def _small_c_binary(tmp_path_factory):
    """Compile a small C program with debug info and return its path."""
    work = tmp_path_factory.mktemp("bin_facts")
    src = work / "prog.c"
    src.write_text(
        '#include <stdio.h>\n'
        'void target_func(const char *s) { printf("%s\\n", s); }\n'
        'int main(void) { target_func("hi"); return 0; }\n'
    )
    binary = work / "prog"
    subprocess.run(
        ["gcc", "-g", "-O0", str(src), "-o", str(binary)],
        check=True,
    )
    return binary, work


def test_protections_appear_in_prompt(_small_c_binary):
    """The system prompt names the binary's protections."""
    binary, _work = _small_c_binary
    from core.binary.elf_worker import inspect_elf
    facts = inspect_elf(binary)
    if facts is None:
        pytest.skip("ELF worker could not inspect the binary")

    protections = {"binaries": [{
        "binary": binary.name,
        "relro": facts.relro or "unknown",
        "pie": facts.pie,
        "nx": facts.nx if facts.nx is not None else "unknown",
        "canary": facts.canary,
        "fortify": facts.fortify,
    }]}

    from packages.llm_analysis.prompts.analysis import (
        build_analysis_prompt_bundle,
    )
    bundle = build_analysis_prompt_bundle(
        rule_id="r", level="warning",
        file_path="prog.c", start_line=2, end_line=2,
        message="possible format string",
        binary_protections=protections,
    )
    system = next(m.content for m in bundle.messages if m.role == "system")
    assert "Program security protections" in system
    assert binary.name in system
    assert "RELRO=" in system
    assert "PIE=" in system
    assert "NX=" in system
    assert "CANARY=" in system
    assert "FORTIFY=" in system


def test_no_protections_no_block():
    """Without a binary, the system prompt omits the protections block."""
    from packages.llm_analysis.prompts.analysis import (
        build_analysis_prompt_bundle,
    )
    bundle = build_analysis_prompt_bundle(
        rule_id="r", level="warning",
        file_path="prog.c", start_line=2, end_line=2,
        message="m",
    )
    system = next(m.content for m in bundle.messages if m.role == "system")
    assert "Program security protections" not in system


def test_edges_appear_in_prompt():
    """Binary call edges render inside the Reachability block."""
    from packages.llm_analysis.prompts.analysis import (
        build_analysis_prompt_bundle,
    )
    metadata = {
        "name": "target_func",
        "binary_oracle_edges": [
            {"caller": "main", "binary_path": "/tmp/prog"},
        ],
    }
    bundle = build_analysis_prompt_bundle(
        rule_id="r", level="warning",
        file_path="prog.c", start_line=2, end_line=2,
        message="m", metadata=metadata,
    )
    user = next(m.content for m in bundle.messages if m.role == "user")
    assert "Binary call edges:" in user
    assert "main" in user


def test_unknown_values_not_misleading():
    """Fields the ELF worker could not determine say "unknown"."""
    protections = {"binaries": [{
        "binary": "stripped",
        "relro": "unknown",
        "pie": "unknown",
        "nx": "unknown",
        "canary": "unknown",
        "fortify": "unknown",
    }]}
    from packages.llm_analysis.prompts.analysis import (
        _format_binary_protections,
    )
    out = _format_binary_protections(protections)
    assert "=off" not in out
    assert "=none" not in out
    assert "=unknown" in out


def test_hostile_binary_name():
    """A hostile name from the scanned project is bounded."""
    protections = {"binaries": [{
        "binary": "\x1b[31mEVIL\x1b[0m" + "X" * 500,
        "relro": "Full", "pie": True, "nx": True,
        "canary": True, "fortify": True,
    }]}
    from packages.llm_analysis.prompts.analysis import (
        _format_binary_protections,
    )
    out = _format_binary_protections(protections)
    assert len(out) < 2000
