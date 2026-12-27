"""Pure dispatch-policy checks; no binutils or native sandbox executes."""
from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.analysis.binary_oracle_autodetect import _has_dwarf
from core.testing.key_metadata import _owned_test_key_metadata


@pytest.fixture
def candidate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    data = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    binary = tmp_path / "input" / "candidate"
    binary.parent.mkdir()
    binary.write_bytes(b"\x7fELF" + b"\0" * 16)
    with _owned_test_key_metadata(data, tmp_path):
        yield binary


@pytest.mark.parametrize(
    ("returncode", "stdout", "expected"),
    [(0, ".debug_info", True), (0, ".debug_info.dwo", True),
     (0, "no debug sections", False), (2, ".debug_info", False)],
    ids=["dwarf", "split-dwarf", "absent", "partial-error"],
)
def test_autodetect_confines_section_scan(
    candidate: Path, monkeypatch: pytest.MonkeyPatch,
    returncode: int, stdout: str, expected: bool,
) -> None:
    import core.sandbox as sandbox

    scratch_paths: list[Path] = []

    def fake_run(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        assert options.get("restrict_reads") is True
        assert options["block_network"] is True
        assert options["fake_home"] is True
        assert options["strict_env"] is True
        assert options["strip_trust_markers"] is True
        assert options["exclude_tmp_baseline"] is True
        assert options["_untrusted_workload"] is True
        output = options["output"]
        assert isinstance(output, str)
        assert options["target"] == options["cwd"] == output
        scratch = Path(output)
        assert scratch.is_dir() and scratch != candidate.parent
        scratch_paths.append(scratch)
        assert options["readable_paths"] == [str(candidate.parent.resolve())]
        assert options["stdin"] == subprocess.DEVNULL
        assert options["capture_output"] is True and options["text"] is True
        assert options["encoding"] == "utf-8" and options["errors"] == "replace"
        assert options["timeout"] == 10
        assert argv[0] == "/usr/bin/env"
        assert argv[-3:] == ["readelf", "-S", str(candidate.resolve())]
        return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr="owned error")

    monkeypatch.setattr(sandbox, "run", fake_run)
    assert _has_dwarf(candidate) is expected
    assert len(scratch_paths) == 1
    assert not scratch_paths[0].exists()


def test_autodetect_preserves_protected_refusal(
    candidate: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import core.sandbox as sandbox

    refusal = sandbox.SandboxSetupError("owned dispatch refusal")

    def refuse(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        raise refusal

    monkeypatch.setattr(sandbox, "run", refuse)
    with pytest.raises(sandbox.SandboxSetupError) as error:
        _has_dwarf(candidate)
    assert error.value is refusal


def test_autodetect_non_elf_never_reaches_parser(
    candidate: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import core.sandbox as sandbox

    candidate.write_bytes(b"ordinary text")

    def unexpected(argv: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        pytest.fail("non-ELF input reached the parser")

    monkeypatch.setattr(sandbox, "run", unexpected)
    assert _has_dwarf(candidate) is False
