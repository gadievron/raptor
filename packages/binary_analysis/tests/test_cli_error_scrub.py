"""raptor-binary error lanes scrub exception text before the terminal.

Registry/oplock/manifest exception text over an attacker-binary run dir
can quote hostile bytes (paths, manifest fields). The error prints must
route through ``sanitise_for_terminal`` like the in-file map/investigate
failure lanes already do.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from core.run.output import TargetMismatchError
from packages.binary_analysis import cli

# OSC 52 clipboard write — the finding's scenario.
_OSC52 = "\x1b]52;c;ZXZpbA==\x07"


def test_resolve_target_scrubs_registry_error(
    tmp_path: Path, capsys, monkeypatch,
) -> None:
    target = tmp_path / "bin"
    target.write_bytes(b"\x7fELF")

    def _raise(*args: object, **kwargs: object) -> Path:
        raise TargetMismatchError(f"registry says {_OSC52} mismatch")

    monkeypatch.setattr(cli, "get_output_dir", _raise)
    args = SimpleNamespace(target=str(target), out=None)
    assert cli._resolve_target_and_out(args) is None
    err = capsys.readouterr().err
    assert "raptor-binary:" in err
    assert "\x1b" not in err
    assert "\\x1b" in err


def test_trace_hash_failure_scrubs_oserror_and_path(
    tmp_path: Path, capsys, monkeypatch,
) -> None:
    # The mapped-binary hash lane: both the manifest-supplied path and
    # the OSError text are attacker-influenced.
    binary = tmp_path / f"evil{_OSC52}"
    binary.write_bytes(b"\x7fELF")
    manifest = SimpleNamespace(binary_path=str(binary), binary_sha256="aa")

    def _raise(_path: object) -> str:
        raise OSError(f"stat failed: {_OSC52}")

    monkeypatch.setattr(cli, "_load_run_manifest", lambda _run_dir: manifest)
    monkeypatch.setattr(cli, "sha256_file", _raise)
    args = SimpleNamespace(run_dir=str(tmp_path))
    assert cli._run_trace_parser(args) == 2
    err = capsys.readouterr().err
    assert "cannot hash mapped binary" in err
    assert "\x1b" not in err
    assert "\\x1b" in err
