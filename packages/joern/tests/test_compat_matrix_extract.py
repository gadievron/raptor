"""Archive-extraction hardening of the compat-matrix dev tool.

The matrix downloads release archives and EXECUTES the extracted
launcher. The archive is TOFU-pinned, so a first-fetch MITM or a
compromised release asset controls member names and declared modes —
extraction must apply the ``core.zip`` hardening predicate and must
never apply archive-declared setuid/setgid/sticky bits to disk.
"""

from __future__ import annotations

import importlib.util
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "compat_matrix.py"


@pytest.fixture(scope="module")
def cm():
    spec = importlib.util.spec_from_file_location(
        "compat_matrix_extract", _SCRIPT,
    )
    module = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(module)
    return module


def _make_release_zip(
    path: Path, members: dict[str, tuple[bytes, int]],
) -> None:
    """Write a zip whose members carry explicit unix modes (the high
    16 bits of ``external_attr`` — attacker-controlled in a tampered
    release asset)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, (data, mode) in members.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(info, data)


def test_extract_masks_setuid_setgid_sticky(cm, tmp_path: Path) -> None:
    """A member declaring mode 04755 lands as 0755 — executable bits
    survive (the launcher must run), special bits never reach disk."""
    archive = tmp_path / "joern-cli.zip"
    _make_release_zip(archive, {
        "joern-cli/joern": (b"#!/bin/sh\necho joern\n", 0o104755),
        "joern-cli/lib/evil": (b"payload", 0o107777),
    })
    dest = tmp_path / "dest"
    cli_dir = cm._extract(archive, dest)
    assert cli_dir == dest / "joern-cli"
    launcher_mode = (dest / "joern-cli" / "joern").stat().st_mode & 0o7777
    assert launcher_mode == 0o755
    evil_mode = (dest / "joern-cli" / "lib" / "evil").stat().st_mode & 0o7777
    assert evil_mode == 0o777  # permission bits only, no setuid/setgid/sticky


def test_extract_refuses_traversal_member(cm, tmp_path: Path) -> None:
    archive = tmp_path / "joern-cli.zip"
    _make_release_zip(archive, {
        "../evil.sh": (b"#!/bin/sh\n", 0o100755),
        "joern-cli/joern": (b"#!/bin/sh\n", 0o100755),
    })
    with pytest.raises(RuntimeError, match="path_traversal"):
        cm._extract(archive, tmp_path / "dest")
    assert not (tmp_path / "evil.sh").exists()


def test_extract_refuses_symlink_member(cm, tmp_path: Path) -> None:
    archive = tmp_path / "joern-cli.zip"
    _make_release_zip(archive, {
        "joern-cli/link": (b"/etc/passwd", 0o120777),
    })
    with pytest.raises(RuntimeError, match="symlink_unsafe"):
        cm._extract(archive, tmp_path / "dest")


def test_extract_refuses_oversized_member(
    cm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive = tmp_path / "joern-cli.zip"
    _make_release_zip(archive, {
        "joern-cli/joern": (b"x" * 64, 0o100755),
    })
    monkeypatch.setattr(cm, "_MAX_MEMBER_BYTES", 16)
    with pytest.raises(RuntimeError, match="oversized"):
        cm._extract(archive, tmp_path / "dest")
