"""Synthetic source-FD custody checks; no sandbox or mount is executed."""
from collections.abc import Iterator
import errno
import os
from pathlib import Path
import stat

import pytest

from core.sandbox import fingerprint, mount_ns
from core.sandbox.errors import SandboxSetupError

pytestmark = pytest.mark.skipif(not hasattr(os, "O_PATH"), reason="original source pins require O_PATH")


def _identity(path: Path) -> tuple[int, int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


@pytest.fixture
def sources(tmp_path: Path) -> Iterator[tuple[Path, fingerprint.Persona, list[int], frozenset[tuple[int, int, int]]]]:
    root = tmp_path / "generated"
    root.mkdir(mode=0o700)
    files = {}
    for target, relative in fingerprint._PERSONA_SOURCE_LAYOUT:
        source = root / relative
        source.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fingerprint._write(source, "synthetic metadata fixture\n")
        files[target] = str(source)
    unrelated = tmp_path / "excluded-owned-metadata"
    unrelated.write_bytes(b"not a key")
    owned: list[int] = []
    try:
        yield root, fingerprint.Persona(files, 1), owned, frozenset({_identity(unrelated)})
    finally:
        for descriptor in reversed(owned):
            os.close(descriptor)


def test_custody_layout_covers_original_generated_dmi_sources():
    layout = dict(fingerprint._PERSONA_SOURCE_LAYOUT)
    generated_dmi = {
        f"/sys/class/dmi/id/{name}": f"dmi/{name}"
        for name in fingerprint._DMI_STORY
    }
    assert {target: relative for target, relative in layout.items()
            if target.startswith("/sys/class/dmi/id/")} == generated_dmi


def test_original_sources_are_pinned_without_inheritable_handles(sources):
    root, persona, owned, exclusions = sources
    snapshot, pins, stamps = fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)
    assert len(snapshot.files) == len(stamps) == 39
    assert len(pins) == len(owned) == 42
    assert all(not os.get_inheritable(descriptor) for descriptor in owned)
    assert pins[str(root)] in owned
    for target, source in snapshot.files.items():
        descriptor = fingerprint._require_persona_source_pin(target, source, pins, stamps)
        assert stat.S_ISREG(os.fstat(descriptor).st_mode)
    assert getattr(snapshot.files, "__setitem__", None) is None
    original = persona.files
    assert isinstance(original, dict)
    original.clear()
    assert len(snapshot.files) == 39


def test_empty_exclusions_cannot_replace_current_custody(sources):
    _, persona, owned, _ = sources
    with pytest.raises(SandboxSetupError, match="requires current key exclusions"):
        fingerprint._prepare_key_persona_sources(persona, frozenset(), owned.append)
    assert not owned


@pytest.mark.parametrize("change", ["extra", "missing", "outside"])
def test_non_generated_source_maps_refuse_before_open(sources, tmp_path: Path, change):
    root, persona, owned, exclusions = sources
    assert isinstance(persona.files, dict)
    if change == "extra":
        persona.files["/unexpected"] = str(root / "cpuinfo")
        expected = "source layout is unsupported"
    elif change == "missing":
        del persona.files["/proc/version"]
        expected = "source layout is unsupported"
    else:
        persona.files["/proc/version"] = str(tmp_path / "excluded-owned-metadata")
        expected = "do not share the generated layout"
    with pytest.raises(SandboxSetupError, match=expected):
        fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)
    assert not owned


@pytest.mark.parametrize("excluded", ["root", "leaf", "modalias", "uevent"])
def test_actual_excluded_objects_refuse_before_admission(sources, excluded):
    root, persona, owned, _ = sources
    selected = (root if excluded == "root" else root / "cpuinfo"
                if excluded == "leaf" else root / "dmi" / excluded)
    with pytest.raises(SandboxSetupError, match="contains, RAPTOR's models config or signing key"):
        fingerprint._prepare_key_persona_sources(persona, frozenset({_identity(selected)}), owned.append)
    assert owned


def test_shared_source_root_is_not_admitted(sources):
    root, persona, owned, exclusions = sources
    root.chmod(0o755)
    with pytest.raises(SandboxSetupError, match="private owned source root"):
        fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)
    assert len(owned) == 1


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "writable"])
def test_unsafe_source_metadata_refuses(sources, tmp_path: Path, kind):
    root, persona, owned, exclusions = sources
    leaf = root / "cpuinfo"
    if kind == "symlink":
        leaf.unlink()
        leaf.symlink_to(tmp_path / "excluded-owned-metadata")
    elif kind == "hardlink":
        os.link(leaf, tmp_path / "other-name")
    else:
        leaf.chmod(0o666)
    with pytest.raises(SandboxSetupError, match="source metadata is unsafe"):
        fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)


def test_symlinked_source_directory_is_not_followed(sources, tmp_path: Path):
    root, persona, owned, exclusions = sources
    original = root / "dmi"
    moved = tmp_path / "moved-dmi"
    original.rename(moved)
    original.symlink_to(moved, target_is_directory=True)
    with pytest.raises(OSError):
        fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)


def test_changed_held_source_is_refused_before_overlay(sources):
    root, persona, owned, exclusions = sources
    snapshot, pins, stamps = fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)
    (root / "cpuinfo").write_bytes(b"changed synthetic data\n")
    with pytest.raises(SandboxSetupError, match="source changed before binding"):
        fingerprint._require_persona_source_pin("/proc/cpuinfo", snapshot.files["/proc/cpuinfo"], pins, stamps)


def test_replaced_source_path_never_reaches_mount(sources, monkeypatch: pytest.MonkeyPatch):
    root, persona, owned, exclusions = sources
    snapshot, pins, _ = fingerprint._prepare_key_persona_sources(persona, exclusions, owned.append)
    leaf = root / "cpuinfo"
    leaf.rename(root / "original-cpuinfo")
    leaf.write_bytes(b"replacement synthetic data\n")
    def forbidden_mount(*args, **kwargs):
        raise AssertionError("identity mismatch reached the native leaf")
    monkeypatch.setattr(mount_ns, "_mount", forbidden_mount)
    with pytest.raises(OSError) as caught:
        mount_ns._bind_pinned_source(str(leaf), str(root / "target"), mount_ns.MS_BIND,
                                     pinned_fd=pins[snapshot.files["/proc/cpuinfo"]])
    assert caught.value.errno == errno.ESTALE


@pytest.mark.parametrize("protected", [True, False])
def test_readonly_remount_failure_is_terminal_for_protected_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, protected: bool,
):
    source = tmp_path / "source"
    source.write_bytes(b"synthetic overlay data\n")
    view = tmp_path / "view"
    view.mkdir()
    (view / "target").write_bytes(b"synthetic target\n")
    persona = fingerprint.Persona({"/target": str(source)}, 1, strict=False)
    descriptor = os.open(source, os.O_PATH | os.O_CLOEXEC)
    calls: list[int] = []
    def unavailable_mount(source, target, fs_type, flags=0, data=None):
        calls.append(flags)
        if len(calls) == 2:
            raise OSError(errno.EACCES, "synthetic read-only remount fault")
    monkeypatch.setattr(mount_ns, "_mount", unavailable_mount)
    try:
        if protected:
            with pytest.raises(OSError, match="synthetic read-only remount fault"):
                fingerprint.apply_overlay(
                    persona, str(view), source_fds={str(source): descriptor},
                    source_stamps={"/target": fingerprint._source_stamp(os.fstat(descriptor))})
        else:
            fingerprint.apply_overlay(persona, str(view))
        assert len(calls) == 2
    finally:
        os.close(descriptor)
