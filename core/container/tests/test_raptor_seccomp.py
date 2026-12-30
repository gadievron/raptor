"""RAPTOR's seccomp profile is Docker's default plus the calls the sandbox needs."""

import hashlib
import json
from pathlib import Path

from core.sandbox import _private_view

_ROOT = Path(__file__).resolve().parents[3]
_PROFILE = _ROOT / "core/container/raptor-seccomp.json"
#: seccomp/default.json of github.com/moby/profiles at the tag seccomp/v0.3.0.
_DOCKER = "6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6"
_ADDED = {
    "unshare", "mount", "umount2", "pivot_root", "sethostname", "setdomainname",
    "open_tree", "mount_setattr", "move_mount", "pidfd_getfd",
}


def test_only_the_last_entry_differs_from_the_docker_profile():
    text = _PROFILE.read_text(encoding="utf-8")
    start, end = text.rindex(",\n\t\t{"), text.rindex("\n\t]\n}")
    assert hashlib.sha256((text[:start] + text[end:]).encode()).hexdigest() == _DOCKER


def test_the_last_entry_allows_the_listed_calls_and_says_who_added_it():
    added = json.loads(_PROFILE.read_text(encoding="utf-8"))["syscalls"][-1]
    assert set(added) == {"names", "action", "comment"}
    assert set(added["names"]) == _ADDED and len(added["names"]) == len(_ADDED)
    assert added["action"] == "SCMP_ACT_ALLOW"
    assert added["comment"].startswith("Added by RAPTOR")


def test_message_and_docs_name_the_file():
    path = _PROFILE.relative_to(_ROOT).as_posix()
    docs = (_ROOT / "docs/sandbox.md").read_text(encoding="utf-8")
    assert path in _private_view._remedy("docker") and path in docs
    assert all(f"`{name}`" in docs for name in _ADDED)
