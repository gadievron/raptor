"""The launcher reads the permissions of many folders with one ``stat``.

Its decisions must be the same as with one ``stat`` for each folder.
"""

from pathlib import Path
import re
import subprocess

import pytest

REPO = Path(__file__).resolve().parents[3]


def _permissions(tmp_path, stat, folders):
    """What _read_perms finds, with the function *stat* as the only stat there is."""
    source = (REPO / "bin/raptor").read_text(encoding="utf-8")
    helper = re.search(r"^_read_perms\(\) \{\n.*?^\}\n", source, re.M | re.S)
    assert helper is not None
    calls = tmp_path / "calls"
    script = f"""set -euo pipefail
_rp() {{ echo "$#" >> '{calls}'; "$@"; }}
stat() {{ {stat}
}}
{helper[0]}
_read_perms "$@"
printf '<%s>' "${{_perms[@]+"${{_perms[@]}}"}}"
"""
    done = subprocess.run(["/bin/bash", "-c", script, "test", *map(str, folders)],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    return re.findall("<(.*?)>", done.stdout, re.S), len(calls.read_text().splitlines()) if calls.exists() else 0


@pytest.fixture
def folders(tmp_path):
    made = []
    for name, mode in (("plain", 0o755), ("with space", 0o777), ("star*", 0o1777), ("private", 0o700)):
        folder = tmp_path / name
        folder.mkdir()
        folder.chmod(mode)
        made.append(folder)
    return made


MODES = {"plain": "755", "with space": "777", "star*": "1777", "private": "700"}


def _table(first):
    """A stat that knows the folders above by name and answers to *first* only."""
    cases = " ".join(f"*/'{name}') echo {mode} ;;" for name, mode in MODES.items())
    return (f'[ "$1" = {first} ] || return 1; shift 2; failed=0; '
            f'for f in "$@"; do case "$f" in {cases} *) failed=1 ;; esac; done; return $failed')


@pytest.mark.parametrize("first,calls", [("-Lc", 1), ("-Lf", 2)], ids=["GNU", "BSD"])
def test_one_stat_answers_for_all_folders_in_order(tmp_path, folders, first, calls):
    found, used = _permissions(tmp_path, _table(first), folders)
    assert found == list(MODES.values()) and used == calls


@pytest.mark.parametrize("first", ["-Lc", "-Lf"], ids=["GNU", "BSD"])
def test_a_folder_that_cannot_be_read_shifts_no_answer(tmp_path, folders, first):
    folders.insert(1, tmp_path / "gone")
    found, _used = _permissions(tmp_path, _table(first), folders)
    assert found == ["755", "", "777", "1777", "700"]


def test_an_answer_with_too_few_lines_is_not_used(tmp_path, folders):
    short = '[ "$1" = -Lc ] || return 1; shift 2; case "$1" in */plain) echo 755 ;; *) echo 777 ;; esac'
    found, _used = _permissions(tmp_path, short, folders)
    assert found == ["755", "777", "777", "777"]


def test_no_folder_needs_no_stat(tmp_path):
    assert _permissions(tmp_path, "return 1", [])[1] == 0


def test_the_launcher_drops_exactly_the_folders_open_to_everyone(tmp_path, folders):
    (tmp_path / "file").touch()
    entries = [folders[0], tmp_path / "missing", folders[1], tmp_path / "file", folders[2], folders[3],
               folders[1], "relative", "/usr/bin", "/bin"]
    done = subprocess.run(
        ["/bin/bash", str(REPO / "bin/raptor"), "--help"], cwd=tmp_path,
        env={"HOME": str(tmp_path), "TMPDIR": str(tmp_path), "PATH": ":".join(map(str, entries))},
        capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    dropped = [line for line in done.stderr.splitlines() if "dropped unsafe PATH entry" in line]
    start = "raptor: dropped unsafe PATH entry "
    assert dropped == [f"{start}(relative entry): relative",
                       *(f"{start}(world-writable dir): {folder}"
                         for folder in (folders[1], folders[2], folders[1]))]
