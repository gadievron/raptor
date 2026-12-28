"""macOS counterpart of the Linux key custody tests.

Linux holds descriptors on every key for the life of the process and seals them
at the first launch. macOS uses none of that: Seatbelt rules protect the files,
keys load without a record, and everything that needs the Linux mechanism must
refuse before it opens anything. Each case gets a process of its own that is,
or takes itself for, macOS; no child here needs a sandbox.
"""

from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]

_SETUP = r'''
import ctypes.util, os, sys, urllib.request  # Some Linux Pythons lack their macOS parts.
from pathlib import Path
sys.path.insert(0, sys.argv[1])
folder = Path(sys.argv[2])
sys.platform = "darwin"
from core.security import _journal_child_descriptors as descriptors, mac_key

def refused(call, kind, text):
    try:
        call()
    except kind as error:
        assert text in str(error), error
    else:
        raise AssertionError(f"not refused: {text}")

def untouched():
    assert mac_key._NORMAL_METADATA_SCOPE is None and not mac_key._NORMAL_DENIAL_RECORDS
    assert not mac_key._NORMAL_DENIAL_FAILURE and not mac_key._NORMAL_DENIAL_SEALED
    assert not descriptors._ACTIVE and not descriptors._UNCERTAIN
    assert not descriptors._HOOK_READY and not descriptors._HOOK_ATTEMPTED
'''

_CASES = {
    "keys load without a record": r'''
path = folder / "purpose-mac.key"
for options in ({}, {"cooperative_material": True}):
    first = mac_key.load_or_create_key(path, key_len=32, warn=print, **options)
    assert type(first) is bytes and len(first) == 32
    assert mac_key.load_or_create_key(path, key_len=32, warn=print, **options) == first
for number in range(mac_key._NORMAL_DENIAL_CAP + 4):  # No registry that could fill up.
    assert mac_key.load_or_create_key(folder / f"{number}.key", key_len=32, warn=print)
''',
    "keys still load between and after launches": r'''
import subprocess
path = folder / "purpose-mac.key"
launch = mac_key._guard_key_launch(lambda: subprocess.run([sys.executable, "-c", "raise SystemExit(7)"]))
first = mac_key.load_or_create_key(path, key_len=32, warn=print)
assert launch().returncode == 7
untouched()
assert mac_key.load_or_create_key(path, key_len=32, warn=print) == first
assert mac_key.load_or_create_key(folder / "late.key", key_len=32, warn=print)
assert launch().returncode == 7
''',
    "descriptor scopes refuse and leave fork alone": r'''
for scope in (descriptors.DescriptorScope, descriptors._ProcessMetadataScope):
    refused(lambda: scope().enter(), descriptors.DescriptorCustodyRefused, "Linux fork backend")
refused(mac_key._original_process_metadata_scope,
        descriptors.DescriptorCustodyRefused, "Linux fork backend")
child = os.fork()
if not child:
    os._exit(7)
assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 7
''',
    "launch protection is refused, not pretended": r'''
refused(lambda: mac_key.normal_key_launch_epoch().__enter__(),
        mac_key.ExistingKeyRefused, "requires Linux")
assert mac_key.existing_key_launch_exclusions() == frozenset()
refused(lambda: mac_key.existing_key_launch_exclusions(normal_epoch=object()),
        mac_key.ExistingKeyRefused, "requires Linux")
''',
    "record journal refuses before it opens anything": r'''
from core.config._journal_account_location import AccountLocationRefused, select_local_account_location
from core.llm.budget_errors import LLMBudgetExceededError
from core.security._journal_material_lock import JournalMaterialLock, JournalMaterialLockRefused
refused(lambda: select_local_account_location(budget_type=LLMBudgetExceededError),
        AccountLocationRefused, "local Linux account backend required")
lock = JournalMaterialLock(str(folder), writer=True)
refused(lock.acquire, JournalMaterialLockRefused, "Linux lock backend")
lock.close_owned()
assert os.listdir(folder) == []
''',
}


@pytest.mark.parametrize("case", _CASES)
def test_macos_key_custody(tmp_path, case):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    with standalone_cli_env() as env:
        done = subprocess.run(
            [sys.executable, "-c", _SETUP + _CASES[case] + "\nuntouched()\n", str(_REPO), str(folder)],
            cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
