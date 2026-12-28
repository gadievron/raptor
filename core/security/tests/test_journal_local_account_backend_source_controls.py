"""One genuine bounded readonly local-account backend call.

No RootStore/selector/registration/home/config/key access or issuer publication.
Only public-path metadata and status/UID/GID are written to owned evidence;
raw account bytes, account.home, repr, exception text and traceback are omitted.
A backend refusal is an operational failure, never counted as positive support.
"""
import json
import os
import stat

import pytest

pytestmark = pytest.mark.linux_native  # Only Linux registers accounts: test_key_custody_on_macos.py


def test_original_local_account_backend_returns_current_identity(tmp_path):
    from core.config._journal_account_location import AccountLocation, select_local_account_location
    from core.llm.budget_errors import LLMBudgetExceededError
    report = tmp_path / "BACKEND-OBSERVATION.json"
    observation = {
        "scope": "backend-only; not issuer, registration or key admission",
        "kernel_identity": {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "egid": os.getegid()},
        "metadata": [],
    }
    for path in ("/", "/etc", "/etc/passwd"):
        entry = {"literal_path": path}
        try:
            info = os.lstat(path)
        except OSError as error:
            entry["metadata_error_type"] = type(error).__name__
        else:
            entry.update(uid=info.st_uid, gid=info.st_gid, mode=oct(stat.S_IMODE(info.st_mode)),
                         file_type=stat.S_IFMT(info.st_mode), nlink=info.st_nlink, size=info.st_size)
        observation["metadata"].append(entry)
    failure_type = None
    returned_identity = None
    try:
        account = select_local_account_location(budget_type=LLMBudgetExceededError)
    except LLMBudgetExceededError:
        raise  # Never demote an original protected budget terminal.
    except Exception as error:
        # Do not keep/format the error: its traceback could retain account bytes.
        failure_type = type(error).__name__
    else:
        if type(account) is AccountLocation:
            returned_identity = (account.uid, account.gid)
        del account  # account.home is deliberately neither read nor serialized.
    # Outside the exception handler: outward assertion has no account traceback.
    if failure_type is not None:
        observation.update(status="ORIGINAL_BACKEND_REFUSED_OR_FAILED", error_type=failure_type)
        report.write_text(json.dumps(observation, indent=2) + "\n")
        raise AssertionError("genuine local-account backend did not return; bounded type-only metadata saved")
    if returned_identity != (os.getuid(), os.getgid()):
        observation.update(status="UNEXPECTED_RETURN_IDENTITY")
        report.write_text(json.dumps(observation, indent=2) + "\n")
        raise AssertionError("genuine local-account response identity mismatch")
    observation.update(status="RETURNED_CURRENT_IDENTITY", returned_uid=returned_identity[0], returned_gid=returned_identity[1])
    report.write_text(json.dumps(observation, indent=2) + "\n")
