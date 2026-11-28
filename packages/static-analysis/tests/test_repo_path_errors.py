"""A missing local --repo path yields a one-line operator error, not a traceback."""

import importlib
import sys
from pathlib import Path
from unittest.mock import patch

import pytest


@pytest.fixture
def scanner():
    # The launcher's sys.path insertion belongs to this test's private list.
    with patch.object(sys, "path", sys.path.copy()):
        yield importlib.import_module("packages.static-analysis.scanner")


def test_missing_repo_path_exits_one_with_message(scanner, capsys) -> None:
    missing = "/nonexistent/raptor-test-repo-path"
    with pytest.raises(SystemExit) as excinfo:
        scanner._require_existing_repo(missing)
    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert "repository path does not exist" in err
    assert str(Path(missing).resolve()) in err
    # Designed message, not a traceback.
    assert "Traceback" not in err


def test_existing_repo_path_resolves(scanner, tmp_path) -> None:
    resolved = scanner._require_existing_repo(str(tmp_path))
    assert resolved == tmp_path.resolve()
    assert isinstance(resolved, Path)
