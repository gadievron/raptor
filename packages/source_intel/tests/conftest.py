"""Own scratch state without clearing inherited live registrations."""

import pytest

from core.run import tmp_reaper
from core.testing.module_state import isolated_module_state
from core.testing.scratch_state import isolated_scratch_keepalive


@pytest.fixture(autouse=True)
def _owned_scan_scratch():
    with isolated_module_state(tmp_reaper, {
        "_RUNTIME_DIR_PREFIXES": set(tmp_reaper._RUNTIME_DIR_PREFIXES),
    }), isolated_scratch_keepalive():
        yield


@pytest.fixture(scope="session")
def _source_intel_data_home(tmp_path_factory):
    return tmp_path_factory.mktemp("source-intel-data")


@pytest.fixture(autouse=True)
def _shared_data_home(_source_intel_data_home, monkeypatch):
    """Sign every scan with one checklist key, as one install does.

    Real scans launch guarded children, after which no key record can be
    retired. A data home per test would fill the process registry (16).
    """
    monkeypatch.setenv("XDG_DATA_HOME", str(_source_intel_data_home))
