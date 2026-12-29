"""Check APT options, signed archive policy and toolchain cache inputs in the CI sources."""

from pathlib import Path
import re
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / '.github/scripts/with-ubuntu-apt.sh'

_tests = Path(__file__).resolve().parent
_expected = _tests / 'test_ubuntu_apt_fallback.py'
with fresh_module_tree('test_ubuntu_apt_fallback'), patch.object(sys, 'path', [str(_tests), *sys.path]):
    import test_ubuntu_apt_fallback as _nightly

    if _nightly.__file__ is None or Path(_nightly.__file__).resolve() != _expected:
        raise ImportError("Nightly APT reader belongs to a different checkout")
    if (_nightly.__spec__ is None or _nightly.__spec__.loader is None
            or _nightly.__spec__.origin is None or Path(_nightly.__spec__.origin).resolve() != _expected):
        raise ImportError("Nightly APT reader has a foreign import origin")
    _step = _nightly._step

_setup_file = _tests / 'test_wsl_setup.py'
with fresh_module_tree('test_wsl_setup'), patch.object(sys, 'path', [str(_tests), *sys.path]):
    import test_wsl_setup as _wsl

    if _wsl.__file__ is None or Path(_wsl.__file__).resolve() != _setup_file:
        raise ImportError("WSL setup fixture belongs to a different checkout")
    if (_wsl.__spec__ is None or _wsl.__spec__.loader is None
            or _wsl.__spec__.origin is None or Path(_wsl.__spec__.origin).resolve() != _setup_file):
        raise ImportError("WSL setup fixture has a foreign import origin")


def test_cache_save_remains_bound_to_successful_outcome():
    save = _step('Save apt toolchain cache')
    assert "if: steps.apt-debs.outputs.cache-hit != 'true' && steps.toolchain.outcome == 'success'" in save
    assert 'continue-on-error: true' in save
    restore = _step('Restore apt toolchain cache (radare2 + LLVM 21 .debs)')
    keys = [re.search(r'^          key: (.+)$', step, re.M)[1] for step in (restore, save)]
    assert keys[0] == keys[1]
    assert "${{ hashFiles('.github/scripts/apt_history_window.py') }}-v3" in keys[0]
    assert 'path: ${{ runner.temp }}/apt-debs' in restore
    assert 'path: ${{ runner.temp }}/apt-debs' in save
    assert 'continue-on-error: true' in restore
    assert 'continue-on-error: true' in _step('Install binary-analysis toolchain (radare2 + LLVM 21)')


def test_archive_fallback_keeps_external_llvm_transactions_separate():
    for filename in ('nightly.yml', 'weekly_corpus.yml'):
        workflow = (ROOT / '.github/workflows' / filename).read_text()
        setup = workflow.split('      - name: Install binary-analysis toolchain (radare2 + LLVM 21)', 1)[1]
        setup = setup.split('\n      - ', 1)[0]
        archive = 'sudo bash .github/scripts/with-ubuntu-apt.sh packages radare2'
        assert setup.count(archive) == 1
        fetch = setup.index('${LLVM_SH_COMMIT}/llvm.sh')
        assert setup.index(archive) < fetch
        # digest-checked before the root execution (see the pin lint,
        # test_llvm_bootstrap_pin.py, for the full pin contract)
        assert fetch < setup.index('sha256sum --check')
        assert setup.index('sha256sum --check') < setup.index('sudo /tmp/llvm.sh 21')
        assert 'sudo apt-get install -y --no-install-recommends llvm-21 clang-21' in setup
        assert 'with-ubuntu-apt.sh packages llvm-21' not in setup
    publish = (ROOT / '.github/workflows/dockerhub-publish.yml').read_text()
    builder = publish.split('      - name: Install image builder\n', 1)[1].split('\n      - ', 1)[0]
    assert 'sudo bash .github/scripts/with-ubuntu-apt.sh packages buildah skopeo' in builder


def test_workflows_use_scoped_helper_before_browser_download():
    wrappers = (ROOT / '.github/workflows/sandbox-wrappers.yml').read_text()
    nightly = (ROOT / '.github/workflows/nightly.yml').read_text()
    selftest = (ROOT / '.github/workflows/nightly-self-test.yml').read_text()
    assert 'with-ubuntu-apt.sh packages "${packages[@]}"' in wrappers
    assert 'with-ubuntu-apt.sh packages radare2 gcc' in selftest
    for workflow, mode, download in ((wrappers, 'packages-playwright', '"$VENV_PATH/bin/python" -m playwright install chromium'),
                                     (nightly, 'playwright', 'python -m playwright install --only-shell chromium')):
        assert 'with-ubuntu-apt.sh ' + mode in workflow
        assert '"$GITHUB_WORKSPACE/$VENV_PATH/bin/python"' in workflow
        assert workflow.index('with-ubuntu-apt.sh ' + mode) < workflow.index(download)
    browser_step = nightly.split('- name: Install Chromium for native browser tests', 1)[1].split('- name:', 1)[0]
    assert 'timeout-minutes: 8' in browser_step
    helper = HELPER.read_text()
    assert 'trusted=yes' not in helper
    assert 'Check-Valid-Until' not in helper
    assert 'AllowDowngradeToInsecureRepositories "false"' in helper
    assert re.search(r'for stage in primary fallback;', helper)


def test_other_ubuntu_jobs_reuse_signed_archives_without_replacing_llvm_sources():
    docker = (ROOT / '.github/workflows/dockerhub-publish.yml').read_text()
    weekly = (ROOT / '.github/workflows/weekly_corpus.yml').read_text()
    nightly = (ROOT / '.github/workflows/nightly.yml').read_text()
    assert 'with-ubuntu-apt.sh packages buildah skopeo' in docker
    for workflow in (weekly, nightly):
        assert 'with-ubuntu-apt.sh packages radare2' in workflow
        assert 'sudo /tmp/llvm.sh 21' in workflow
        assert 'sudo apt-get install -y --no-install-recommends llvm-21 clang-21' in workflow
    assert 'sudo apt-get install -f -y --no-install-recommends' in nightly
    assert '--reinstall --download-only' in nightly


def test_uidmap_fallback_keeps_the_existing_host_policy_and_avoids_warm_refresh():
    action = (ROOT / '.github/actions/enable-userns/action.yml').read_text()
    assert "dpkg-query -W -f='${Status}' uidmap" in action
    assert "grep -qx 'install ok installed'" in action
    assert 'with-ubuntu-apt.sh packages uidmap' in action
    assert 'sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0' in action


@pytest.mark.parametrize("command,expected", [
    (["apt-get", "update", "--quiet"], "apt-get:update"),
    (_wsl._APT_UPDATE_COMMAND, "apt-get:update"),
    (["apt-get", "install", "--quiet", "--yes", "python3"], "apt-get:install"),
])
def test_stub_apt_phase_recognizes_supported_options(command, expected):
    assert _wsl._apt_phase(command) == expected


@pytest.mark.parametrize("command", [
    ["apt-get", "-o"],
    ["apt-get", "-o", "Acquire::http::No-Cache=false", "update"],
    ["apt-get", "-o", "APT::Update::Error-Mode=none", "update"],
    ["apt-get", "-o", "Unknown=true", "update"],
    ["apt-get", "--unknown", "update"],
    ["apt-get", "-o", "Acquire::http::No-Cache=true"],
    ["apt-get", "upgrade"],
])
def test_stub_apt_phase_refuses_unknown_options_and_missing_verbs(command):
    with pytest.raises(ValueError):
        _wsl._apt_phase(command)
