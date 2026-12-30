"""Two CodeQL databases are built side by side and both are signed."""

import subprocess
import sys
import threading

import pytest

import core.sandbox
from core.audit import codeql_provision
from core.config import RaptorConfig
from core.security import mac_key
from packages.codeql import cache_integrity, database_manager, language_detector

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")


@pytest.mark.fresh_process
@pytest.mark.parametrize("beside", ["another build", "a tool that times out"])
def test_both_databases_are_signed_and_the_key_is_kept_from_the_builds(tmp_path, monkeypatch, beside):
    tmp_path.chmod(0o755)
    target, data = tmp_path / "target", tmp_path / "data"
    target.mkdir()
    (data / "raptor").mkdir(mode=0o700, parents=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setattr(RaptorConfig, "CODEQL_ENABLED", True)
    key, tokens, seen = data / "raptor" / "codeql-cache-mac.key", {}, {}

    class Manager:
        def get_cached_database(self, *_args, **_kwargs):
            return None

        reuse_for_run = get_cached_database

        def supports_buildless(self, _language):
            return True, ""

        def create_databases_parallel(self, _target, languages, **_options):
            def build(language, seconds):
                output = tmp_path / language
                output.mkdir()
                done = core.sandbox.run(
                    ["/bin/sh", "-c", 'sleep "$1"; cat "$2" || echo denied', "sh", seconds, str(key)],
                    target=str(output), output=str(output), block_network=True,
                    restrict_reads=True, capture_output=True, text=True)
                seen[language] = done.stdout
                tokens[language] = cache_integrity.mint(language, {"language": language})
            threads = [threading.Thread(target=build, args=(language, seconds))
                       for language, seconds in zip(languages, ("1", "3"))]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(120)
            return {}

    class Detector:
        def __init__(self, _target):
            pass

        def detect_languages_tiered(self, **_options):
            return {"cpp": 1, "python": 1}
    monkeypatch.setattr(database_manager, "DatabaseManager", Manager)
    monkeypatch.setattr(language_detector, "LanguageDetector", Detector)
    codeql_provision.load_key_for_builds(target)
    assert not mac_key._NORMAL_DENIAL_SEALED  # No tool ran for this decision.
    if beside == "a tool that times out":  # For example in the analysis of a binary.
        tool = tmp_path / "tool"
        tool.mkdir()
        with pytest.raises(subprocess.TimeoutExpired):
            core.sandbox.run(["/bin/sleep", "60"], timeout=1, target=str(tool), output=str(tool),
                             block_network=True, restrict_reads=True, capture_output=True, text=True)
    provision = codeql_provision.provision_codeql_dbs(target)
    assert provision.build_future.result(300) == []
    assert seen == {"cpp": "denied\n", "python": "denied\n"}
    assert set(tokens) == {"cpp", "python"} and all(tokens.values())
    assert not mac_key._NORMAL_DENIAL_FAILURE


@pytest.mark.fresh_process
def test_without_a_build_the_key_is_not_loaded(tmp_path, monkeypatch):
    target, data = tmp_path / "target", tmp_path / "data"
    target.mkdir()
    (data / "raptor").mkdir(mode=0o700, parents=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setattr(RaptorConfig, "CODEQL_ENABLED", True)

    class Manager:
        def get_cached_database(self, *_args, **_kwargs):
            return tmp_path / "cached"

        reuse_for_run = get_cached_database

    class Detector:
        def __init__(self, _target):
            pass

        def detect_languages_tiered(self, **_options):
            return {"cpp": 1}
    monkeypatch.setattr(database_manager, "DatabaseManager", Manager)
    monkeypatch.setattr(language_detector, "LanguageDetector", Detector)
    codeql_provision.load_key_for_builds(target)
    provision = codeql_provision.provision_codeql_dbs(target)
    assert provision.db_paths == [str(tmp_path / "cached")] and provision.build_future is None
    assert not (data / "raptor" / "codeql-cache-mac.key").exists()


@pytest.mark.fresh_process
@pytest.mark.parametrize("why", ["switched off", "needs a build nobody allowed"])
def test_no_key_for_a_build_that_will_not_happen(tmp_path, monkeypatch, why):
    target, data = tmp_path / "target", tmp_path / "data"
    target.mkdir()
    (data / "raptor").mkdir(mode=0o700, parents=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setattr(RaptorConfig, "CODEQL_ENABLED", why != "switched off")
    language = "cpp" if why == "switched off" else "swift"
    assert why == "switched off" or (language in database_manager.AUTOBUILD_LANGUAGES
                                     and language not in database_manager.BUILDLESS_MIN_VERSIONS)

    class Manager:
        def get_cached_database(self, *_args, **_kwargs):
            return None

        reuse_for_run = get_cached_database

    class Detector:
        def __init__(self, _target):
            pass

        def detect_languages_tiered(self, **_options):
            return {language: 1}
    monkeypatch.setattr(database_manager, "DatabaseManager", Manager)
    monkeypatch.setattr(language_detector, "LanguageDetector", Detector)
    codeql_provision.load_key_for_builds(target)
    assert not (data / "raptor" / "codeql-cache-mac.key").exists()
