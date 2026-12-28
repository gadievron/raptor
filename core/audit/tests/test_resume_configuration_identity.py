"""Which settings may change between an interruption and its resume."""

import json
from time import monotonic

import pytest

from core.audit.knowledge_resume_normal import current_normal_checkpoint_context
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit import codeql_provision, resume
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run import resume_state_provenance as provenance


def test_only_settings_with_their_own_check_may_change(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, _ctx, bundle):
        path = config.out_dir / "audit-run-config.json"
        original, limits = json.loads(path.read_text()), bundle.client.config

        def fingerprint(**changes):
            path.write_text(json.dumps({**original, **changes}))
            return current_normal_checkpoint_context(
                runtime, config, files=[], deadline_monotonic=monotonic() + 60,
            )["configuration_fingerprint"]

        before = fingerprint()
        # What is left of the limit, the operator's new limit and the time left.
        limits.max_cost_per_scan, limits.max_seconds_per_scan = 0.05, 60
        assert fingerprint() == before
        assert fingerprint(max_cost_usd=1000.0, max_cost_usd_provenance="0" * 64) == before
        assert fingerprint(codeql_db_path="db", codeql_db_paths=["db"],
                           codeql_db_paths_provenance="0" * 64) == before
        for other in ({"review_passes": 3}, {"scope": "lib"}, {"models": ["other"]}):
            assert fingerprint(**other) != before
        limits.max_calls_per_scan = 99
        assert fingerprint() != before


def _databases(out):
    config = resume.load_run_config(out)
    return config["codeql_db_paths"], provenance.verify_codeql_dbs(config, out)


@pytest.fixture
def out(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    folder = tmp_path / "out"
    folder.mkdir()
    return folder


def test_database_paths_are_signed_for_this_run_folder(out, tmp_path):
    resume.save_run_config(out, {"version": 1})
    codeql_provision.stamp_run_config_dbs(out, ["one"])
    codeql_provision.stamp_run_config_dbs(out, ["two"])
    assert _databases(out) == (["one", "two"], True)
    config = resume.load_run_config(out)
    assert not provenance.verify_codeql_dbs(config, tmp_path)
    assert not provenance.verify_codeql_dbs({**config, "codeql_db_paths": ["planted"]}, out)
    assert not provenance.verify_codeql_dbs({**config, "codeql_db_path": "planted"}, out)


def test_a_later_database_does_not_sign_a_planted_one(out):
    resume.save_run_config(out, {"version": 1})
    codeql_provision.stamp_run_config_dbs(out, ["one"])
    resume.save_run_config(out, {**resume.load_run_config(out), "codeql_db_paths": ["planted"]})
    codeql_provision.stamp_run_config_dbs(out, ["two"])
    assert _databases(out) == (["planted", "two"], False)


def test_a_refused_signature_keeps_the_last_signed_list(out, monkeypatch):
    resume.save_run_config(out, {"version": 1})
    codeql_provision.stamp_run_config_dbs(out, ["one"])
    monkeypatch.setattr(provenance, "_load_or_create_key", lambda: None)
    codeql_provision.stamp_run_config_dbs(out, ["two"])
    monkeypatch.undo()
    monkeypatch.setenv("XDG_DATA_HOME", str(out.parent / "data"))
    assert _databases(out) == (["one"], True)
