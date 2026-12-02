"""CLI selection cannot repeat a corpus measurement; driver work is fenced."""
import pytest

from core.analysis import binary_oracle_precision as precision
from core.inventory import binary_oracle_corpora as corpora
from core.sandbox import cli


@pytest.mark.parametrize("names, expected", [
    (["synthetic", "synthetic"], ["synthetic"]),
    (["zlib", "synthetic", "zlib"], ["zlib", "synthetic"]),
    ([], ["synthetic"]),
    (["unknown-owned-corpus"], None),
])
def test_unique_corpus_selection_preserves_order_and_policy(monkeypatch, tmp_path, names, expected):
    calls = []
    written = []
    profiles = []
    state_keys = ("_cli_sandbox_profile", "_cli_sandbox_disabled", "_cli_sandbox_disable_consent")
    before = tuple(getattr(cli.state, key) for key in state_keys)

    def forbidden(*args, **kwargs):
        pytest.fail("corpus preparation/classification must remain fenced")

    for driver in corpora.REGISTRY.values():
        monkeypatch.setattr(type(driver), "prepare", forbidden)
    monkeypatch.setattr(precision, "classify_binary_evidence", forbidden)
    monkeypatch.setattr(cli, "set_cli_profile", profiles.append)

    def measure(driver, work_dir):
        calls.append(driver.name)
        return precision.CorpusReport(driver.name, driver.mode, n_functions=1)

    def write(reports, out_dir):
        written.extend(reports)
        return tmp_path / "report.json"

    monkeypatch.setattr(precision, "run_corpus", measure)
    monkeypatch.setattr(precision, "write_report", write)
    argv = ["--out", str(tmp_path)]
    for name in names:
        argv.extend(["--corpus", name])
    assert precision.main(argv) == (2 if expected is None else 0)
    assert calls == (expected or [])
    assert len(written) == len(expected or [])
    assert profiles == ["strict"]
    assert tuple(getattr(cli.state, key) for key in state_keys) == before
