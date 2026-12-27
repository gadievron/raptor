"""Prep-policy controls stop before any actual checker or backend dispatch."""

from pathlib import Path

import pytest

from core.audit import orchestrator as orch
from core.audit.condition_smt import DomainVocabulary
from core.audit.verification_results import ToolChainResult


class _Config(orch.OrchestratorConfig):
    """Minimal existing dispatch stand-in; no run or prepared claim is opened."""

    def __init__(self, path: Path) -> None:
        self.target_path = path
        self.out_dir = path
        self.inventory = None


class _LoaderReached(BaseException):
    pass


def _stop_loader(monkeypatch: pytest.MonkeyPatch) -> _LoaderReached:
    failure = _LoaderReached("original vocabulary load boundary")

    def stop(_config: orch.OrchestratorConfig) -> None:
        raise failure

    monkeypatch.setattr(orch, "_load_domain_model", stop)
    return failure


def _dispatch(config: orch.OrchestratorConfig, chain: list[dict[str, object]],
              *, vocabulary: DomainVocabulary | None = None,
              skipped: set[str] | None = None) -> ToolChainResult:
    return orch._run_tool_chain(
        chain, config=config, file_path="no-source.py", function_name="entry",
        source=None, hypothesis="no query requested", domain_vocab=vocabulary,
        skipped_types=skipped,
    )


@pytest.mark.parametrize("mode", ["empty", "absent_joern", "unknown"])
def test_plain_nonconsumer_chain_does_not_read_project_vocabulary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    _stop_loader(monkeypatch)
    chain: list[dict[str, object]] = []
    if mode == "absent_joern":
        chain = [{"type": "joern_flow", "config": {}}]
    elif mode == "unknown":
        chain = [{"type": "unknown_test_channel", "config": {}}]
    assert _dispatch(_Config(tmp_path), chain) == []


@pytest.mark.parametrize("consumer", ["ptr_lifecycle", "lock_region", "coccinelle"])
def test_vocabulary_consumer_keeps_original_load_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, consumer: str,
) -> None:
    failure = _stop_loader(monkeypatch)
    with pytest.raises(_LoaderReached) as caught:
        _dispatch(_Config(tmp_path), [{"type": consumer, "config": {}}])
    assert caught.value is failure


def test_later_consumer_keeps_snapshot_before_first_chain_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    failure = _stop_loader(monkeypatch)
    skipped: set[str] = set()
    with pytest.raises(_LoaderReached) as caught:
        _dispatch(_Config(tmp_path), [
            {"type": "joern_flow", "config": {}},
            {"type": "coccinelle", "config": {}},
        ], skipped=skipped)
    assert caught.value is failure
    assert skipped == set()


def test_supplied_vocabulary_keeps_original_no_load_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stop_loader(monkeypatch)
    assert _dispatch(_Config(tmp_path), [], vocabulary=DomainVocabulary()) == []


class _Step(dict[str, object]):
    pass


class _Tool(str):
    pass


class _Options(dict[str, object]):
    pass


@pytest.mark.parametrize("mode", [
    "step_subclass", "type_subclass", "options_subclass", "missing_type", "missing_config",
])
def test_noncanonical_steps_keep_original_loader_error_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    failure = _stop_loader(monkeypatch)
    chain: list[dict[str, object]] = [{"type": "joern_flow", "config": {}}]
    if mode == "step_subclass":
        chain = [_Step(type="joern_flow", config={})]
    elif mode == "type_subclass":
        chain = [{"type": _Tool("joern_flow"), "config": {}}]
    elif mode == "options_subclass":
        chain = [{"type": "joern_flow", "config": _Options()}]
    elif mode == "missing_type":
        chain = [{"config": {}}]
    elif mode == "missing_config":
        chain = [{"type": "joern_flow"}]
    with pytest.raises(_LoaderReached) as caught:
        _dispatch(_Config(tmp_path), chain)
    assert caught.value is failure


class _LookupKey(str):
    def __hash__(self) -> int:
        return str.__hash__(self)

    def __eq__(self, _other: object) -> bool:
        raise RuntimeError("nonstandard key lookup preceded the original loader")


@pytest.mark.parametrize("mode", ["step_key", "config_key"])
def test_nonstandard_dictionary_keys_preserve_loader_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    failure = _stop_loader(monkeypatch)
    chain: list[dict[str, object]]
    if mode == "step_key":
        chain = [{_LookupKey("type"): "joern_flow", "config": {}}]
    else:
        options: dict[str, object] = {_LookupKey("sinks"): []}
        chain = [{"type": "joern_flow", "config": options}]
    with pytest.raises(_LoaderReached) as caught:
        _dispatch(_Config(tmp_path), chain)
    assert caught.value is failure
