"""Inert sibling-dependency cache policy controls; run only after source binding."""

import importlib
from pathlib import Path

import pytest

from core.dataflow.finding import Finding, Step
from core.dataflow.validator import ValidatorVerdict
from packages.source_intel import adapter as adapter_module
from packages.source_intel import discovery
from packages.source_intel.analyze import SourceIntelResult
from packages.source_intel.cache import SourceIntelCache
from packages.source_intel.llm_bridge import make_source_intel_collector


class Entries(dict):
    forbidden = False
    reads = 0
    writes = 0

    def get(self, key, default=None):
        assert not self.forbidden, "bypassed entry lookup"
        self.reads += 1
        return super().get(key, default)

    def __setitem__(self, key, value):
        assert not self.forbidden, "bypassed entry store"
        self.writes += 1
        return super().__setitem__(key, value)


@pytest.fixture
def owned(tmp_path, monkeypatch):
    target = tmp_path / "project" / "src"
    target.mkdir(parents=True)
    entries = Entries()
    cache = SourceIntelCache(_entries=entries)
    raw_calls = []
    key = ("owned-identity:v1", "owned-rules")

    def raw_key(target, rules):
        raw_calls.append((target, rules))
        return key

    monkeypatch.setattr(SourceIntelCache, "_key_for", staticmethod(raw_key))
    stale = SourceIntelResult(target="owned stale", skipped_reason="owned skip")
    dict.__setitem__(entries, key, stale)
    return target, cache, entries, key, stale, raw_calls


@pytest.mark.parametrize("hops", [1, 2])
def test_existing_one_and_two_parent_selection(hops, tmp_path):
    project = tmp_path / "project"
    target = project / "src" if hops == 1 else project / "sub" / "src"
    target.mkdir(parents=True)
    include = project / "include"
    include.mkdir()
    assert discovery._select_alias_scan_roots(target) == (target, include)


def test_first_parent_priority_and_relative_spelling_are_preserved(tmp_path, monkeypatch):
    project = tmp_path / "project"
    target = project / "sub" / "src"
    target.mkdir(parents=True)
    first, second = target.parent / "include", project / "include"
    first.mkdir()
    second.mkdir()
    assert discovery._select_alias_scan_roots(target) == (target, first)
    monkeypatch.chdir(target.parent)
    assert discovery._select_alias_scan_roots(Path("src")) == (Path("src"),)


@pytest.mark.parametrize("second_exists", [False, True])
def test_unknown_metadata_keeps_selection_skip_but_forbids_cache(owned, monkeypatch, second_exists):
    target, cache, entries, key, stale, raw_calls = owned
    refused = target.parent / "include"
    second = target.parents[1] / "include"
    if second_exists:
        second.mkdir()

    class RefusedPath(type(Path())):
        def stat(self, **kwargs):
            if str(self) == str(refused):
                raise PermissionError("owned selection refusal")
            return super().stat(**kwargs)

    monkeypatch.setattr(discovery, "Path", RefusedPath)
    # Match native is_dir refusal semantics on each supported Python version.
    try:
        RefusedPath(refused).is_dir()
    except (OSError, ValueError) as error:
        with pytest.raises(type(error)):
            discovery._select_alias_scan_roots(target)
    else:
        roots = discovery._select_alias_scan_roots(target)
        assert roots == ((target, second) if second_exists else (target,))
    entries.forbidden = True
    assert cache.key_for(target) is None
    assert cache.get(target) is None
    cache.put(target, None, SourceIntelResult())
    assert raw_calls == []
    assert len(entries) == 1 and dict.__getitem__(entries, key) is stale


def test_bypass_key_apis_never_touch_preexisting_entry(owned):
    target, cache, entries, key, stale, raw_calls = owned
    (target.parent / "include").mkdir()
    entries.forbidden = True
    assert cache.key_for(target) is None
    assert cache.get_by_key(None) is None
    cache.put_by_key(None, SourceIntelResult())
    assert cache.get(target) is None
    cache.put(target, None, SourceIntelResult())
    assert raw_calls == []
    assert len(entries) == 1 and dict.__getitem__(entries, key) is stale


@pytest.mark.parametrize("consumer", ["validator", "collector"])
@pytest.mark.parametrize("case", ["sibling", "unknown", "removed", "hit", "miss", "refusal"])
def test_both_consumers_carry_bypass_and_keep_ordinary_cache(case, consumer, owned, monkeypatch):
    target, cache, entries, key, stale, raw_calls = owned
    bypass = case in {"sibling", "unknown", "removed", "refusal"}
    include = target.parent / "include"
    if bypass and case != "unknown":
        include.mkdir()
    if case == "unknown":
        class RefusedPath(type(Path())):
            def stat(self, **kwargs):
                if str(self) == str(include):
                    raise PermissionError("owned selection refusal")
                return super().stat(**kwargs)
        monkeypatch.setattr(discovery, "Path", RefusedPath)
    if case == "miss":
        dict.clear(entries)
    if bypass:
        entries.forbidden = True
        monkeypatch.setattr(cache, "get_by_key", lambda key: pytest.fail("bypassed lookup method"))
        monkeypatch.setattr(cache, "put_by_key", lambda key, result: pytest.fail("bypassed store method"))
    calls = []
    fresh = SourceIntelResult(target="owned fresh", skipped_reason="owned skip")

    def analyze(path):
        calls.append(path)
        if case == "removed":
            include.rmdir()
        if case == "refusal":
            raise RuntimeError("owned analysis refusal")
        return fresh

    analyze_module = importlib.import_module("packages.source_intel.analyze")
    monkeypatch.setattr(analyze_module, "analyze", analyze)
    monkeypatch.setattr(adapter_module, "analyze", analyze)
    step = Step(file_path=str(target / "owned.c"), line=1, column=1, snippet="", label="owned")
    finding = Finding(finding_id="owned", producer="owned", rule_id="cpp/null-dereference",
                      message="owned", source=step, sink=step, intermediate_steps=(), raw={})
    if consumer == "validator":
        validator = adapter_module.SourceIntelValidator(repo_root=target, cache=cache)
        monkeypatch.setattr(validator, "_target_for_finding", lambda finding: target)
        monkeypatch.setattr(validator, "_verdict_from_result", lambda finding, result: ValidatorVerdict.UNCERTAIN)
        assert validator.validate(finding) == ValidatorVerdict.UNCERTAIN
    else:
        collector = make_source_intel_collector(cache=cache)
        assert collector(finding, target) is None
    assert calls == ([] if case == "hit" else [target])
    if bypass:
        assert raw_calls == []
        assert dict.__getitem__(entries, key) is stale
    elif case == "hit":
        assert entries.reads == 1 and entries.writes == 0
    else:
        assert entries.reads == 1 and entries.writes == 1
        assert dict.__getitem__(entries, key) is fresh


def test_target_include_is_not_readded_and_second_parent_still_selected(tmp_path):
    target = tmp_path / "project" / "include"
    target.mkdir(parents=True)
    second = tmp_path / "include"
    second.mkdir()
    assert discovery._select_alias_scan_roots(target) == (target, second)
