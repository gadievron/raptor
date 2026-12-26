"""Contract tests for core.env.spec + core.env.store."""

from __future__ import annotations

from pathlib import Path

import json
import logging

import pytest

from core.env.spec import (
    SPEC_VERSION,
    BuildSpec,
    EnvironmentSpec,
    NetworkPolicy,
    RunSpec,
    SourceSpec,
    ToolchainSpec,
)
from core.env.store import (
    list_recorded_specs,
    RUN_SPEC_FILENAME,
    SpecStore,
    _load_run_spec,
    save_run_spec,
)


from core.testing.logging_state import owned_log_handler

def _spec(name: str = "redis-7.0") -> EnvironmentSpec:
    return EnvironmentSpec(
        name=name,
        version="7.0.11",
        cve_id="CVE-2023-0001",
        source=SourceSpec(kind="image",
                          image_ref="redis@sha256:" + "a" * 64),
        build=BuildSpec(command="make -j4",
                        toolchain=ToolchainSpec(cc="gcc-12",
                                                cflags=("-O2", "-g"),
                                                debug=True)),
        run=RunSpec(surface="tcp", port=6379,
                    env=(("REDIS_ARGS", "--save ''"),)),
        network=NetworkPolicy(egress_hosts=("registry.example",)),
        verify_plan=[{"type": "tcp_probe_check", "send_text": "PING\r\n",
                      "expected_response_contains": "PONG"}],
        markers={"banner": "Redis"},
        notes="pre-patch build",
    )


def test_roundtrip_through_json() -> None:
    spec = _spec()
    again = EnvironmentSpec.from_json(spec.to_json())
    assert again == spec
    assert again.spec_version == SPEC_VERSION
    assert again.build.toolchain is not None
    assert again.build.toolchain.cflags == ("-O2", "-g")
    assert again.run.env_dict() == {"REDIS_ARGS": "--save ''"}


def test_env_serializes_as_dict_on_disk() -> None:
    d = _spec().to_dict()
    assert d["run"]["env"] == {"REDIS_ARGS": "--save ''"}


def test_from_dict_tolerates_unknown_keys() -> None:
    d = _spec().to_dict()
    d["future_field"] = {"x": 1}
    d["source"]["future_sub"] = True
    spec = EnvironmentSpec.from_dict(d)
    assert spec.name == "redis-7.0"


def test_name_required() -> None:
    with pytest.raises(ValueError):
        EnvironmentSpec.from_dict({"version": "1"})


def test_run_spec_roundtrip_on_disk(tmp_path) -> None:
    spec = _spec()
    path = save_run_spec(spec, tmp_path)
    assert path.name == RUN_SPEC_FILENAME
    assert json.loads(path.read_text())["name"] == "redis-7.0"
    assert _load_run_spec(tmp_path) == spec
    assert _load_run_spec(tmp_path / "empty") is None


def test_library_store_slugs_and_lists(tmp_path) -> None:
    store = SpecStore(tmp_path / "env-specs")
    assert store.names() == []
    store.save(_spec("Redis 7.0 (pre-patch)"))
    store.save(_spec("nginx-1.25"))
    assert store.names() == ["nginx-1.25", "redis-7.0-pre-patch"]
    loaded = store.load("Redis 7.0 (pre-patch)")
    assert loaded is not None and loaded.version == "7.0.11"
    assert store.load("absent") is None


def test_slug_rejects_empty_and_traversal_shapes(tmp_path) -> None:
    store = SpecStore(tmp_path)
    with pytest.raises(ValueError):
        store.path_for("///")
    # Traversal characters collapse into safe dashes inside one dir.
    p = store.path_for("../../etc/passwd")
    assert p.parent == tmp_path
    assert ".." not in p.name


def test_network_policy_mode_round_trips_and_defaults_isolated() -> None:
    """mode is additive: old specs (no field) deserialize to the
    fail-closed default; explicit values survive the round trip."""
    assert NetworkPolicy().mode == "isolated"
    assert NetworkPolicy.from_dict({}).mode == "isolated"
    spec = EnvironmentSpec(
        name="x", network=NetworkPolicy(mode="unrestricted"))
    reloaded = EnvironmentSpec.from_json(spec.to_json())
    assert reloaded.network.mode == "unrestricted"


def test_run_env_accepts_compose_style_kv_strings() -> None:
    """The natural compose/docker spelling (env: ["K=V"]) must build a
    working spec: tuple("K=V") char-splits, which used to construct a
    spec that only crashed later at provision time (env_dict)."""
    rs = RunSpec.from_dict({"env": ["FOO=bar", "EMPTY=", "EQ=a=b"]})
    assert rs.env_dict() == {"FOO": "bar", "EMPTY": "", "EQ": "a=b"}


def test_run_env_pair_lists_unchanged() -> None:
    rs = RunSpec.from_dict({"env": [["K", "V"], ("K2", "V2")]})
    assert rs.env == (("K", "V"), ("K2", "V2"))
    assert rs.env_dict() == {"K": "V", "K2": "V2"}


def test_run_env_malformed_entries_fail_loudly_at_parse() -> None:
    for bad in (["NOVALUE"],       # pass-through spelling: unsupported
                ["=v"],            # empty key
                [["K", "V", "X"]],  # not a pair
                [42]):             # not a pair or string
        with pytest.raises(ValueError, match="env entry"):
            RunSpec.from_dict({"env": bad})


class _RecordingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def _with_store_warnings(fn):
    import logging
    logger = logging.getLogger("core.env.store")
    handler = _RecordingHandler()
    with owned_log_handler(logger, handler):
        fn()
    return [r.getMessage() for r in handler.records
            if r.levelno >= logging.WARNING]


def test_slug_collision_overwrite_warns(tmp_path) -> None:
    """Distinct names sharing a slug ("Foo Bar" vs "foo-bar") used to
    overwrite silently; the second save must say what it clobbers."""
    store = SpecStore(tmp_path)
    store.save(_spec("Foo Bar"))
    msgs = _with_store_warnings(lambda: store.save(_spec("foo-bar")))
    assert any("overwrites existing spec" in m for m in msgs), msgs


def test_same_name_resave_stays_quiet(tmp_path) -> None:
    store = SpecStore(tmp_path)
    store.save(_spec("foo-bar"))
    msgs = _with_store_warnings(lambda: store.save(_spec("foo-bar")))
    assert not msgs


def _verified_spec(cve_id: str = "CVE-2023-0001",
                   name: str | None = None) -> EnvironmentSpec:
    return EnvironmentSpec(
        name=name or f"{cve_id}-replay",
        cve_id=cve_id,
        version="7.0.11",
        source=SourceSpec(kind="image",
                          image_ref="redis@sha256:" + "a" * 64),
        markers={"origin": {"tool": "cve-env", "verified": True}},
    )


class TestListRecordedSpecs:
    """list_recorded_specs: the /validate + /fuzz advisory enumerator."""

    def test_own_dir_and_verified_sibling_listed(self, tmp_path) -> None:
        own = tmp_path / "validate_run"
        own.mkdir()
        sibling = tmp_path / "cve_env_run"
        sibling.mkdir()
        save_run_spec(_verified_spec(), sibling)

        specs = list_recorded_specs(own)
        assert len(specs) == 1
        assert specs[0]["cve_id"] == "CVE-2023-0001"
        assert specs[0]["name"] == "CVE-2023-0001-replay"
        assert specs[0]["version"] == "7.0.11"
        assert specs[0]["source_run"] == str(sibling)
        assert Path(specs[0]["spec_path"]).is_file()

    def test_unverified_spec_ignored(self, tmp_path) -> None:
        own = tmp_path / "validate_run"
        own.mkdir()
        sibling = tmp_path / "manual_run"
        sibling.mkdir()
        # No origin.verified marker — operator-authored library copy.
        save_run_spec(_spec(), sibling)
        assert list_recorded_specs(own) == []

    def test_broken_spec_file_skipped(self, tmp_path) -> None:
        own = tmp_path / "validate_run"
        own.mkdir()
        sibling = tmp_path / "broken_run"
        sibling.mkdir()
        (sibling / RUN_SPEC_FILENAME).write_text("{not json")
        good = tmp_path / "good_run"
        good.mkdir()
        save_run_spec(_verified_spec("CVE-2024-0002"), good)
        specs = list_recorded_specs(own)
        assert [s["cve_id"] for s in specs] == ["CVE-2024-0002"]

    def test_duplicate_cve_listed_once(self, tmp_path) -> None:
        own = tmp_path / "validate_run"
        own.mkdir()
        for run in ("run_a", "run_b"):
            d = tmp_path / run
            d.mkdir()
            save_run_spec(_verified_spec(), d)
        specs = list_recorded_specs(own)
        assert len(specs) == 1
