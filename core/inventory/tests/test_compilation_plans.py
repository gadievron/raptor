"""Captured compiler context remains data, including adversarial rows."""
from dataclasses import FrozenInstanceError

import pytest

from core.inventory.compilation_plans import CompilationLimits, plan_compilation_database
from core.json import dumps_canonical


def _database(*arguments):
    return dumps_canonical([{"directory": "/repo", "file": "unit.c", "arguments": list(args)} for args in arguments])


def test_conflicting_variants_are_preserved():
    result = plan_compilation_database(_database(
        ("cc", "-DVALUE=1", "-Ione", "-Itwo", "-c", "unit.c"),
        ("cc", "-U", "VALUE", "-DVALUE=2", "-Itwo", "-Ione", "-c", "unit.c"),
    ), source_root="/repo")
    first, second = result.plans
    assert first.status == second.status == "admitted-data"
    assert first.macro_config().defined == {"VALUE": "1"}
    assert second.macro_config().defined == {"VALUE": "2"}
    assert first.configuration_id != second.configuration_id
    assert first.context[1:] == (("-I", "/repo/one"), ("-I", "/repo/two"))
    view = first.macro_config()
    view.defined.clear()
    assert first.macro_config().defined == {"VALUE": "1"}
    with pytest.raises(FrozenInstanceError):
        first.source = "changed"


@pytest.mark.parametrize("tokens,issue", [
    (("cc", "@opts", "unit.c"), "forbidden-driver-control"),
    (("cc", "-fplugin=evil", "unit.c"), "forbidden-driver-control"),
    (("ccache", "clang", "unit.c"), "unexpected-positional-input-or-wrapper"),
    (("cc", "-I../../outside", "unit.c"), "outside-trust-scope"),
    (("cc", "-D", "1INVALID", "unit.c"), "unsupported-macro"),
    (("cc", "-D", "unit.c", "&&", "evil"), "unsupported-macro"),
    (("cc", "-include", "/etc/passwd", "unit.c"), "outside-trust-scope"),
    (("cc", "-x"), "missing-option-operand"),
    (("cc", "-I=include", "unit.c"), "unsupported-sysroot-relative-path"),
])
def test_refuses_untrusted_driver_controls(tokens, issue):
    plan = plan_compilation_database(_database(tokens), source_root="/repo").plans[0]
    assert plan.status == "refused"
    assert issue in plan.issues
    assert not plan.execution_allowed
    assert not plan.persistent_cache_allowed


def test_partial_context_and_external_header_scope_are_explicit():
    plan = plan_compilation_database(_database((
        "/untrusted/compiler", "-isystem", "/sdk/include", "-std=c11", "--target=arm", "--sysroot=/sdk", "-O2", "-c", "unit.c", "-o", "unit.o",
    )), source_root="/repo", trusted_header_roots=("/sdk",)).plans[0]
    assert plan.status == "partial"
    assert plan.context == (("-isystem", "/sdk/include"), ("-std", "c11"), ("--target", "arm"), ("--sysroot", "/sdk"))
    assert plan.issues == ("unsupported-option:-O2", "output-destination-not-admitted")
    assert plan.tool_identity is None
    assert plan.path_verification == "lexical-only"
    assert plan.dependency_closure == "unknown"
    assert not plan.execution_allowed and not plan.persistent_cache_allowed


def test_budget_and_malformed_rows_are_never_silent():
    captured = dumps_canonical([None, {"directory": "/repo", "file": "x", "arguments": ["cc", 3]}, {}])
    result = plan_compilation_database(captured, source_root="/repo", limits=CompilationLimits(max_entries=2))
    assert len(result.plans) == 2
    assert all(p.status == "refused" for p in result.plans)
    assert result.omitted_entries == 1
    assert result.issues == ("entry-budget-exceeded",)
    assert plan_compilation_database(captured, source_root="/repo", limits=CompilationLimits(max_bytes=1)).issues
    assert plan_compilation_database("[", source_root="/repo").issues


def test_command_is_tokenised_without_shell_or_fallback():
    captured = dumps_canonical([
        {"directory": "/repo", "file": "unit.c", "command": "cc '-DNAME=hello world' -c unit.c"},
        {"directory": "/repo", "file": "unit.c", "command": "cc 'unterminated"},
        {"directory": "/repo", "file": "unit.c", "command": "cc unit.c && touch /tmp/sentinel"},
    ])
    plans = plan_compilation_database(captured, source_root="/repo").plans
    assert plans[0].macro_config().defined == {"NAME": "hello world"}
    assert [p.status for p in plans] == ["admitted-data", "refused", "refused"]


def test_identity_tracks_order_and_honest_snapshot_pins():
    raw = _database(("cc", "-DX=1", "-UX", "-DX=", "unit.c"))
    plan = plan_compilation_database(raw, source_root="/repo").plans[0]
    assert plan.macro_config().defined == {"X": ""}
    assert plan.configuration_id == plan_compilation_database(raw, source_root="/repo").plans[0].configuration_id
    pinned = plan_compilation_database(raw, source_root="/repo", source_snapshot_id="sha256:source", tool_identity="sha256:tool").plans[0]
    assert pinned.configuration_id != plan.configuration_id
    assert not pinned.persistent_cache_allowed
