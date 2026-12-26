"""Source-declared Go functions may shadow builtin spellings."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import taint_multi_lang as original
from core.evidence import EvidenceTier

_PINS = ("ANALYSIS_GO_BUILTIN_ROOT", "ANALYSIS_GO_BUILTIN_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(original.__file__).resolve()
    assert actual == root / "core/analysis/taint_multi_lang.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial Go builtin-callee pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_module():
    _origin()


def _observe(source):
    direct = original._extract_go_summaries(source, "builtin.go")
    dispatched = original.extract_summaries_for_file(source, "builtin.go")
    records = original._extract_go_functions(original._go_code_only(source))
    encoded = {name: summary.to_dict() for name, summary in direct.items()}
    other = {name: summary.to_dict() for name, summary in dispatched.items()}
    return direct, records, encoded, other


def _decl(name="make"):
    return f"func {name}(command string) {{ exec.Command(command) }}\n"


def _unit(declarations):
    return 'package owned\nimport "os/exec"\n' + declarations


@pytest.mark.parametrize("name", ["make", "len", "cap", "append", "copy", "delete", "close", "new"], ids=["make", "len", "cap", "append", "copy", "delete", "close", "new"])
def test_source_declared_builtin_spelling_is_a_real_callee(name):
    source = _unit(_decl(name) + f"func run(input string) {{ {name}(input) }}\n")
    direct, records, encoded, other = _observe(source)
    assert [r[:2] for r in records] == [(name, ["command"]), ("run", ["input"])]
    assert set(direct) == {name, "run"}
    assert direct["run"].callees == [name]
    assert direct["run"].taint_rules == []  # No invented interprocedural rule.
    assert direct["run"].evidence_tier is EvidenceTier.HEURISTIC
    assert {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in direct[name].taint_rules} == {("command", 0, "exec.Command", 0)}
    assert encoded == other


def test_forward_declared_function_uses_same_file_facts():
    source = _unit('func run(input string) { make(input) }\n' + _decl())
    direct, records, encoded, other = _observe(source)
    assert [r[0] for r in records] == ["run", "make"]
    assert direct["run"].callees == ["make"]
    assert encoded == other


@pytest.mark.parametrize("suffix", [
    'func run(input string, make func(string)) { make(input) }\n',
    'func run(input string) { make := func(value string) {}; make(input) }\n',
    'type Config struct{ make func(string) }\nfunc run(input string) { make(input) }\n',
    'type Worker interface{ make(string) }\nfunc run(input string) { make(input) }\n',
    'var saved = make\nfunc run(input string) { make(input) }\n',
    'type A struct{}\nfunc (a A) make(command string) { exec.Command(command) }\nfunc run(input string) { make(input) }\n',
], ids=["formal-shadow", "local-shadow", "field-role", "interface-role", "value-alias", "method-role"])
def test_unproved_roles_do_not_borrow_ordinary_declaration(suffix):
    direct, records, encoded, other = _observe(_unit(_decl() + suffix))
    assert records
    caller = direct.get("run")
    assert caller is None or "make" not in caller.callees
    assert encoded == other


def test_method_only_does_not_vouch_for_builtin_make():
    source = _unit('type A struct{}\nfunc (a A) make(command string) { exec.Command(command) }\n'
                   'func run(input string) { _ = make([]string, 1) }\n')
    direct, records, encoded, other = _observe(source)
    assert [r[0] for r in records] == ["make", "run"]
    assert "run" not in direct
    assert encoded == other


def test_qualified_field_call_keeps_original_spelling_without_bare_promotion():
    source = _unit(_decl() + 'type Config struct{ make func(string) }\n'
                   'func run(input string, worker Config) { worker.make(input) }\n')
    direct, records, encoded, other = _observe(source)
    assert records
    assert direct["run"].callees == ["worker.make"]
    assert encoded == other


def test_unknown_import_context_retains_stoplist():
    source = ('package owned\nimport "os/exec"\nimport "fmt"\nvar _ = fmt.Println\n'
              + _decl() + 'func run(input string) { make(input) }\n')
    direct, records, encoded, other = _observe(source)
    assert records and "make" in direct
    assert "run" not in direct
    assert encoded == other


def test_unrelated_builtin_calls_keep_default_legacy_behavior():
    source = 'package owned\nfunc run(input []string) { _ = len(input) }\n'
    direct, records, encoded, other = _observe(source)
    legacy = original._extract_callees_go("make(input); len(input)")
    assert [r[0] for r in records] == ["run"]
    assert direct == {} and legacy == []
    assert encoded == other


def test_new_proof_file_cap_preserves_legacy_unknown():
    source = _unit('//' + 'x' * 65536 + '\n' + _decl()
                   + 'func run(input string) { make(input) }\n')
    direct, records, encoded, other = _observe(source)
    assert records and "make" in direct
    assert "run" not in direct
    assert encoded == other


def test_ordinary_environment_needs_no_optional_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")], ids=["root-only", "sha-only", "empty-root", "empty-sha"])
def test_partial_optional_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial Go builtin-callee"):
        _origin()


def test_complete_actual_pins_are_accepted(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest())
    _origin()


def test_complete_wrong_sha_refuses(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
