"""Cold original-definition bootstrap and retained metadata refusal, no SDK."""
from pathlib import Path
import subprocess
import sys

import pytest


_SCRIPT = r'''
import importlib
import sys
first = sys.argv[1]
importlib.import_module(first)
orch = importlib.import_module('core.audit.orchestrator')
binary = importlib.import_module('core.audit.original_binary_input')
registry = importlib.import_module('core.audit.binary_endpoint_registry')
namespace = vars(binary)
name = 'begin_original_binary_postloop'
names = (name, 'original_binary_postloop_snapshot', 'retire_original_binary_postloop')
catalog = registry.PEERS['core.audit.original_binary_input']
assert catalog is binary._ORIGINAL_BINARY_ENDPOINT_BINDINGS
assert registry.binding_current(catalog, names) is True
profiles = registry.get_original_endpoint('core.audit.original_binary_input', name)
function = profiles[0][2]
assert function is namespace[name]
callbacks = []
def foreign(*args, **kwargs):
    callbacks.append('foreign')
    raise AssertionError('no foreign endpoint may execute')
original_code = function.__code__
try:
    assert original_code.co_freevars == foreign.__code__.co_freevars
    function.__code__ = foreign.__code__
    assert registry.binding_current(catalog, names) is False
finally:
    function.__code__ = original_code
assert registry.binding_current(catalog, names) is True
original_profiles = catalog[4][name]
try:
    namespace[name] = foreign
    forged_profile = list(profiles[0])
    forged_profile[2] = foreign
    forged_profile[3] = foreign.__code__
    forged_profile[4] = foreign.__globals__
    forged_profile[5] = foreign.__defaults__
    forged_profile[6] = foreign.__kwdefaults__
    forged_profile[7] = ()
    forged_profile[8] = foreign.__closure__
    forged_profile[9] = ()
    catalog[4][name] = (tuple(forged_profile),)
    assert registry.binding_current(catalog, names) is False
finally:
    namespace[name] = function
    catalog[4][name] = original_profiles
assert registry.binding_current(catalog, names) is True
assert callbacks == []
assert callable(orch._resolve_gate_demoted)
print('original-binary-cold-bootstrap-and-drift-denial-PASS')
'''


@pytest.mark.slow
@pytest.mark.parametrize('first',[
    'core.audit.orchestrator',
    'core.audit.primary_review_input',
    'core.audit.original_binary_input',
])
def test_original_binary_cold_import_order_preserves_definition_checks(first):
    # A clean child matters: in-process imports can hide absent bootstrap
    # ordering by leaving the original catalogue from a prior test loaded.
    root=Path(__file__).resolve().parents[3]
    result=subprocess.run([sys.executable,'-B','-c',_SCRIPT,first],cwd=root,
        capture_output=True,text=True,timeout=180)
    assert result.returncode==0,(result.stdout,result.stderr)
    assert 'original-binary-cold-bootstrap-and-drift-denial-PASS' in result.stdout


def test_original_archive_captures_declared_dataclass_storage_fields():
    from dataclasses import fields
    from core.audit import original_binary_archive as archive
    from core.audit.claims import ClaimRevision

    issuer = archive._original_archive_issue
    captured = dict(zip(issuer.__code__.co_freevars,
                        (cell.cell_contents for cell in issuer.__closure__)))
    assert captured["CClaim"] is ClaimRevision
    assert captured["CClaimNames"] == tuple(field.name for field in fields(ClaimRevision))
    assert captured["CClaimNames"] == (
        "claim_id", "revision_id", "revision", "parent_revision", "pass_id",
        "file", "function", "line_start", "_hypothesis")
