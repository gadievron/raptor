"""Pattern absence must not erase a separately scoped vulnerability claim."""

from types import SimpleNamespace
from pathlib import Path

import pytest

from core.audit import sweep, knowledge_resume_normal as normal
from core.audit import orchestrator as orch
from core.audit.claim_verification import ClaimVerification
from core.audit.refutation_source import capture_source_identity
from core.audit.verification_results import ClaimRefutation, ProbeOutcome, VerificationScope, claims_refuted
from core.audit.tests.test_proto_length_checker import _TEMPLATE
from core.audit.tests.test_struct_field_checker import _SRC


CASES = [
    ('heap_copy', 'heap-copy', 'CWE-122',
     'void f(char *s) {\n char buf[64];\n memcpy(buf, s, 8);\n}\n',
     'void f(char *s) {\n char buf[8];\n memcpy(buf, s, 64);\n}\n'),
    ('integer_truncation', 'integer-truncation', 'CWE-190',
     'void f(unsigned long n) {\n unsigned short s = (unsigned short)n;\n log_len(s);\n}\n',
     'void f(uint32_t wide_len) {\n uint16_t trunc_val = (uint16_t)wide_len;\n char *buf = malloc(trunc_val);\n memcpy(buf, src, wide_len);\n}\n'),
    ('proto_length', 'proto-length', 'CWE-120',
     _TEMPLATE % 'if (len > 512) { return; }', _TEMPLATE % ''),
    ('struct_field', 'struct-field', 'CWE-120', _SRC.replace('src, 64', 'src, 4'), _SRC),
]


@pytest.mark.parametrize('family,rule,cwe,safe,vulnerable', CASES)
def test_actual_detectors_retain_positive_matches_but_no_match_is_not_a_proof(
        family, rule, cwe, safe, vulnerable):
    producer = getattr(sweep, 'run_' + family + '_sweep')
    negative = producer(file_path='case.c', function_name='f', source=safe, cwe=cwe)
    assert negative.outcome == 'inconclusive'
    assert negative.matches == [] and negative.errors == []
    assert negative.rule_id == rule
    assert negative.details['negative_evidence_scope'] == 'non-exhaustive-pattern-model'
    positive = producer(file_path='case.c', function_name='f', source=vulnerable, cwe=cwe)
    assert positive.outcome == 'confirmed'
    assert positive.matches and not positive.errors
    assert positive.rule_id == rule


@pytest.mark.parametrize('claim', [
    'The decoded protocol length can exceed the destination buffer.',
    'resolve_state may return a null pointer that is dereferenced without checking.',
])
@pytest.mark.parametrize('status', ['clean', 'suspicious', 'finding'])
def test_real_protocol_chain_and_ihv_do_not_turn_silence_into_claim_refutation(tmp_path, claim, status):
    source = (_TEMPLATE % 'if (len > 512) { return; }').replace(
        '    char *buf = malloc(len);',
        '    char *state = resolve_state();\n    *state = 1;\n    char *buf = malloc(len);')
    (tmp_path / 'case.c').write_text(source)
    out = tmp_path / 'audit'
    out.mkdir()
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=out)
    inconclusive = set()
    chain = orch._run_tool_chain([{'type': 'proto_length', 'config': {}}],
        config=config, file_path='case.c', function_name='handle', source=source,
        hypothesis=claim, line_start=1, cwe='CWE-120', inconclusive_types=inconclusive)
    assert not chain and chain.source_identity is not None
    assert inconclusive == {'proto_length'}
    assert [(item.tool, item.verdict) for item in chain.outcomes] == [('proto_length', 'inconclusive')]
    assert chain.refutation(file='case.c', function='handle', line_start=1, hypothesis=claim) is None
    hypothesis = {'mechanism': claim, 'confidence': 'medium'}
    outcome = orch.ReviewOutcome(file='case.c', function='handle', line=1,
        status=status, body='Specific unresolved premise.', hypothesis=claim,
        hypotheses=[hypothesis], review_result={'hypotheses': [hypothesis], 'cwe': 'CWE-120'})
    assert orch._retain_claim_refutation(outcome, chain, config, hypothesis=claim, phase='ihv') is False
    verification = ClaimVerification(hypothesis, refuted=False,
        binding=VerificationScope('case.c', 'handle', 1, claim, chain.source_identity))
    result = orch._aggregate_ihv_verdicts(outcome, orch.OrchestratorResult(),
        [hypothesis], [verification], config)
    assert result.status == status  # Neither a positive nor a clean is manufactured.
    assert not result.review_result.get('immediate_verified')
    assert not result.review_result.get('ihv_all_refuted')
    assert result.review_result['ihv_refuted'] == 0


@pytest.mark.parametrize('family,rule,cwe,safe,vulnerable', CASES)
@pytest.mark.parametrize('alias', [False, True])
def test_legacy_heuristic_negative_cannot_regain_authority_from_source_identity(
        tmp_path, family, rule, cwe, safe, vulnerable, alias):
    (tmp_path / 'case.c').write_text(safe)
    identity = capture_source_identity(tmp_path, 'case.c')
    assert identity is not None
    claim = 'A separate specific vulnerability premise remains unresolved.'
    probe = ProbeOutcome(family if not alias else family.replace('_', '-'),
                         'refuted', rule if not alias else family + ':' + rule)
    receipt = ClaimRefutation('case.c', 'f', 1, claim, (probe,), identity)
    assert not receipt.matches(file='case.c', function='f', line_start=1,
                               hypothesis=claim, source_identity=identity)
    outcome = orch.ReviewOutcome(file='case.c', function='f', line=1,
        status='suspicious', body='Specific unresolved concern.', hypothesis=claim)
    outcome.claim_refutations = (receipt,)
    assert not claims_refuted(outcome, [claim], source_identity=identity)


@pytest.mark.parametrize('name', ['core/audit/sweep.py', 'core/audit/verification_results.py'])
def test_core_checkpoint_fingerprint_binds_changed_negative_evidence_policy(tmp_path, name):
    assert name in normal._CORE_REQUIRED_POLICY_NAMES
    config = SimpleNamespace(_knowledge_checkpoint_policy='bc63-core-v1')
    source_root = Path(normal.__file__).parents[2]
    def read_current(root, relative, maximum):
        raw = (source_root / relative).read_bytes()
        assert len(raw) <= maximum
        return raw
    before = normal._selected_policy_material(config, tmp_path, read_current, {})
    def changed_reader(root, relative, maximum):
        raw = read_current(root, relative, maximum)
        return raw + b'\n' if relative == name else raw
    after = normal._selected_policy_material(config, tmp_path, changed_reader, {})
    assert before[0] == after[0] and before[2:] == after[2:]
    old, new = dict(before[1]), dict(after[1])
    assert [key for key in old if old[key] != new[key]] == [name]
    def missing_reader(root, relative, maximum):
        if relative == name:
            raise FileNotFoundError(relative)
        return read_current(root, relative, maximum)
    with pytest.raises(FileNotFoundError):
        normal._selected_policy_material(config, tmp_path, missing_reader, {})
