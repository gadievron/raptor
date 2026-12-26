"""Old Go helpers must preserve current receiver provenance on recomposition."""

from core.analysis.taint_multi_lang import _extract_go_summaries
from core.evidence import EvidenceTier


_PREFIX = (
    'package fixture\nimport "os/exec"\nvar _ = exec.Command\n'
    'type Runner struct{}\n'
    'func (r Runner) Command(value string, rest ...string) {}\n'
)


def _summary(declaration):
    summary = _extract_go_summaries(_PREFIX + declaration, "foundation.go").get("Run")
    assert summary is not None
    assert summary.evidence_tier is EvidenceTier.HEURISTIC
    assert all(r.evidence_tier is EvidenceTier.HEURISTIC for r in summary.taint_rules)
    return summary


def test_returning_receiver_cannot_borrow_external_package_alias_identity():
    summary = _summary(
        'func (exec Runner) Run(raw string) string { '
        'copy := raw; exec.Command(copy); return copy }'
    )
    assert "exec.Command" in summary.callees
    assert not any(r.sink_call == "exec.Command" for r in summary.taint_rules)


def test_branch_recursion_keeps_returning_receiver_binding():
    summary = _summary(
        'func (exec Runner) Run(raw string, flag bool) (out string) { '
        'if flag { out = raw }; exec.Command(out); return }'
    )
    assert "exec.Command" in summary.callees
    assert not any(r.sink_call == "exec.Command" for r in summary.taint_rules)


def test_real_package_copy_call_in_returning_method_keeps_old_origin():
    summary = _summary(
        'func (worker Runner) Run(raw string) string { '
        'copy := raw; exec.Command(copy); return copy }'
    )
    assert {(r.source_param, r.source_index, r.sink_call, r.sink_arg_index)
            for r in summary.taint_rules} == {("raw", 0, "exec.Command", 0)}
