"""Read-only operational probe: actual isolated/batch native rule behavior."""
import hashlib
import json
from dataclasses import asdict
from pathlib import Path

import pytest
from packages.coccinelle import runner
from packages.coccinelle.tests.test_batch_id_collisions import rule_file


@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.skipif(not runner.is_available(), reason='spatch not installed')
@pytest.mark.parametrize('collision', ['none', 'semantic', 'script'])
def test_actual_native_rule_namespace_probe(tmp_path, monkeypatch, collision):
    assert runner.is_available(), 'selected probe requires actual installed spatch'
    target = tmp_path / 'target.c'
    target.write_text('void f(void *p) {\n    free(p);\n}\n')
    rules = [rule_file(tmp_path, name, name + '_alias') for name in ['first', 'second']]
    for path in rules:
        text = path.read_text()
        if collision == 'semantic':
            text = text.replace('@' + path.stem + '@', '@shared@').replace(
                'p << ' + path.stem + '.p;', 'p << shared.p;')
        elif collision == 'script':
            text = text.replace('@script:python@',
                                '@script:python report depends on ' + path.stem + '@')
        path.write_text(text)
    baseline = {p.stem: runner.run_rule(target, p, no_includes=True,
                                      allow_scripting=True) for p in rules}
    observations = []
    original = runner._sandboxed_run
    def observe(cmd, **kwargs):
        # Preserve the original invocation-specific filesystem confinement,
        # network block, resource limits and all actual native arguments.
        assert kwargs.get('target') == str(tmp_path)
        assert kwargs.get('output')
        result = original(cmd, **kwargs)
        rule = Path(cmd[cmd.index('--sp-file') + 1])
        observations.append(dict(returncode=result.returncode,
            rule_sha256=hashlib.sha256(rule.read_bytes()).hexdigest(),
            stderr=(result.stderr or '')[:65536],
            stdout=(result.stdout or '')[:65536],
            target=kwargs['target'], output=kwargs['output']))
        return result
    monkeypatch.setattr(runner, '_sandboxed_run', observe)
    actual = runner.run_rules_batched(target, rules, no_includes=True, allow_scripting=True)
    report = dict(collision=collision, observations=observations,
                  baseline={k: asdict(v) for k, v in baseline.items()},
                  actual={k: asdict(v) for k, v in actual.items()})
    (tmp_path / 'native-result.json').write_text(
        json.dumps(report, indent=2) + '\n')
    assert len(observations) == (1 if collision == 'none' else 2)
    assert all(r['returncode'] == 0 for r in observations)
    assert all('rule name: parse error' not in r['stderr'] for r in observations)
    for name in ['first', 'second']:
        assert baseline[name].ok and actual[name].ok
        assert len(baseline[name].matches) == len(actual[name].matches) == 1
        before, after = asdict(baseline[name]), asdict(actual[name])
        before.pop('elapsed_ms'); after.pop('elapsed_ms')
        assert before == after


@pytest.mark.parametrize('text,names', [
    ('@named depends on other exists@\n@@\n', {'named'}),
    ('@script:python report depends on named@\n@@\n', {'report'}),
    ('@script:python depends on named@\n@@\n', set()),
    ('/*\n@phantom@\n*/\n@real@\n@@\n', {'real'}),
    ('const char *s="@phantom@";\n@real@\n@@\n', {'real'}),
])
def test_explicit_namespace_preflight_uses_masked_lexical_headers(text, names):
    view, ambiguous = runner._lexical_scan(text)
    assert not ambiguous
    assert runner._named_rule_headers(view) == names


@pytest.mark.timeout(5)
@pytest.mark.parametrize('prefix', ['@', '@script:python '])
def test_unterminated_long_header_name_has_bounded_work(prefix):
    # Identifier and remaining header text must not admit quadratic splits.
    assert runner._named_rule_headers(prefix + 'a' * 250_000) == set()
