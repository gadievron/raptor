"""Semgrep packs run side by side; the reports must not show who was first."""

import importlib.util
import itertools
import json
import threading
from pathlib import Path

from core.config import RaptorConfig
from core.reporting.adapters import context_from_sarif
from core.sarif.parser import merge_sarif

_spec = importlib.util.spec_from_file_location(
    "static_analysis_scanner_pack_order", Path(__file__).parent.parent / "scanner.py")
_scanner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_scanner)


def test_finishing_order_does_not_change_the_reports(tmp_path, monkeypatch):
    """Same packs, every finishing order: same paths, duplicate and numbers."""
    def result(message, line):
        return {'ruleId': 'r', 'message': {'text': message}, 'locations': [
            {'physicalLocation': {'artifactLocation': {'uri': 'a.c'},
                                  'region': {'startLine': line, 'startColumn': 1}}}]}

    names = ['one', 'two', 'three']
    monkeypatch.setattr(RaptorConfig, 'MAX_SEMGREP_WORKERS', len(names))
    outcomes = []
    for turn, order in enumerate(itertools.permutations(names)):
        out = tmp_path / str(turn)
        done = {name: threading.Event() for name in names}

        def worker(name, *_args, out=out, done=done, order=order, **_kwargs):
            before = order.index(name) - 1
            if before >= 0:
                assert done[order[before]].wait(timeout=30)
            report = out / f'semgrep_{name}.sarif'
            # Line 5 is reported by every pack, each with its own message.
            report.write_text(json.dumps({'version': '2.1.0', 'runs': [{
                'tool': {'driver': {'name': 'Semgrep'}},
                'results': [result(f'from {name}', 5),
                            result('own', 10 + names.index(name))]}]}))
            return str(report), name == 'two'

        collected = []

        def progress(_text, done=done, order=order, collected=collected):
            # Lets the next pack finish only after this one was collected.
            done[order[len(collected)]].set()
            collected.append(None)

        monkeypatch.setattr(_scanner, 'run_single_semgrep', worker)
        paths, failed = _scanner.semgrep_scan_parallel(
            tmp_path, [], out, timeout=10, progress_callback=progress,
            baseline_packs=[(name, f'{name}.yaml') for name in names])
        merged = merge_sarif(paths)
        combined = tmp_path / 'combined.sarif'
        combined.write_text(json.dumps(merged))
        outcomes.append(([Path(p).name for p in paths], failed, merged,
                         context_from_sarif([combined], run_id='run').findings))
    assert all(outcome == outcomes[0] for outcome in outcomes)
    paths, failed, _merged, findings = outcomes[0]
    assert paths == [f'semgrep_{name}.sarif' for name in names]
    assert failed == ['one', 'three']
    assert [(f['line'], f['message']) for f in findings] == [
        (5, 'from three'), (10, 'own'), (11, 'own'), (12, 'own')]
