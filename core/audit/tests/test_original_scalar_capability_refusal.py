"""Pure extracted guard controls; no project imports, G issuance or SDK."""
import ast
from pathlib import Path
from threading import RLock
from types import FunctionType, SimpleNamespace
import unittest

SOURCE = Path(__file__).resolve().parents[1]
REASON = 'original_scalar_reference_continuation_unavailable'


def controller_try():
    tree = ast.parse((SOURCE / 'orchestrator.py').read_text())
    matches = [node for node in ast.walk(tree) if isinstance(node, ast.Try)
               and any(isinstance(handler.type, ast.Name) and handler.type.id == 'ValueError'
                       for handler in node.handlers)
               and any(isinstance(child, ast.Constant) and child.value == REASON
                       for child in ast.walk(node))]
    assert len(matches) == 1
    fn = ast.FunctionDef(name='control', args=ast.arguments(posonlyargs=[], args=[],
        kwonlyargs=[], kw_defaults=[], defaults=[]), body=[matches[0]], decorator_list=[])
    return compile(ast.fix_missing_locations(ast.Module(body=[fn], type_ignores=[])), '<guard-control>', 'exec')


class CapabilityControls(unittest.TestCase):
    def test_exact_refusal_only(self):
        # Compile the current producer guard once for this invocation; each
        # subtest still execs a fresh function in its own newly built globals.
        compiled_control = controller_try()
        for case in ('exact', 'exact-external', 'exact-empty', 'exact-width', 'supported', 'wrong-reason', 'wrong-type', 'foreign-arg',
                     'foreign-frame', 'foreign-function', 'missing-ACK', 'duplicate-prior', 'changed-result'):
            with self.subTest(case=case):
                calls = []
                equality_calls = []
                class Foreign:
                    def __eq__(self, other):
                        equality_calls.append(other)
                        raise AssertionError('foreign equality invoked')
                class Different(ValueError):
                    pass
                reason = {'exact-external': 'original_scalar_external_continuation_unavailable',
                          'exact-empty': 'original_scalar_empty_continuation_unavailable',
                          'exact-width': 'original_scalar_width_continuation_unavailable'}.get(case, REASON)
                error = (ValueError('other') if case == 'wrong-reason' else
                         Different(REASON) if case == 'wrong-type' else
                         ValueError(Foreign()) if case == 'foreign-arg' else ValueError(reason))
                marker = object()
                def wrong_frame():
                    raise error
                def original(*args):
                    calls.append('prepare')
                    if case == 'supported':
                        return marker
                    if case == 'foreign-frame':
                        wrong_frame()
                    raise error
                binding = (original, original.__code__, original.__globals__,
                           original.__defaults__, original.__kwdefaults__, original.__closure__)
                def foreign(*args):
                    raise error
                prior = object()
                def ack(value):
                    calls.append('ACK')
                    return None if case == 'missing-ACK' else marker
                result = SimpleNamespace(_lock=RLock(), processing_limitations=[])
                scalar = {}
                refusals = {}
                ns = dict(prepare_original_scalar=foreign if case == 'foreign-function' else original,
                          scalar_prepare_binding=binding, _CalleeFunctionType=FunctionType,
                          idx=0, caller_prepare_refusals=refusals, callee_prepared={0: None},
                          caller_panel_prepared={0: None}, scalar_prepared=scalar,
                          knowledge_runtime=object(), config=object(), result=result,
                          prior=prior, gap={}, ctx={}, knowledge_reservation=object(), original_refusal_maker=object(),
                          scalar_history_g=SimpleNamespace(require_original_completion_or_publication=ack,
                              _reasoned_result_snapshot=lambda value: (None, (prior, prior) if case == 'duplicate-prior' else (prior,)),
                              _reasoned_result_current=lambda value, snap: case != 'changed-result'))
                exec(compiled_control, ns)
                if case in ('exact', 'exact-external', 'exact-empty', 'exact-width', 'supported'):
                    ns['control']()
                    if case.startswith('exact'):
                        self.assertEqual(refusals, {0: reason})
                        self.assertIsNone(scalar[0])
                        self.assertEqual(calls, ['prepare', 'ACK'])
                        self.assertEqual(len(result.processing_limitations), 1)
                    else:
                        self.assertIs(scalar[0], marker)
                        self.assertEqual(refusals, {})
                        self.assertEqual(calls, ['prepare'])
                else:
                    with self.assertRaises(BaseException) as got:
                        ns['control']()
                    self.assertIs(got.exception, error)
                    self.assertEqual(refusals, {})
                    self.assertEqual(result.processing_limitations, [])
                self.assertEqual(equality_calls, [])

    def test_all_unsupported_packet_families_refuse(self):
        tree = ast.parse((SOURCE / 'original_source_continuation.py').read_text())
        original = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'prepare_original_scalar')
        reasons = {'original_scalar_external_continuation_unavailable',
                   'original_scalar_empty_continuation_unavailable', 'original_scalar_width_continuation_unavailable'}
        guards = [node for node in original.body if isinstance(node, ast.If)
                  and any(isinstance(child, ast.Raise) and isinstance(child.exc, ast.Call)
                          and child.exc.args and isinstance(child.exc.args[0], ast.Constant)
                          and child.exc.args[0].value in reasons for child in ast.walk(node))]
        self.assertEqual(len(guards), 3)
        fn = ast.FunctionDef(name='select', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='width'), ast.arg(arg='packet')],
            kwonlyargs=[], kw_defaults=[], defaults=[]), body=guards + [ast.Return(value=ast.Constant('supported'))], decorator_list=[])
        ns = {}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn], type_ignores=[])), '<packet-control>', 'exec'), ns)
        baseline = dict(references=(), external_context_ids=(), explanations=(object(),), caller_contexts=())
        cases = [(1, {**baseline, 'external_context_ids': ('x',)}, 'original_scalar_external_continuation_unavailable'),
                 (1, {**baseline, 'explanations': ()}, 'original_scalar_empty_continuation_unavailable'),
                 (2, baseline, 'original_scalar_width_continuation_unavailable')]
        for width, packet, reason in cases:
            with self.assertRaisesRegex(ValueError, reason):
                ns['select'](width, packet)
        self.assertEqual(ns['select'](1, baseline), 'supported')
        self.assertEqual(ns['select'](1, {**baseline, 'explanations': (), 'caller_contexts': (object(),)}), 'supported')

        # References now have an original source-issued authority gate. Exercise
        # that actual function's refusal paths rather than requiring the removed
        # blanket family ban. This pure control grants no runtime/source receipt.
        reference = next(node for node in tree.body
                         if isinstance(node, ast.FunctionDef) and node.name == '_reference_prepare')
        reference_ns = {'_storage': lambda *args: {},
                        '_RUNTIME_STORAGE': object(), '_RUNTIME_TYPE': object()}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[reference], type_ignores=[])),
                     '<reference-refusal-control>', 'exec'), reference_ns)
        for packet, reason in (
            ({**baseline, 'references': (object(),)}, 'original_scalar_reference_requires_reference_only_packet'),
            ({**baseline, 'references': (object(),), 'external_context_ids': ('x',)},
             'original_scalar_reference_requires_reference_only_packet'),
            ({**baseline, 'references': (object(),), 'explanations': ()},
             'original_scalar_reference_source_issuer_unavailable'),
        ):
            with self.assertRaises(ValueError) as caught:
                reference_ns['_reference_prepare'](object(), object(), object(), packet)
            self.assertIs(type(caught.exception), ValueError)
            self.assertEqual(caught.exception.args, (reason,))

    def test_truly_legacy_early_returns_remain_none(self):
        tree = ast.parse((SOURCE / 'original_source_continuation.py').read_text())
        original = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'prepare_original_scalar')
        early = [node for node in original.body if isinstance(node, ast.If)
                 and node.body and isinstance(node.body[0], ast.Return)
                 and isinstance(node.body[0].value, ast.Constant) and node.body[0].value.value is None]
        self.assertEqual(len(early), 3)  # missing runtime/reservation, unregistered runtime, no G predecessor
        fn = ast.FunctionDef(name='legacy', args=ast.arguments(posonlyargs=[], args=[ast.arg(arg=n) for n in ('runtime','reservation','config','prior')],
            kwonlyargs=[], kw_defaults=[], defaults=[]), body=early + [ast.Return(value=ast.Constant('native'))], decorator_list=[])
        native = object()
        ns = {'original_normal_runtime': lambda config: native, 'g': SimpleNamespace(_ticket=lambda prior: None)}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[fn], type_ignores=[])), '<legacy-control>', 'exec'), ns)
        self.assertIsNone(ns['legacy'](None, object(), object(), object()))
        self.assertIsNone(ns['legacy'](native, None, object(), object()))
        self.assertIsNone(ns['legacy'](object(), object(), object(), object()))
        self.assertIsNone(ns['legacy'](native, object(), object(), object()))


if __name__ == '__main__':
    unittest.main()
