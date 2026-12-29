"""Check macOS sandbox routing and the parser inputs for Linux and macOS."""
import ast
from pathlib import Path
import re
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
_expected = Path(__file__).resolve().with_name("test_wrapper_workflow_setup.py")
with fresh_module_tree("test_wrapper_workflow_setup"), patch.object(sys, "path", [str(_expected.parent), *sys.path]):
    import test_wrapper_workflow_setup as _commands

_spec = _commands.__spec__
if (_commands.__file__ is None or Path(_commands.__file__).resolve() != _expected
        or _spec is None or _spec.loader is None or _spec.origin is None
        or Path(_spec.origin).resolve() != _expected):
    raise ImportError("Sandbox workflow commands belong to a different source tree")

_job = _commands._job
_step = _commands._macos_step


def test_macos_gate_files_and_audit_use_platform_selection():
    workflow = (ROOT / '.github/workflows/tests.yml').read_text()
    assert "needs.changes.outputs.sandbox_macos == 'true'" in _job()
    assert 'SANDBOX_FILES: ${{ needs.changes.outputs.sandbox_macos_files }}' in _job()
    for output, value in [('sandbox_macos', 'run'), ('sandbox_macos_files', 'files'), ('sandbox_macos_audit', 'native_audit')]:
        assert output + ': ${{ steps.macos_scope.outputs.' + value + ' }}' in workflow
    assert 'id: macos_scope' in workflow
    assert 'SCOPE_MODE: ${{ steps.scope.outputs.scope_mode }}' in workflow
    assert 'run: python3 .github/scripts/macos_test_scope.py' in workflow
    assert "if: needs.changes.outputs.sandbox_macos_audit == 'true'" in _step('Run native audit checks (macOS slow)')
    assert 'timeout-minutes: 15' in _job()
    assert 'timeout-minutes: 8' in _step('Run sandbox tests (macOS)')
    assert 'timeout-minutes: 4' in _step('Run native audit checks (macOS slow)')
    upload = _step('Retain macOS sandbox diagnostics')
    assert 'if: always()' in upload
    assert 'timeout-minutes: 2' in upload and 'continue-on-error: true' in upload
    assert 'sandbox-macos*.log' in upload and 'sandbox-macos*.xml' in upload


def test_browser_runtime_is_provisioned_only_for_its_native_family():
    workflow = (ROOT / '.github/workflows/sandbox-wrappers.yml').read_text()
    step = workflow.split('      - name: Install isolated Chromium runtime\n', 1)[1].split('      - name:', 1)[0]
    assert "if: contains(matrix.families, 'playwright-browser')" in step
    assert 'timeout-minutes: 5' in step


def _cache_expression(text, platform, families):
    expression = text.strip().removeprefix('${{').removesuffix('}}').strip()
    expression = re.sub(r"contains\(matrix\.families, '([^']+)'\)",
                        lambda match: repr(match[1] in families), expression)
    expression = expression.replace('runner.os', repr(platform)).replace('&&', ' and ').replace('||', ' or ')

    def visit(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.BoolOp):
            for value in node.values:
                result = visit(value)
                if isinstance(node.op, ast.And) and not result:
                    return result
                if isinstance(node.op, ast.Or) and result:
                    return result
            return result
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
            return visit(node.left) == visit(node.comparators[0])
        raise AssertionError('Unsupported cache expression: ' + ast.dump(node))

    return visit(ast.parse(expression, mode='eval').body)


@pytest.mark.parametrize('platform', ['Linux', 'macOS'])
@pytest.mark.parametrize('families', [[], ['radare2'], ['gadget-parsers'], ['elf-worker'],
                                    ['gadget-parsers', 'elf-worker', 'playwright-browser']],
                         ids=['contracts', 'unrelated-native', 'gadgets', 'elf', 'full-parser-selection'])
def test_parser_group_is_selected_only_for_its_families(platform, families):
    import tomllib

    workflow = (ROOT / '.github/workflows/sandbox-wrappers.yml').read_text()
    uv_step = workflow.split('      - uses: astral-sh/setup-uv@', 1)[1].split('      - uses:', 1)[0]
    globs = re.search(r'(?m)^          cache-dependency-glob: \|\n((?:            [^\n]*\n)+)', uv_step)
    assert globs
    assert {line.strip() for line in globs[1].splitlines()} == {'uv.lock', 'pyproject.toml', 'uv.toml'}
    needed = bool({'gadget-parsers', 'elf-worker'} & set(families))
    suffix = re.search(r'(?m)^          cache-suffix: (.+)$', uv_step)[1]
    assert _cache_expression(suffix, platform, families) == ('sandbox-wrappers' if needed else 'base')
    args = re.search(r'(?m)^          uv-export-extra-args: >-\n((?:            [^\n]*\n)+)', workflow)
    assert args
    selected = ' '.join(_cache_expression(line, platform, families) if '${{' in line else line.strip()
                        for line in args[1].splitlines()).split()
    base = '--extra binary --extra r2pipe --extra frida --extra llm --extra grammars --extra web'.split()
    assert selected == base + (['--group', 'sandbox-wrappers'] if needed else [])
    assert 'requirements-file:' not in workflow
    pruning = re.search(r'(?m)^          prune-cache: (.+)$', uv_step)[1]
    assert _cache_expression(pruning, platform, families) is (platform == 'macOS' and needed)
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text())
    group = project['dependency-groups']['sandbox-wrappers']
    assert {re.split(r'[<>=!~]', requirement, maxsplit=1)[0].lower() for requirement in group} == {
        'pwntools', 'ropgadget', 'capstone',
    }
