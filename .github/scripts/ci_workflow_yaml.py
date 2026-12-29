"""Read workflow source as strings, without YAML object or merge semantics.

This is a source-contract reader, not an Actions expression/schema validator.
"""

from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from stat import S_ISREG

from collections.abc import Callable
from re import Pattern

import yaml


class SourceError(ValueError):
    """The source cannot be interpreted unambiguously by these checks."""


class _SourceLoader(yaml.BaseLoader):
    # Do not inherit application-added constructors or implicit type resolvers.
    yaml_constructors: dict[str | None, Callable[["_SourceLoader", yaml.Node], object]] = {}
    yaml_multi_constructors: dict[str | None, Callable[["_SourceLoader", str, yaml.Node], object]] = {}
    yaml_implicit_resolvers: dict[str | None, list[tuple[str, Pattern[str]]]] = {}
    yaml_path_resolvers: dict[
        tuple[tuple[tuple[type[yaml.Node] | str | None, str | int | None], ...],
              type[yaml.Node] | None], str
    ] = {}

    def construct_object(self, node, deep=False):
        if node.tag not in {
            'tag:yaml.org,2002:str', 'tag:yaml.org,2002:seq', 'tag:yaml.org,2002:map',
        }:
            raise SourceError('unsupported YAML tag')
        return super().construct_object(node, deep=deep)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            if not isinstance(key_node, yaml.ScalarNode) or key_node.tag != 'tag:yaml.org,2002:str':
                raise SourceError('mapping keys must be strings')
            key = key_node.value
            if key == '<<' or key in result:
                raise SourceError('merge or duplicate mapping key')
            result[key] = self.construct_object(value_node, deep=True)
        return result


def load_mapping(text):
    """Keep even on/false/numbers as strings; reject ambiguous mappings."""
    try:
        value = yaml.load(text, Loader=_SourceLoader)
    except yaml.YAMLError as exc:
        raise SourceError('invalid or recursive YAML source') from exc
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise SourceError('expected a source mapping')
    return value


def step_scopes(text):
    """Return each job's or composite action's literal steps separately."""
    source = load_mapping(text)
    jobs = source.get('jobs', {})
    runs = source.get('runs', {})
    if not isinstance(jobs, dict) or not isinstance(runs, dict):
        raise SourceError('expected literal jobs/runs mappings')
    scopes = []
    for owner in [*jobs.values(), runs]:
        if not isinstance(owner, dict):
            raise SourceError('expected a literal job mapping')
        if 'steps' not in owner:
            continue
        steps = owner['steps']
        if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
            raise SourceError('expected a literal steps sequence')
        for step in steps:
            for field in ('with', 'env'):
                if field in step and not isinstance(step[field], dict):
                    raise SourceError('expected literal step inputs/environment')
        scopes.append(steps)
    return scopes

def bulk_selection_source(root: Path, body: str) -> str:
    """Resolve only the two literal, processless bulk-selection includes.

    This is opt-in source inspection, not shell evaluation or YAML expansion.
    Read the caller's root; never replace fixture source with canonical bytes.
    """
    import re

    for name in ('fast_unit_deselections.sh', 'shuffled_fast_deselections.sh'):
        marker = 'source .github/scripts/' + name + '\n'
        if marker not in body:
            continue
        matches = list(re.finditer(r'(?m)^' + re.escape(marker), body))
        if body.count(marker) != 1 or len(matches) != 1:
            raise SourceError('one literal bulk selection include required')
        # These includes precede control flow and heredocs. Accept only the
        # existing activation/glob preamble, never quoted or embedded source.
        prefix = body[:matches[0].start()]
        for line in prefix.splitlines():
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            if line == 'source $VENV_PATH/bin/activate' or re.fullmatch(
                r'set -f(?:[ \t]+#.*)?', line,
            ):
                continue
            raise SourceError('bulk selection include must precede shell execution')
        path = root / '.github' / 'scripts' / name
        if any(part.is_symlink() for part in (path.parent.parent, path.parent, path)):
            raise SourceError('bulk selection include must remain in the caller root')
        if not S_ISREG(path.stat().st_mode):
            raise SourceError('regular bulk selection source required')
        data = path.read_text()
        stack: list[str] = []
        token = r'"--deselect=[^"$`\\\n]+"'
        for raw in data.splitlines():
            line = raw.strip()
            if not line:
                continue
            if stack and stack[-1] == ')':
                if line == ')':
                    stack.pop()
                elif not re.fullmatch(token, line):
                    raise SourceError('literal deselect array member required')
            elif re.fullmatch(r'[a-z_]+_deselect=\(\)', line):
                continue
            elif re.fullmatch(r'[a-z_]+_deselect\+?=\(', line):
                stack.append(')')
            elif re.fullmatch(r'[a-z_]+_deselect=\(' + token + r'\)', line):
                continue
            elif line == 'for file in $TEST_FILES; do':
                stack.append('done')
            elif re.fullmatch(r'if \[ "\$file" = [a-zA-Z0-9_./-]+ \]; then', line):
                stack.append('fi')
            elif line == 'case "$file" in':
                stack.append('esac')
            elif line in {'done', 'fi', 'esac'} and stack and stack[-1] == line:
                stack.pop()
            elif line == 'break' and 'done' in stack:
                continue
            elif stack and stack[-1] == 'esac' and (
                line == ';;' or re.fullmatch(r'[a-zA-Z0-9_./-]+(?:\|[a-zA-Z0-9_./-]+)*\)', line)
            ):
                continue
            else:
                raise SourceError('unsupported bulk selection declaration')
        if stack or not data.endswith('\n'):
            raise SourceError('incomplete bulk selection declarations')
        if name == 'fast_unit_deselections.sh':
            body = body.replace(marker, data)
        else:
            lines = data.splitlines()
            if lines[0] != 'nightly_deselect=(' or lines[-1] != ')' or any(
                not re.fullmatch('  ' + token, line) for line in lines[1:-1]
            ):
                raise SourceError('one literal nightly deselection array required')
            use = '  "${nightly_deselect[@]}" \\\n'
            if body.count(use) != 1:
                raise SourceError('one ordered nightly deselection expansion required')
            body = body.replace(marker, '').replace(
                use, ''.join(line + ' \\\n' for line in lines[1:-1]),
            )
    return body


@lru_cache(maxsize=2)
def _literal_job_steps(text: str, job: str):
    return load_mapping(text)['jobs'][job]['steps']


def expanded_job_steps(root: Path, text: str, job: str):
    """Expand a fresh copy of the literal steps for a workflow simulation.

    The Fast and Nightly jobs repeatedly use the same two source documents.
    Only their unexpanded steps can be shared. Read and validate includes
    against the caller's checkout every time, even on a cache hit.
    """
    items = deepcopy(_literal_job_steps(text, job))
    for item in items:
        if 'run' in item:
            item['run'] = bulk_selection_source(root, item['run'])
    return items
