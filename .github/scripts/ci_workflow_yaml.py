"""Read workflow source as strings, without YAML object or merge semantics.

This is a source-contract reader, not an Actions expression/schema validator.
"""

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
