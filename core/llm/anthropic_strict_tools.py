"""Audited native wire projection; local schema/registrars stay authoritative.

This is a conservative supported subset, not Anthropic's schema transformer.
Unsupported original contracts refuse before the SDK dispatch hook.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import json
from typing import Any

from .budget_errors import LLMCallAdmissionRefused


class NativeStrictSchemaUnavailable(LLMCallAdmissionRefused):
    """The selected native surface cannot preserve this response contract."""


@dataclass(frozen=True)
class StrictProjection:
    original_sha256: str
    original_json: str
    wire_sha256: str
    wire_json: str
    projected_bounds: tuple[tuple[str, str, int], ...]
    optional_paths: tuple[str, ...]
    json_optionals: bool = False


_ACTIVE: ContextVar[tuple[object, StrictProjection] | None] = ContextVar(
    'anthropic_strict_tools', default=None)
_CALLERS = ('properties', 'caller_context_requests')
_CLAIMS = ('properties', 'claim_withdrawals')
_BOUNDS = {
    (_CALLERS, 'maxItems'): 4,
    (_CALLERS + ('items', 'properties', 'line_start'), 'minimum'): 0,
    (_CALLERS + ('items', 'properties', 'address'), 'minimum'): 0,
    (_CLAIMS, 'maxItems'): 32,
    (_CLAIMS + ('items', 'properties', 'corrected_premise'), 'maxLength'): 1024,
    (_CLAIMS + ('items', 'properties', 'reason'), 'maxLength'): 2048,
    (_CLAIMS + ('items', 'properties', 'source_anchors'), 'maxItems'): 8,
}
# Canonical original review contracts independently extracted from the
# selected llm_review.py; same-looking arbitrary schemas gain no owner proof.
# Reviewed priority change accepts raw optional study tags as strings. The strict
# request registrar still accepts only critical/high/normal/low and retains
# rejected tags as restrictive request loss. Every other schema field/bound
# is byte-equivalent canonical data; no native keyword/bound is newly projected.
# Reviewed schema updates retain the exact remaining structure and bounds;
# regression controls pin all four current variants and reject foreign mutations.
_AUDITED_REVIEW_SCHEMAS = frozenset({
    'f2aa81ecda8cc222b1a9eab11c7a8d137d415eb6b4d335e1b5f045da84b7fd10',
    '4fc4075ca162ebb0f1df256a7a6bd701d3c619928db9705e968eed65e1abf0b7',
    # Exact originals plus the production claim-withdrawal vocabulary. Its
    # separate registrar retains proposal/text/anchor limits and source IDs.
    '98ffc05af926f7fe17aba1cdab584ca07eaf97d0324f76bc2bdaae37c19000e7',
    '20d1fb47ef2e869a7c1ec94f4fb58993ad9df9b3c5f228df73dbb838edeebea7',
})
_RAW = 'x-raptor-preserve-raw-audit-coordinate'
_JSON_SLOT = '__raptor_optional_json'
_ANNOTATIONS = {'title', 'description', 'default'}
_FORMATS = {'date-time', 'time', 'date', 'duration', 'email', 'hostname', 'uri',
            'ipv4', 'ipv6', 'uuid'}
_TYPES = {'object', 'array', 'string', 'integer', 'number', 'boolean', 'null'}


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=True,
                          separators=(',', ':'), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise NativeStrictSchemaUnavailable('schema is not finite JSON data') from exc


def project_strict_schema(original: dict[str, Any]) -> StrictProjection:
    """Copy and validate a fixed-key schema; project only audited caller bounds.

    Caller registrar owns max4 and raw exact-integer/location checks. Native
    decoding does NOT enforce projected bounds. No original object is mutated.
    References/combinators not supported by this initial adapter fail closed.
    Optional fields use lossless required presence arrays, not nullable defaults.
    """
    if type(original) is not dict:
        raise NativeStrictSchemaUnavailable('native schema must be a dictionary')
    raw = _canonical(original)
    if len(raw.encode('ascii')) > 262144:
        raise NativeStrictSchemaUnavailable('native schema exceeds adapter bound')
    original_sha = hashlib.sha256(raw.encode('ascii')).hexdigest()
    audited_review = original_sha in _AUDITED_REVIEW_SCHEMAS
    schema = json.loads(raw)
    optional_paths: list[str] = []
    unions = 0
    nodes = 0
    projected: list[tuple[str, str, int]] = []

    def walk(node: Any, path: tuple[str, ...], depth: int) -> None:
        nonlocal unions, nodes
        nodes += 1
        if nodes > 4096 or depth > 32 or type(node) is not dict:
            raise NativeStrictSchemaUnavailable('unsupported schema structure')
        allowed = _ANNOTATIONS | {'type', 'properties', 'required',
                                  'additionalProperties', 'items', 'enum',
                                  'const', 'format', 'minItems'}
        for key in list(node):
            if (path, key) in _BOUNDS:
                if not audited_review:
                    raise NativeStrictSchemaUnavailable('bound projection lacks original owner proof')
                value = node[key]
                expected = _BOUNDS[(path, key)]
                if type(value) is not int or value != expected:
                    raise NativeStrictSchemaUnavailable('audited bound changed')
                if key == 'minimum' and (node.get('type') != 'integer'
                                         or node.get(_RAW) is not True):
                    raise NativeStrictSchemaUnavailable('coordinate contract changed')
                description = node.get('description', '')
                if not isinstance(description, str):
                    raise NativeStrictSchemaUnavailable('invalid schema description')
                node['description'] = (description + '\nLocal authoritative '
                    f'constraint: {key}={value}; not enforced by native grammar.')
                projected.append(('/' + '/'.join(path), key, value))
                del node[key]
            elif key == _RAW:
                if (not audited_review or node[key] is not True
                        or node.get('type') != 'integer'):
                    raise NativeStrictSchemaUnavailable('unrecognized raw coordinate marker')
                del node[key]
            elif key not in allowed:
                raise NativeStrictSchemaUnavailable('unsupported native keyword: ' + key)
        for key in ('description', 'title'):
            if key in node and type(node[key]) is not str:
                raise NativeStrictSchemaUnavailable('invalid schema annotation')
        kind = node.get('type')
        kinds = kind if type(kind) is list else [kind]
        if (not kinds or any(type(t) is not str or t not in _TYPES for t in kinds)
                or len(set(kinds)) != len(kinds)):
            raise NativeStrictSchemaUnavailable('unsupported native type')
        if type(kind) is list:
            unions += 1
        for key in ('enum', 'const'):
            if key in node:
                values = node[key] if key == 'enum' else [node[key]]
                if (type(values) is not list or not values
                        or any(type(v) not in (str, int, float, bool, type(None)) for v in values)):
                    raise NativeStrictSchemaUnavailable('unsupported enum/const')
        if 'format' in node and node['format'] not in _FORMATS:
            raise NativeStrictSchemaUnavailable('unsupported string format')
        if 'minItems' in node and (type(node['minItems']) is not int
                                   or node['minItems'] not in (0, 1)):
            raise NativeStrictSchemaUnavailable('unsupported minItems')
        if 'object' in kinds:
            props = node.get('properties')
            required = node.get('required', [])
            if (type(props) is not dict or any(type(k) is not str for k in props)
                    or type(required) is not list
                    or any(type(k) is not str or k not in props for k in required)
                    or len(set(required)) != len(required)
                    or node.get('additionalProperties', False) is not False):
                raise NativeStrictSchemaUnavailable('native objects must have fixed keys')
            # Fixed-key closure is a structural tightening only. Original
            # Pydantic validation and original audit registrars remain intact.
            node['additionalProperties'] = False
            for key, value in props.items():
                child_path = path + ('properties', key)
                walk(value, child_path, depth + 1)
                if key not in required:
                    optional_paths.append('/' + '/'.join(child_path))
                    if not audited_review:
                        props[key] = {
                            'type': 'array', 'items': value,
                            'description': ('Machine wire presence encoding: [] means omitted; '
                                '[value] means present, at most one item. Local parser checks it.'),
                        }
            if audited_review:
                optional_names = [key for key in props if key not in required]
                if _JSON_SLOT in props:
                    raise NativeStrictSchemaUnavailable('reserved transport field collision')
                for key in optional_names:
                    del props[key]
                if optional_names:
                    props[_JSON_SLOT] = {
                        'type': 'string',
                        'description': ('JSON object text containing only PRESENT original optional '
                            'fields. Use {} for no optional fields. Original full field schema is '
                            'in the system transport contract. No required fields or new keys here.'),
                    }
            node['required'] = list(props)
        elif any(key in node for key in ('properties', 'required', 'additionalProperties')):
            raise NativeStrictSchemaUnavailable('object keywords on non-object schema')
        if 'array' in kinds:
            walk(node.get('items'), path + ('items',), depth + 1)
        elif any(key in node for key in ('items', 'minItems')):
            raise NativeStrictSchemaUnavailable('array keywords on non-array schema')

    walk(schema, (), 0)
    if schema.get('type') != 'object':
        raise NativeStrictSchemaUnavailable('native tool root must be an object')
    if unions > 16:
        raise NativeStrictSchemaUnavailable('native schema union limit exceeded')
    # The original dictionary converter creates DynamicSchema. Instructor
    # requires its title for the tool name and retains it in Anthropic input_schema.
    schema['title'] = 'DynamicSchema'
    wire = _canonical(schema)
    return StrictProjection(original_sha, raw,
                            hashlib.sha256(wire.encode('ascii')).hexdigest(),
                            wire, tuple(projected), tuple(optional_paths), audited_review)



def _optional_object(text: Any) -> dict[str, Any]:
    if type(text) is not str or len(text.encode('utf-8')) > 262144:
        raise ValueError('native optional object must be bounded JSON text')
    def pairs(rows):
        result = {}
        for key, value in rows:
            if key in result:
                raise ValueError('duplicate optional JSON key')
            result[key] = value
        return result
    def reject(value):
        raise ValueError('nonfinite optional JSON constant')
    def finite_float(value):
        import math
        number = float(value)
        if not math.isfinite(number):
            raise ValueError('nonfinite optional JSON number')
        return number
    try:
        result = json.loads(text, object_pairs_hook=pairs, parse_constant=reject,
                            parse_float=finite_float)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('invalid optional JSON text') from exc
    if type(result) is not dict:
        raise ValueError('native optional JSON must be an object')
    return result


def _decode_wire_presence(value: Any, schema: dict[str, Any], *,
                          json_optionals: bool = False,
                          embedded_json: bool = False) -> Any:
    """Decode only machine presence slots; original field validation follows.

    Raw-coordinate leaf values deliberately remain untouched even when a
    malformed mock/server payload violates the advertised wire integer type.
    The original per-request registrar must reject a bad row, preserving valid
    siblings; this decoder must not coerce or preempt that authority.
    """
    kinds = schema.get('type')
    kinds = kinds if type(kinds) is list else [kinds]
    if value is None:
        return value
    if 'object' in kinds and type(value) is dict:
        if json_optionals:
            result = dict(value)
            required = schema.get('required', [])
            optional = set(schema['properties']) - set(required)
            if embedded_json and _JSON_SLOT not in result:
                for key, child in schema['properties'].items():
                    if key in result:
                        result[key] = _decode_wire_presence(
                            result[key], child, json_optionals=True,
                            embedded_json=True)
                return result
            extra = _optional_object(result.pop(_JSON_SLOT, None)) if optional else {}
            if _JSON_SLOT in result or set(extra) - optional or set(result) & optional:
                raise ValueError('foreign, duplicated or required key in optional transport object')
            for key in required:
                if key in result:
                    result[key] = _decode_wire_presence(
                        result[key], schema['properties'][key],
                        json_optionals=True, embedded_json=embedded_json)
            for key, child_value in extra.items():
                child_type = schema['properties'][key].get('type')
                child_types = child_type if type(child_type) is list else [child_type]
                if child_value is None and 'null' not in child_types:
                    raise ValueError('native optional value is not nullable: ' + key)
                result[key] = _decode_wire_presence(
                    child_value, schema['properties'][key],
                    json_optionals=True, embedded_json=True)
            return result
        result = dict(value)
        required = schema.get('required', [])
        for key, child in schema['properties'].items():
            if key not in required:
                if key not in value:
                    raise ValueError('native optional presence slot missing: ' + key)
                slot = value[key]
                if type(slot) is not list or len(slot) > 1:
                    raise ValueError('native optional presence slot must have zero or one item: ' + key)
                if not slot:
                    result.pop(key, None)
                    continue
                child_value = slot[0]
                child_types = child.get('type')
                child_types = child_types if type(child_types) is list else [child_types]
                if (child_value is None and 'null' not in child_types
                        and child.get(_RAW) is not True):
                    raise ValueError('native present null not permitted: ' + key)
            else:
                if key not in value:
                    continue  # Original required validator supplies the failure.
                child_value = value[key]
            result[key] = _decode_wire_presence(child_value, child, json_optionals=json_optionals)
        return result
    if 'array' in kinds and type(value) is list:
        return [_decode_wire_presence(
            row, schema['items'], json_optionals=json_optionals,
            embedded_json=embedded_json) for row in value]
    return value


def wire_response_model(original_model: Any, projection: StrictProjection) -> Any:
    """Keep original Pydantic field/registrar semantics inside Instructor.

    The real Instructor parser runs this before-validator on the actual
    completion. Invalid slots therefore retain genuine completion usage and
    normal governed shape-retry accounting. No post-return synthetic error.
    """
    from pydantic import model_validator
    original_schema = json.loads(projection.original_json)

    class NativeWireModel(original_model):
        @model_validator(mode='before')
        @classmethod
        def decode_native_presence(cls, value):
            return _decode_wire_presence(value, original_schema, json_optionals=projection.json_optionals)

        @classmethod
        def __get_pydantic_json_schema__(cls, core_schema, handler):
            return json.loads(projection.wire_json)

    if original_model.__name__ != json.loads(projection.wire_json)['title']:
        raise NativeStrictSchemaUnavailable('original parser model title changed')
    NativeWireModel.__name__ = original_model.__name__
    return NativeWireModel


def _direct_haiku_surface(provider: Any, anthropic_module: Any) -> bool:
    """Actual provider-owned route selection, never a caller capability marker."""
    return (provider.config.provider == 'anthropic'
            and provider.config.model_name == 'claude-haiku-4-5-20251001'
            and not provider.config.api_base
            and type(provider.client) is anthropic_module.Anthropic
            and str(provider.client.base_url).rstrip('/') == 'https://api.anthropic.com')


def native_haiku_surface(provider: Any, anthropic_module: Any) -> bool:
    """Select the existing direct route or exact SDK Anthropic dispatcher route."""
    if _direct_haiku_surface(provider, anthropic_module):
        return True
    client = provider.client
    return (provider.config.provider == 'anthropic'
            and provider.config.model_name == 'claude-haiku-4-5-20251001'
            and not provider.config.api_base
            and type(client) is anthropic_module.Anthropic
            and str(client.base_url).rstrip('/') == 'http://_/anthropic')


@contextmanager
def strict_tool_scope(client: object, projection: StrictProjection):
    token = _ACTIVE.set((client, projection))
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def install_strict_tool_adapter(client: Any) -> None:
    """Wrap only this SDK instance, before Instructor captures create.

    The original SDK serializes this adapted envelope before its original
    prepared quote/admission hook. No post-quote mutation or hidden retry.
    """
    real_create = client.messages.create

    def create(**kwargs):
        active = _ACTIVE.get()
        if active is None or active[0] is not client:
            return real_create(**kwargs)
        projection = active[1]
        tools = kwargs.get('tools')
        if (type(tools) is not list or len(tools) != 1
                or type(tools[0]) is not dict
                or type(tools[0].get('name')) is not str
                or not tools[0]['name']
                or type(tools[0].get('input_schema')) is not dict
                or set(tools[0]) - {'name', 'description', 'input_schema', 'strict'}):
            raise NativeStrictSchemaUnavailable('unexpected generated tool envelope')
        if _canonical(tools[0]['input_schema']) != projection.wire_json:
            raise NativeStrictSchemaUnavailable('generated wire schema changed after projection')
        tool = dict(tools[0])
        tool['input_schema'] = json.loads(projection.wire_json)
        tool['strict'] = True
        request = dict(kwargs)
        request['tools'] = [tool]
        return real_create(**request)

    client.messages.create = create
