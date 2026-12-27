"""Pure response decoding. Only host code supplies the contract and observed tool.

No registry, tool discovery, dispatch, or authority. Decoding describes data;
it proves neither provenance nor permission. Never build contracts from replies,
plans, tool metadata, or user input. Version refers to this shape language.
"""
from dataclasses import dataclass
import json
import re

_ENVELOPES = ('result', 'structuredContent', 'data')
_RESERVED = frozenset('''result structuredcontent data content status ok success complete
verified denied failed failure error errors iserror truncated partial mismatches
unverifiedfields pending requiresapproval approvalrequired refused refusal cancelled
blocked allowed authorized approved reason message tool version'''.split())
_IDS = ('int', 'uuid', 'str')


def _check(condition):
    if not condition:
        raise ValueError('invalid response or contract')


def _alias(key):
    return key.lower().replace('_', '')


def _name(key):
    _check(type(key) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,127}', key))
    _check(_alias(key) not in _RESERVED)


def _identifier(kind, value):
    if kind == 'int':
        _check(type(value) is int and 0 < value < 2**63)
    elif kind == 'uuid':
        _check(type(value) is str and re.fullmatch(
            '[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', value))
    else:
        _check(type(value) is str and 0 < len(value) <= 256 and
               value.isprintable() and value.strip() == value)


@dataclass(frozen=True, slots=True)
class ResponseContract:
    """Version 1: a single object at an exact path, all named fields required.

    IDs: positive signed-64 int, canonical lowercase uuid, or opaque str.
    Fields: str, bool, int or uuid. Unknown keys and alternate paths fail.
    json_result requires exactly one JSON string at the outer result key.
    """
    version: int
    tool: str
    path: tuple[str, ...]
    id_field: str
    id_type: str
    fields: tuple[tuple[str, str], ...] = ()
    json_result: bool = False

    def check_target(self, value):
        _identifier(self.id_type, value)

    def __post_init__(self):
        _check(type(self.version) is int and self.version == 1)
        _check(type(self.tool) is str and len(self.tool) <= 256 and
               re.fullmatch('mcp__[A-Za-z0-9_-]+__[A-Za-z0-9_-]+', self.tool))
        _check(type(self.path) is tuple and len(self.path) <= 12)
        _check(type(self.json_result) is bool and
               (not self.json_result or self.path[:1] == ('result',)))
        _name(self.id_field)
        seen = {'id', _alias(self.id_field)}
        for key in self.path:
            _check(type(key) is str)
            if key not in _ENVELOPES:
                _name(key)
            _check(_alias(key) not in seen)
            seen.add(_alias(key))
        _check(type(self.id_type) is str and self.id_type in _IDS)
        _check(type(self.fields) is tuple and len(self.fields) <= 128)
        for field in self.fields:
            _check(type(field) is tuple and len(field) == 2)
            name, kind = field
            _name(name)
            _check(_alias(name) not in seen and type(kind) is str and kind in (*_IDS, 'bool'))
            seen.add(_alias(name))


def _object(pairs):
    obj = dict(pairs)
    _check(len(obj) == len(pairs))
    return obj


def _unsupported_number(_):
    raise ValueError('unsupported number')


def _parse(raw):
    _check(type(raw) is str and len(raw) <= 262144)
    try:
        _check(len(raw.encode()) <= 262144)
        return json.loads(raw, object_pairs_hook=_object, parse_float=_unsupported_number,
                          parse_constant=_unsupported_number)
    except (ValueError, RecursionError):
        raise ValueError('invalid response or contract') from None


def _layer(obj, required):
    # No ignored siblings: even an identical second envelope is ambiguous.
    _check(type(obj) is dict and required <= obj.keys())
    for key in obj.keys() - required:
        if key in ('success', 'verified', 'ok', 'complete'):
            _check(obj[key] is True)
        else:
            _check(key == 'isError' and obj[key] is False)


def decode(contract, tool, raw, *, expected_id):
    """Decode original JSON text, matching a trusted target without coercion.

    Return detached data with normalized key 'id', never protocol metadata.
    ValueError is terminal; do not retry with a looser decoder.
    """
    _check(type(contract) is ResponseContract and type(tool) is str and contract.tool == tool)
    record = _parse(raw)
    for key in contract.path:
        _layer(record, {key})
        record = record[key]
        if contract.json_result and key == 'result':
            record = _parse(record)
    _layer(record, {contract.id_field, *dict(contract.fields)})
    identifier = record[contract.id_field]
    _identifier(contract.id_type, identifier)
    contract.check_target(expected_id)
    _check(identifier == expected_id)
    result = {'id': identifier}
    for name, kind in contract.fields:
        value = record[name]
        if kind == 'uuid':
            _identifier(kind, value)
        else:
            _check(type(value) is {'str': str, 'bool': bool, 'int': int}[kind])
            if kind == 'str':
                _check(not re.search('[\ud800-\udfff]', value))
        result[name] = value
    return result
