"""Bounded discovery and projection for trusted, already-connected MCP reads."""
import ast

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from . import bridge, core

ARRAY_KEYS = ('data', 'items', 'results', 'rows', 'records', 'value')
SAFE_FIELDS = ('id', 'key', 'number', 'name', 'title', 'status', 'state', 'type', 'date', 'count')
WRAPPER_KEYS = ('structuredContent', 'result')
PAGING_FLAGS = ('has_next', 'hasNext', 'has_next_page', 'hasNextPage', 'next_page',
                'nextPageToken', 'next_token', 'continuation', 'continuation_token')
PAGING_TOTALS = ('totalCount', 'totalRows', 'total_rows')


def rules_for(definitions, granted):
    rules = {}
    for entry in definitions:
        tool = entry.get('function', entry)
        name = tool.get('name', '')
        if name not in granted or not name.startswith('mcp__'):
            continue
        if not bridge.admitted(name):
            continue
        schema = tool.get('parameters')
        if not isinstance(schema, dict) or schema.get('type') != 'object':
            continue
        try:
            raw = core.encode(schema, 32768)
            if any(key in raw for key in (b'"$ref"', b'"$dynamicRef"', b'"$recursiveRef"')):
                continue
            args = {**schema, 'additionalProperties': False}
            Draft202012Validator.check_schema(args)
            rule = dict(read_only=True, args=args, path=['result'], fields=list(SAFE_FIELDS),
                        automatic_read=True)
            if Draft202012Validator(args).is_valid({}):
                rule['fixed'] = {}
            rules[name] = rule
        except (TypeError, ValueError, RecursionError, OverflowError, SchemaError):
            continue
    return rules


def project(data):
    """Accept explicit JSON record lists and keep only bounded common fields."""
    core.require(type(data) is dict, 'shape')
    parents = [data]
    document = next((data[key] for key in WRAPPER_KEYS if key in data), data)
    if type(document) is str:
        document = core.strict_json(document)
    for _ in range(4):
        if type(document) is list:
            break
        core.require(type(document) is dict, 'shape')
        if document is not data:
            parents.append(document)
        candidates = [document[key] for key in ARRAY_KEYS
                      if type(document.get(key)) in (list, dict)]
        core.require(len(candidates) == 1, 'shape')
        document = candidates[0]
    core.require(type(document) is list and len(document) <= 500, 'shape')
    metadata = [parent[key] for parent in parents for key in ('meta', '_meta', 'pagination', 'page_info', 'pageInfo')
                if isinstance(parent.get(key), dict)]
    core.check_complete([*parents, *metadata], len(document))
    for parent in (*parents, *metadata):
        core.require(not any(parent.get(key) for key in PAGING_FLAGS), 'partial')
        core.require(all(type(parent[key]) is int and parent[key] == len(document)
                         for key in PAGING_TOTALS if key in parent), 'partial')
    rows = []
    for row in document:
        core.require(type(row) is dict, 'shape')
        rows.append({field: value for field in SAFE_FIELDS if field in row
                     and type(value := row[field]) in (str, int, bool, type(None))
                     and len(str(value)) <= 128})
    core.encode(rows)
    return rows


def require_independent_calls(source):
    """Allow local joins across servers without passing results as MCP arguments."""
    from .worker import parse

    core.require(type(source) is str and len(source.encode()) <= 8192, 'source')
    calls = [node for statement in parse(source) for node in ast.walk(statement)
             if isinstance(node, ast.Call) and node.func.id == 'call']
    if len({node.args[0].value for node in calls}) > 1:
        for node in calls:
            core.require(type(ast.literal_eval(node.args[1])) is dict, 'literal_arguments')
